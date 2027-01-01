# Automatic GHCR updates

Self-hosted Panoptes installations can track signed multi-arch images published to GitHub Container Registry (`ghcr.io/eventools-io/panoptes/desk` and `ghcr.io/eventools-io/panoptes/scanner`) using `scripts/autoupdate.mjs` and the hardened systemd timer under `infra/systemd/`.

The updater does not touch the optional EDR sensor. Compose builds that image from your checkout, and the Helm chart pulls the version that matches the chart.

Auto-updates are opt-in and off by default. Every run is single-flight locked, verifies a pre-update backup before mutating the installation, preserves all host-local configuration overlays, and rolls back automatically if post-update healthchecks fail.

## Channels and immutable digests

Panoptes publishes multi-arch (`linux/amd64` and `linux/arm64`) OCI images from [the GHCR release workflow](../.github/workflows/release-ghcr.yml) and [the nightly qualification workflow](../.github/workflows/nightly.yml):

| Channel or tag                 | Published on                         | Intended audience                                                                                        |
| ------------------------------ | ------------------------------------ | -------------------------------------------------------------------------------------------------------- |
| `latest`                       | Stable `vX.Y.Z` tag                  | Production self-hosted servers tracking stable releases.                                                 |
| `vX.Y`                         | Stable `vX.Y.Z` tag                  | Installations pinning a minor release line.                                                              |
| `vX.Y.Z`                       | Stable `vX.Y.Z` tag                  | Installations pinned to one exact release with `--pin vX.Y.Z`.                                           |
| `main`                         | Push to `main`                       | Staging or production hosts tracking `main` builds (merged nightly promotions, before the version tag).  |
| `nightly` / `nightly-YYYYMMDD` | Daily (`06:00 UTC`) & `nightly` push | Pre-release qualification channel built against fresh upstream scanner releases and verified end-to-end. |

### Nightly qualification and Promotion PR (`nightly -> main`)

Every night at `06:00 UTC` (and on pushes to `nightly`), [nightly.yml](../.github/workflows/nightly.yml) runs the full verification suite, every Playwright E2E spec + WCAG 2.2 AA accessibility, Docker Compose backup/recovery drills, authenticated Buttonmash UI chaos crawl (`--fail-on info`), and a fresh upstream-latest 9-binary scanner build + live parser compatibility proof (`scripts/scanner-live-compat.mjs`). The nightly schedule only starts a run on `nightly`, and every job of that run tests and builds the same commit. Only when every gate passes, and that commit is still the tip of `nightly`, does it publish signed multi-arch `:nightly` and `:nightly-YYYYMMDD` digests and run `scripts/nightly-promo.mjs` to create or update one `release:promotion` PR (`nightly -> main`) listing the commit diff, branch divergence (`nightly..main`), qualified commit, scorecard, immutable digests, and live-tested scanner versions. If `nightly` has moved on, the run publishes nothing and leaves the PR alone: the run for the newer commit does both. This also holds when you run only the failed jobs of an old run again: its publish job then fails and names the newer commit. No GitHub workflow merges a Promotion PR. A maintainer, or the [weekly release](#weekly-release) a maintainer runs, merges it using **"Create a merge commit"** (never squash-merge `nightly` into `main`, so Git ancestry stays intact and `main..nightly` resets to `0`), which triggers `release-ghcr.yml` to publish `:main` for `panoptes-autoupdate`.

### Weekly release

A maintainer-run job releases `nightly` to `main` once a week, using maintainer credentials outside GitHub Actions. It publishes without a separate human review, so its checks are the gate:

1. **Decide.** Stop when `nightly` has nothing new to ship. Use a minor version when the changes include a feature and a patch version otherwise. A breaking change stops the run for a maintainer.
2. **Validate.** Bump the version on `nightly`, then require a passing nightly qualification of that exact commit, a run of every Playwright spec in `e2e/` with no failure that the previous release does not also have, an upgrade from the previous release with data in it, and no new code scanning, Dependabot or secret scanning alert.
3. **Publish.** Merge the Promotion PR with a merge commit, wait for the `main` build, then push the `vX.Y.Z` tag that publishes `latest`, the Helm chart and the GitHub Release.
4. **Refill `nightly`.** After the release, merge open pull requests from repository collaborators whose checks pass. They stay on `nightly` until the next weekly release.

If a required validation check fails or does not run, the job stops before merging the Promotion PR. Once the job pushes the version tag, the [release workflow](../.github/workflows/release-ghcr.yml) publishes the images and Helm chart in separate jobs. Some artifacts may already be available if the workflow fails. Check both image digests, the chart version and the GitHub Release before retrying.

To wait for a version tag before updating, track `latest` or a version line instead of `main`.

### Digest comparison

`scripts/autoupdate.mjs` never relies on mutable tag comparisons alone. It resolves the remote manifest `@sha256:...` digest for the chosen channel and compares it against the running containers' immutable `RepoDigests`. When digests already match, it exits `0` immediately without restarting any service.

## Atomic update and rollback flow

When a newer immutable digest exists on GHCR, `scripts/autoupdate.mjs` executes seven bounded phases:

1. **Exclusive lock:** Acquires an atomic `O_EXCL` lockfile (`mode 0600`) recording the active PID and unique token. Concurrent runs exit `0` cleanly without colliding. Stale lockfiles left by a dead PID are reclaimed safely.
2. **Digest comparison:** Inspects running `api`, `worker`, and (when active) `scanner` containers against the remote channel digest. Exits `0` with no restart when already current.
3. **Pre-flight disk check, pre-pull, and optional provenance gate:** Verifies available free disk space on the backup/install volume (`--min-disk-mb`, default `1024` MiB, and `--min-disk-pct`, default `5%`) BEFORE pulling images or writing a pre-update backup. If free disk space is critically low, the updater refuses the upgrade (`status: "insufficient_disk"`, exit `1`) with zero disruption. If the Compose file selects PostgreSQL 19 while the volume still holds PostgreSQL 17 data, it stops the same way (`status: "database_upgrade_required"`) until you [move the data](operations-runbook.md#move-compose-data-to-postgresql-19). If that check cannot run, the updater stops with `status: "database_check_failed"`. It never changes the PostgreSQL version itself. Otherwise it pulls `<image>@sha256:...` first. If `docker pull` fails, the script aborts with zero service disruption. When `--require-attestation` (or `PANOPTES_AUTOUPDATE_REQUIRE_ATTESTATION=true`) is enabled, it verifies SLSA build provenance with `gh attestation verify` before touching the database or containers.
4. **Verified pre-update backup:** Invokes [the recovery backup tool](recovery.md) (`scripts/backup.mjs`), verifies gzip integrity, `desk-data-v1` header/trailer markers, and writes a `mode 0600` `.sha256` sidecar. Records previous image digests, active services, and backup checksum in `rollback-state.json`. If backup or verification fails, the run aborts before migrations.
5. **Forward database migrations:** Writes a managed `compose.autoupdate.override.yaml` pinning only the `image:` fields and runs `docker compose ... run --rm --no-deps migrate`. If migrations fail, the prior override is restored, running containers stay untouched, and the command exits `1`.
6. **Clean service swap and health verification:** Runs `docker compose ... up -d --no-build --wait` for `api`, `worker`, and active `scanner`, then polls `/healthz` (`ok === true` with non-empty `migrations`) and verifies Docker container health within `--health-timeout` seconds.
7. **Automatic rollback and structured summary notification:** If swap or health verification fails, the updater pins `compose.autoupdate.override.yaml` back to the recorded previous digests. If forward migrations advanced `public.schema_migrations`, it stops the app services, restores the verified pre-update backup via `scripts/restore.mjs` (preserving the failed database copy under `<db>_failed_<timestamp>` for inspection), brings back the previous containers, re-verifies `/healthz`, emits a sanitized `update_summary` JSON event (with zero secrets or host paths), optionally posts that summary to `PANOPTES_AUTOUPDATE_WEBHOOK_URL` (HTTPS-only with DNS/IP SSRF blocking and `redirect: 'error'`), and exits `1` so systemd flags the failed run. On a healthy upgrade, the same sanitized `update_summary` event is emitted and posted with `status: "updated"`.

### Hold after a failed release

A release that ends in `rolled_back`, `rollback_failed` or `migration_failed` goes on hold, so the timer does not install it again every 15 minutes. The updater retries the same digests after 6 hours, then once every 24 hours. While the hold lasts, each run logs `update_held` with the reason, failure time, next retry and backup path. It sends no webhook and does not touch images, backups, the database or services.

After a clean rollback, a held run logs at `warn` level and exits `0`. If the rollback itself failed, the desk may be down, so each held run logs at `error` level and exits `1`. The hold does not repair the desk. Check the services and follow [manual rollback and forensics](#manual-rollback-and-forensics). Held runs keep exiting `1` until the next retry time, even after you repair the desk.

A failed rollback can also leave the new containers in place. The digests then match the channel, so the next run logs `up_to_date` and exits `0` without reaching the hold. After any `rollback_failed` event, check the desk itself and do not rely on the exit code of later runs.

The updater goes ahead before the next retry time when:

- the channel points to a new desk or scanner digest
- the health address differs from the one that failed
- you pass `--retry-failed`
- `rollback-state.json` is missing, unreadable, or was written before holds existed

`--check` and `--dry-run` show an active hold under `hold`.

## Host-local configuration preservation

`scripts/autoupdate.mjs` writes image pins exclusively to `compose.autoupdate.override.yaml` and refuses to overwrite or delete any host-local configuration file:

- `compose.local.yaml`, `compose.access.yaml`, `compose.db-loopback.yaml`, `compose.models.yaml`, `compose.litellm.yaml`, `compose.scanner.yaml`
- `.env`, `scanner.env`, `worker.env`
- `monitor-config.json`, `model-key-encryption.private`, `scanner-github-token.private`

All present overlays are automatically discovered and passed in order ahead of `compose.autoupdate.override.yaml` (or explicitly specified via `--compose-files`).

## Manual usage and dry runs

Preview whether a newer digest is available without making any changes:

```sh
node scripts/autoupdate.mjs --check --channel latest --json
node scripts/autoupdate.mjs --dry-run --channel latest
```

Run an immediate update with explicit overlays, backup directory, and SLSA provenance verification:

```sh
node scripts/autoupdate.mjs \
  --channel latest \
  --compose-dir /opt/panoptes \
  --compose-files docker-compose.yml,compose.access.yaml,compose.scanner.yaml \
  --backup-dir /var/lib/panoptes/autoupdate/backups \
  --require-attestation \
  --json
```

### CLI flags reference

| Flag                     | Default                                 | Description                                                             |
| ------------------------ | --------------------------------------- | ----------------------------------------------------------------------- |
| `--dry-run`              | `false`                                 | Inspect remote digests and log planned actions only.                    |
| `--check`                | `false`                                 | Report whether an update is available without mutating state.           |
| `--channel <tag>`        | `latest`                                | GHCR channel tag (`latest`, `main`, `nightly`, or release line `v1.0`). |
| `--pin <tag>`            | _(unset)_                               | Pin one explicit tag (overrides `--channel`).                           |
| `--desk-image <repo>`    | `ghcr.io/eventools-io/panoptes/desk`    | Override the desk OCI image repository to track.                        |
| `--scanner-image <repo>` | `ghcr.io/eventools-io/panoptes/scanner` | Override the optional scanner OCI image repository to track.            |
| `--compose-dir <path>`   | Repository root                         | Host directory containing Compose files and `.env`.                     |
| `--compose-files <list>` | Auto-discovered base plus host overlay  | Comma- or colon-separated Compose files list.                           |
| `--backup-dir <path>`    | `<compose-dir>/backups/autoupdate`      | Destination for verified `pre-update-*.desk.gz` archives.               |
| `--state-dir <path>`     | Same as `--backup-dir`                  | Destination for `rollback-state.json`.                                  |
| `--lock-file <path>`     | `<state-dir>/panoptes-autoupdate.lock`  | Exclusive single-flight lockfile path.                                  |
| `--health-url <url>`     | `http://127.0.0.1:<port>/healthz`       | Health endpoint checked after swap and rollback. See the note below.    |
| `--health-timeout <sec>` | `90`                                    | Seconds to wait for `/healthz` and healthy containers.                  |
| `--require-attestation`  | `false`                                 | Enforce `gh attestation verify` against `--owner eventools-io`.         |
| `--retry-failed`         | `false`                                 | Retry a release now, even if it failed here and is on hold.             |
| `--retain-backups <n>`   | `5`                                     | Minimum recent backups kept when pruning archives over 14 days.         |
| `--min-disk-mb <mb>`     | `1024`                                  | Minimum free disk space in MiB required before image pull and backup.   |
| `--min-disk-pct <pct>`   | `5`                                     | Minimum free disk space percentage required before pull and backup.     |
| `--webhook-url <url>`    | _(unset)_                               | Optional HTTPS webhook URL for sanitized update/rollback summaries.     |
| `--json`                 | `false`                                 | Emit structured JSON event lines for journald or log shippers.          |

The default health address uses `PANOPTES_PORT` from the environment, then from `<compose-dir>/.env`, then `58080`. A saved port that is not valid is skipped with a `saved_port_ignored` warning. `PANOPTES_AUTOUPDATE_HEALTH_URL` or `--health-url` replaces the whole address. Run `--check` with the same options to see the address an update will use.

Timers that setup writes name no address, so they follow the port in `.env`. Timers from an earlier version of setup do name one, and it can be the wrong port. Run setup once with `--autoupdate <channel>` to replace them. On macOS, launchd keeps the arguments of an agent that is already loaded. Before the `launchctl load -w` command that setup prints, run `launchctl unload` with the path of the plist you loaded earlier, usually `~/Library/LaunchAgents/io.eventools.panoptes.autoupdate.plist`.

## Install the hardened systemd timer

Panoptes includes hardened systemd unit templates in [panoptes-autoupdate.service](../infra/systemd/panoptes-autoupdate.service) and [panoptes-autoupdate.timer](../infra/systemd/panoptes-autoupdate.timer). The service enforces `UMask=0077`, `NoNewPrivileges=yes`, `LockPersonality=yes`, `RestrictRealtime=yes`, `ProtectSystem=strict`, `PrivateTmp=yes`, and `ProtectHome=yes`. The timer checks GHCR every 15 minutes with up to 120 seconds of randomized jitter.

1. Copy the unit templates into `/etc/systemd/system/` and adjust `User=`, `Group=`, and `/opt/panoptes` paths to match your host:

```sh
sudo install -m 0644 infra/systemd/panoptes-autoupdate.service /etc/systemd/system/
sudo install -m 0644 infra/systemd/panoptes-autoupdate.timer /etc/systemd/system/
```

2. Optional: create `/opt/panoptes/autoupdate.env` (`mode 0600`) to customize the channel or require SLSA provenance checks:

```sh
PANOPTES_AUTOUPDATE_CHANNEL=latest
PANOPTES_AUTOUPDATE_REQUIRE_ATTESTATION=true
PANOPTES_AUTOUPDATE_MIN_DISK_MB=1024
PANOPTES_AUTOUPDATE_MIN_DISK_PCT=5
# Optional SSRF-guarded HTTPS webhook for sanitized update/rollback JSON summaries (zero secrets in payload)
PANOPTES_AUTOUPDATE_WEBHOOK_URL=https://hooks.example.com/panoptes-updates
```

3. Enable and start the timer, then verify status and logs:

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now panoptes-autoupdate.timer
systemctl list-timers panoptes-autoupdate.timer
journalctl -u panoptes-autoupdate.service -n 50 --no-pager
```

For rootless Docker installations, place both unit files under `~/.config/systemd/user/`, remove `User=`/`Group=`, point `WorkingDirectory` and `ReadWritePaths` to your installation directory, and enable with `systemctl --user enable --now panoptes-autoupdate.timer`.

## Verify image provenance and CycloneDX SBOMs

Every published `ghcr.io/eventools-io/panoptes/desk`, `ghcr.io/eventools-io/panoptes/scanner` and `ghcr.io/eventools-io/panoptes/edr-sensor` digest carries SLSA Build Provenance and CycloneDX SBOM attestations verifiable with the GitHub CLI:

```sh
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk:latest --owner eventools-io
gh attestation verify oci://ghcr.io/eventools-io/panoptes/scanner:latest --owner eventools-io
```

## Manual rollback and forensics

If an automatic rollback occurred, inspect `rollback-state.json` inside `--state-dir` for the recorded `previousDigests`, `backupPath`, `backupSha256`, and `failureReason` (`error` after a failed migration), plus `failureCount` and `nextRetryAt` for the [hold](#hold-after-a-failed-release). To restore any verified pre-update backup into a fresh side-by-side database for inspection, follow [the backup and recovery guide](recovery.md) with `pnpm restore <backup-file> <new-database>`.

Each restore keeps the replaced database as `<db>_failed_<timestamp>`, and the updater never deletes it. Drop these copies once you no longer need them, because each one takes as much disk space as the desk database.
