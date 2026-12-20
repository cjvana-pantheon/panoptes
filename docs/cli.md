# Operator CLI (`panoptes`)

[Documentation](./README.md) / [Setup and upgrades](./setup.md) / [Operations runbook](./operations-runbook.md) / [Auto-updates](./auto-updates.md)

The unified `panoptes` CLI (`scripts/panoptes-cli.mjs`) provides a single zero-dependency Node.js 24 entry point for host diagnostics, live status checks, redacted MCP client configuration snippets, and operator maintenance commands. It invokes external runtimes and forwarded scripts solely with explicit argument arrays (zero shell interpolation) and never prints secret values.

## Invoke the CLI

From a repository checkout, run `panoptes` through pnpm or Node.js directly:

```sh
pnpm panoptes --help
pnpm panoptes --version
node scripts/panoptes-cli.mjs doctor --dir ~/.local/share/panoptes
```

When installed via the package `bin` entry (`"panoptes": "./scripts/panoptes-cli.mjs"`), invoke `panoptes` directly on your `PATH`.

## Subcommand reference

| Subcommand                                                                                                                 | Target or behavior                                                                                                                                                                                        |
| -------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `panoptes doctor [--dir <path>] [--health-url <url>] [--json]`                                                             | Runs read-only runtime, permission, secret hygiene, Compose, `/healthz`, and scheduled timer checks.                                                                                                      |
| `panoptes status [--dir <path>] [--health-url <url>] [--json]`                                                             | Prints a concise snapshot of Node.js, container runtime, running Compose containers, and `/healthz`.                                                                                                      |
| `panoptes mcp-config [--port <port>] [--format claude\|codex\|cursor\|json]`                                               | Prints redacted Streamable HTTP MCP client snippets for `http://127.0.0.1:<port>/mcp`.                                                                                                                    |
| `panoptes scan [--dir <path>] [--engines <list>] [--base-ref <ref>] [--sarif <file>] [--attack-delta-out <file>] [--json]` | Runs any subset or all 5 flagship native deterministic analyzers (`agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc`) locally or in CI and emits merged SARIF 2.1.0 / JSON reports. |
| `panoptes install [args...]`                                                                                               | Forwards arguments verbatim to `scripts/install-wizard.mjs` ([setup](./setup.md)).                                                                                                                        |
| `panoptes autoupdate [args...]`                                                                                            | Forwards arguments verbatim to `scripts/autoupdate.mjs` ([auto-updates](./auto-updates.md)).                                                                                                              |
| `panoptes backup [args...]`                                                                                                | Forwards arguments verbatim to `scripts/backup.mjs` ([recovery](./recovery.md)).                                                                                                                          |
| `panoptes restore [args...]`                                                                                               | Forwards arguments verbatim to `scripts/restore.mjs` ([recovery](./recovery.md)).                                                                                                                         |
| `panoptes demo [args...]`                                                                                                  | Forwards arguments verbatim to `scripts/demo-seed.mjs` (requires `PANOPTES_DEMO_SEED=true`).                                                                                                              |
| `panoptes sarif [args...]`                                                                                                 | Forwards arguments verbatim to `scripts/panoptes-sarif-gate.mjs` ([GitHub Action](./github-action.md)).                                                                                                   |
| `panoptes dogfood [args...]`                                                                                               | Forwards arguments verbatim to `scripts/panoptes-dogfood.mjs` ([defensive security dogfooding](./security-dogfooding.md)).                                                                                |
| `panoptes --version` / `panoptes --help`                                                                                   | Prints the CLI version or usage summary and exits `0`.                                                                                                                                                    |

## Read-only host diagnostics (`panoptes doctor`)

`panoptes doctor` inspects a local or self-hosted installation without modifying files, containers, or databases. It reports every check with an explicit status (`pass`, `warn`, `fail`, or `not_run`). A check that did not run is never reported as a pass.

- **Exit code `0`:** Zero checks failed (`pass`, `warn`, or `not_run` only).
- **Exit code `1`:** One or more checks failed.
- **Exit code `2`:** Invalid CLI flag, port, or URL argument.

```sh
# Human-readable diagnostic report for an installer-managed host:
pnpm panoptes doctor --dir ~/.local/share/panoptes

# Machine-readable JSON report for automation and CI checks:
pnpm panoptes doctor --dir ~/.local/share/panoptes --health-url http://127.0.0.1:8080/healthz --json
```

### Diagnostic checks

| Check ID            | What it verifies                                                                                                                                                                                                                                                                | Pass / Warn / Fail / Not run behavior                                                                                                                                                               |
| ------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `node-runtime`      | Verifies the active Node.js runtime is `>=24`.                                                                                                                                                                                                                                  | `pass` on Node.js 24+; `fail` below 24.                                                                                                                                                             |
| `container-runtime` | Probes `docker` (`docker compose` + daemon), `podman` (`podman compose` or `podman-compose`), `nerdctl` (`nerdctl compose`), or bare-metal fallback in priority order.                                                                                                          | `pass` when a runtime is reachable (or bare-metal without Compose files); `warn` when Compose files exist or a daemon check failed and bare-metal fallback is active.                               |
| `file-permissions`  | Checks `.env`, `worker.env`, `scanner.env` (mode `0600`), `secrets/` directory (mode `0700`), and regular files under `secrets/` plus root `*.private` files (mode `0400` or `0600`, zero group/world access).                                                                  | `pass` when all inspected files meet owner-only permissions; `warn` when no env or secret files exist; `fail` on group/world-accessible modes, symlinks, or missing `--dir`; `not_run` on Windows.  |
| `secret-hygiene`    | Scans key names only in `.env`, `worker.env`, and `scanner.env` (never prints or retains values) for `PANOPTES_OPENROUTER_KEY`, `PANOPTES_ANTHROPIC_KEY`, `PANOPTES_OPENAI_KEY`, `PANOPTES_GEMINI_KEY`, `PANOPTES_OIDC_CLIENT_SECRET`, and `PANOPTES_MODEL_KEY_ENCRYPTION_KEY`. | `pass` when zero forbidden raw secret keys exist; `fail` when any raw secret key is placed in an env file instead of a mode `0400` secret file (`*_FILE`); `not_run` when no env files are present. |
| `compose-config`    | Resolves `COMPOSE_FILE` (environment or `.env`) or default Compose base plus local overlays and executes `<runtime> compose ... config -q`.                                                                                                                                     | `pass` when Compose validates cleanly; `fail` when validation fails or configured files are missing; `not_run` when no Compose files exist or no compose binary is present.                         |
| `healthz`           | Sends an HTTP `GET` request (no redirects, 5-second timeout) to `--health-url`, `PANOPTES_HEALTH_URL`, `PANOPTES_PORT`, `.env` `PANOPTES_PORT`, or default `http://127.0.0.1:8080/healthz`.                                                                                     | `pass` on HTTP `200` JSON with `ok: true` (reporting applied migration count and latency); `fail` on non-200 status, malformed response, or unreachable endpoint.                                   |
| `timers`            | On Linux, checks `systemctl --user is-active panoptes-autoupdate.timer` and `panoptes-backup.timer`. On macOS, checks `~/Library/LaunchAgents/io.eventools.panoptes.{autoupdate,backup}.plist` presence.                                                                        | `pass` when both timers or plists are active/present; `warn` when one or both are inactive/absent (manual maintenance); `not_run` on unsupported platforms.                                         |

## Quick status snapshot (`panoptes status`)

Use `panoptes status` for a fast operational check of the runtime, Compose service states, and `/healthz` readiness without running the full permission and Compose validation sweep:

```sh
pnpm panoptes status --health-url http://127.0.0.1:8080/healthz
pnpm panoptes status --json
```

`panoptes status` exits `0` when Node.js `>=24` and `/healthz` responds HTTP `200` with `ok: true`, and `1` otherwise.

## Native deterministic scanner (`panoptes scan`)

Run Panoptes's 5 flagship native deterministic analyzers directly against any local repository or pull request diff without starting PostgreSQL or Docker:

```sh
# Run all 5 flagship native analyzers and export a merged SARIF 2.1.0 report:
pnpm panoptes scan --dir . \
  --engines agent-guard,auth-parity,intent-drift,attack-delta,hndl-pqc \
  --base-ref origin/main \
  --sarif panoptes-native.sarif \
  --attack-delta-out attack-delta.json

# Run offline repository checks without a git base ref (JSON summary output):
pnpm panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc --json
```

| Flag                        | Purpose                                                                                                                                       |
| --------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------- |
| `--dir <path>`              | Target repository directory to scan (defaults to the current working directory).                                                              |
| `--engines <list>`          | Comma-separated native engines to run: `agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc` (defaults to all applicable). |
| `--base-ref <git-ref>`      | Base Git ref used to compute PR diffs, lockfile before/after pairs (`intent-drift`), and baseline graphs (`attack-delta`).                    |
| `--sarif <path>`            | Writes merged SARIF 2.1.0 findings across all executed native engines (compatible with `panoptes sarif` and GitHub Code Scanning).            |
| `--attack-delta-out <path>` | Writes the structured JSON Attack-Path Delta report for downstream gating with `panoptes sarif --attack-delta`.                               |
| `--json`                    | Prints a machine-readable JSON summary to stdout.                                                                                             |

## Redacted MCP client snippets (`panoptes mcp-config`)

Generate ready-to-paste Streamable HTTP MCP client configurations pointing at your loopback listener (`http://127.0.0.1:<port>/mcp`). Every snippet uses the literal `<PASTE_TOKEN_FROM_/tokens>` placeholder and never embeds real credentials. Create a least-privilege expiring token (start with `read`) in Panoptes at `/tokens` before replacing the placeholder; see [integrations and permissions](./api.md) and [agent operating guide](./agents.md).

```sh
# Claude Code (.mcp.json and CLI registration command):
pnpm panoptes mcp-config --port 8080 --format claude

# Codex CLI (~/.codex/config.toml):
pnpm panoptes mcp-config --port 8080 --format codex

# Cursor (.cursor/mcp.json):
pnpm panoptes mcp-config --port 8080 --format cursor

# Combined JSON bundle for all supported clients (default):
pnpm panoptes mcp-config --port 58081 --format json
```

On shared installations behind any external access gateway or OIDC SSO ([universal access gateways](./access-gateways.md) -- Tailscale Serve, Cloudflare Access, reverse proxy forward-auth, OIDC SSO, or Gateway JWT), point `--port` at the private loopback client listener (`PANOPTES_ACCESS_CLIENT_PORT` / `PANOPTES_CLIENT_PORT`: default `58081` in Compose / `compose.access.yaml`, or `8081` when configured by the interactive setup wizard).
