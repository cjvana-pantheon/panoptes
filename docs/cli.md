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

| Subcommand                                                                                                                                                                                                                             | Target or behavior                                                                                                                                                                                                                                                                                                   |
| -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `panoptes doctor [--dir <path>] [--health-url <url>] [--json]`                                                                                                                                                                         | Runs read-only runtime, permission, secret hygiene, Compose, service state, `/healthz`, and scheduled timer checks.                                                                                                                                                                                                  |
| `panoptes status [--dir <path>] [--health-url <url>] [--json]`                                                                                                                                                                         | Prints a concise snapshot of Node.js, container runtime, Compose service states, and `/healthz`.                                                                                                                                                                                                                     |
| `panoptes mcp test [--url <url>] [--port <port>] [--token-file <path>] [--origin <origin>] [--json]`                                                                                                                                   | Runs a strictly read-only Streamable HTTP MCP probe (`initialize` + `tools/list`) with server/tool breakdown, latency, and HTTP 401/403 troubleshooting.                                                                                                                                                             |
| `panoptes mcp config [--topology local\|tailscale\|kubernetes\|ssh] [--port <port>] [--public-url <url>] [--format claude\|codex\|cursor\|json]`                                                                                       | Prints redacted MCP client snippets (default private client port `8090` for dual-listener setups), public-vs-private port guidance, and OS secret-store recipes. Alias: `panoptes mcp-config`.                                                                                                                       |
| `panoptes scan [--dir <path>] [--engines <list>] [--base-ref <ref>] [--diff <ref> \| --staged] [--format sarif\|json\|markdown\|pr-markdown\|table] [--summary-markdown <file>] [--fail-on-partial-engine]`                            | Runs any subset or all 5 flagship native deterministic analyzers (`agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc`) locally or in CI with diff scoping and SARIF/JSON/Markdown/PR-Markdown/table output.                                                                                     |
| `panoptes fix-preview (--sarif <file> \| --json <findings.json>) [--format markdown\|json]`                                                                                                                                            | Builds a strictly read-only, zero-LLM deterministic remediation playbook and patch preview offline with shared-fix grouping and sanitized commands ([remediation recipes](./remediation-recipes.md)).                                                                                                                |
| `panoptes waf-suggest (--sarif <file> \| --json <findings.json>) [--provider all\|cloudflare\|aws_waf\|modsecurity\|nginx\|cloud_armor\|fastly\|envoy] [--ticket] [--tracker generic\|github\|jira\|linear] [--format markdown\|json]` | Generates strictly offline, zero-LLM **Temporary WAF Mitigation** rule previews across 7 native providers with honest Not Applicable explanations, mandatory paired root-cause remediation follow-up blueprints, and optional copyable remediation tickets and 4-step post-fix WAF retirement runbooks (`--ticket`). |
| `panoptes waf-simulate (--input <file> \| --sarif <file> \| --json <findings.json>) [--provider cloudflare\|aws_waf\|modsecurity\|nginx\|cloud_armor\|fastly\|envoy] [--format markdown\|json]`                                        | Runs strictly offline deterministic dry-run payload and bypass simulations against benign/evasion corpora, checks provider rule/WCU/byte budgets, and consolidates duplicate findings with a unified remediation sprint plan.                                                                                        |
| `panoptes replay [--scenario <id>] [--format markdown\|json]`                                                                                                                                                                          | Runs Panoptes's deterministic 10-scenario cross-layer purple-team detection replay harness (SIEM + eBPF EDR + Behavioral ML v2 + Attack Stories + WAF dry-run) offline and prints the validation scorecard (100% TPR / 0% FPR).                                                                                      |
| `panoptes vex import <file.json> [--dry-run] [--url <url>] [--token-file <path>] [--json]`                                                                                                                                             | Validates OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX JSON strictly offline first, then uploads to `vex.import` when `--url` or `PANOPTES_URL` is set (advisory provenance only; never auto-closes findings).                                                                                                            |
| `panoptes vex list [--url <url>] [--token-file <path>] [--vuln-id <id>] [--status <status>] [--include-revoked] [--limit <n>] [--json]`                                                                                                | Lists imported OpenVEX and CycloneDX VEX statements and correlated active finding counts from a Panoptes server via `vex.list`.                                                                                                                                                                                      |
| `panoptes install [args...]`                                                                                                                                                                                                           | Forwards arguments verbatim to `scripts/install-wizard.mjs` ([setup](./setup.md)).                                                                                                                                                                                                                                   |
| `panoptes autoupdate [args...]`                                                                                                                                                                                                        | Forwards arguments verbatim to `scripts/autoupdate.mjs` ([auto-updates](./auto-updates.md)).                                                                                                                                                                                                                         |
| `panoptes backup [args...]`                                                                                                                                                                                                            | Forwards arguments verbatim to `scripts/backup.mjs` ([recovery](./recovery.md)).                                                                                                                                                                                                                                     |
| `panoptes db-upgrade [args...]`                                                                                                                                                                                                        | Forwards arguments verbatim to `scripts/db-upgrade.mjs` ([move to PostgreSQL 19](./operations-runbook.md#move-compose-data-to-postgresql-19)).                                                                                                                                                                       |
| `panoptes restore [args...]`                                                                                                                                                                                                           | Forwards arguments verbatim to `scripts/restore.mjs` ([recovery](./recovery.md)).                                                                                                                                                                                                                                    |
| `panoptes demo [args...]`                                                                                                                                                                                                              | Forwards arguments verbatim to `scripts/demo-seed.mjs` (requires `PANOPTES_DEMO_SEED=true`).                                                                                                                                                                                                                         |
| `panoptes sarif [args...]`                                                                                                                                                                                                             | Forwards arguments verbatim to `scripts/panoptes-sarif-gate.mjs` ([GitHub Action](./github-action.md)).                                                                                                                                                                                                              |
| `panoptes ci-gate (policy \| audit) [args...]`                                                                                                                                                                                         | Inspects remote Panoptes CI policies and monthly LLM budgets (`ci_gate.policy_get`), or triggers and polls budgeted `cloudflare/security-audit-skill` PR diff audits (`ci_gate.audit_request` / `ci_gate.audit_status`).                                                                                             |
| `panoptes dogfood [args...]`                                                                                                                                                                                                           | Forwards arguments verbatim to `scripts/panoptes-dogfood.mjs` ([defensive security dogfooding](./security-dogfooding.md)).                                                                                                                                                                                           |
| `panoptes --version` / `panoptes --help`                                                                                                                                                                                               | Prints the CLI version or usage summary and exits `0`.                                                                                                                                                                                                                                                               |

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

| Check ID            | What it verifies                                                                                                                                                                                                                                                                                                                                                                         | Pass / Warn / Fail / Not run behavior                                                                                                                                                                                                                                                      |
| ------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `node-runtime`      | Verifies the active Node.js runtime is `>=24`.                                                                                                                                                                                                                                                                                                                                           | `pass` on Node.js 24+; `fail` below 24.                                                                                                                                                                                                                                                    |
| `container-runtime` | Probes `docker` (`docker compose` + daemon), `podman` (`podman compose` or `podman-compose`), `nerdctl` (`nerdctl compose`), or bare-metal fallback in priority order.                                                                                                                                                                                                                   | `pass` when a runtime is reachable (or bare-metal without Compose files); `warn` when Compose files exist or a daemon check failed and bare-metal fallback is active.                                                                                                                      |
| `file-permissions`  | Checks `.env`, `worker.env`, `scanner.env` (mode `0600`), `secrets/` directory (mode `0700`), and regular files under `secrets/` plus root `*.private` files (mode `0400` or `0600`, zero group/world access).                                                                                                                                                                           | `pass` when all inspected files meet owner-only permissions; `warn` when no env or secret files exist; `fail` on group/world-accessible modes, symlinks, or missing `--dir`; `not_run` on Windows.                                                                                         |
| `secret-hygiene`    | Scans key names only in `.env`, `worker.env`, and `scanner.env` (never prints or retains values) for `PANOPTES_OPENROUTER_KEY`, `PANOPTES_ANTHROPIC_KEY`, `PANOPTES_OPENAI_KEY`, `PANOPTES_GEMINI_KEY`, `PANOPTES_OIDC_CLIENT_SECRET`, and `PANOPTES_MODEL_KEY_ENCRYPTION_KEY`.                                                                                                          | `pass` when zero forbidden raw secret keys exist; `fail` when any raw secret key is placed in an env file instead of a mode `0400` secret file (`*_FILE`); `not_run` when no env files are present.                                                                                        |
| `compose-config`    | Resolves `COMPOSE_FILE` (environment or `.env`) or default Compose base plus local overlays and executes `<runtime> compose ... config -q`.                                                                                                                                                                                                                                              | `pass` when Compose validates cleanly; `fail` when validation fails or configured files are missing (text that Compose quotes from `.env` is hidden); `not_run` when no Compose files exist or no compose binary is present.                                                               |
| `containers`        | Runs `<runtime> compose ... ps --all` and reads the state and health of `db`, `api` and `worker`, plus `scanner` when `COMPOSE_PROFILES` or `compose.scanner.yaml` enables it. A running `scanner` or `edr-sensor` is checked as well. `/healthz` covers the API alone. The command it prints for a missing service starts only that service, with the image digests the updater pinned. | `pass` when all are up; `fail` when one is missing, exited, paused, restarting or unhealthy, or `migrate` ended with an error; `warn` while one starts, when Compose cannot list the containers, or when it runs neither `api` nor `worker`; `not_run` without Compose files or a runtime. |
| `healthz`           | Sends an HTTP `GET` request (no redirects, 5-second timeout) to `--health-url`, `PANOPTES_HEALTH_URL`, `PANOPTES_PORT`, `.env` `PANOPTES_PORT`, or default `http://127.0.0.1:8080/healthz`.                                                                                                                                                                                              | `pass` on HTTP `200` JSON with `ok: true` (reporting applied migration count and latency); `fail` on non-200 status, malformed response, or unreachable endpoint.                                                                                                                          |
| `timers`            | On Linux, checks `systemctl --user is-active panoptes-autoupdate.timer` and `panoptes-backup.timer`. On macOS, checks `~/Library/LaunchAgents/io.eventools.panoptes.{autoupdate,backup}.plist` presence.                                                                                                                                                                                 | `pass` when both timers or plists are active/present; `warn` when one or both are inactive/absent (manual maintenance); `not_run` on unsupported platforms.                                                                                                                                |

## Quick status snapshot (`panoptes status`)

Use `panoptes status` for a fast operational check of the runtime, Compose service states, and `/healthz` readiness without running the full permission and Compose validation sweep:

```sh
pnpm panoptes status --health-url http://127.0.0.1:8080/healthz
pnpm panoptes status --json
```

`panoptes status` exits `0` when Node.js is `>=24`, `/healthz` responds HTTP `200` with `ok: true`, and the [`containers` check](#diagnostic-checks) does not fail. It exits `1` otherwise, so a stopped or unhealthy worker fails the command even while the API answers. The output names the service and the log or start command to run next.

## Native deterministic scanner (`panoptes scan`)

Run Panoptes's 5 flagship native deterministic analyzers directly against any local repository or pull request diff without starting PostgreSQL or Docker:

```sh
# Run all 5 flagship native analyzers and export SARIF 2.1.0, Attack-Path Delta, and Markdown summary:
pnpm panoptes scan --dir . \
  --engines agent-guard,auth-parity,intent-drift,attack-delta,hndl-pqc \
  --base-ref origin/main \
  --sarif panoptes-native.sarif \
  --attack-delta-out attack-delta.json \
  --summary-markdown panoptes-summary.md \
  --fail-on-partial-engine

# Fast pre-push local diff scan against origin/main or staged changes with PR Markdown output:
pnpm panoptes scan --dir . --diff origin/main --format pr-markdown --fail-on high
pnpm panoptes scan --dir . --staged --fail-on high

# Emit SARIF 2.1.0 or sanitized Markdown directly to stdout:
pnpm panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc --format sarif
pnpm panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc --format markdown
pnpm panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc --format pr-markdown

# Run offline repository checks with JSON summary output:
pnpm panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc --format json
```

| Flag                                                 | Purpose                                                                                                                                                                                              |
| ---------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--dir <path>`                                       | Target repository directory to scan (defaults to the current working directory).                                                                                                                     |
| `--engines <list>`                                   | Comma-separated native engines to run: `agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc` (defaults to all applicable).                                                        |
| `--base-ref <git-ref>`                               | Base Git ref used to compute PR diffs, lockfile before/after pairs (`intent-drift`), and baseline graphs (`attack-delta`).                                                                           |
| `--diff <git-ref>`                                   | Scopes local scan findings to files changed vs `<git-ref>` (using safe arg-array `git diff --name-only --diff-filter=ACMR`), always retaining lockfile/manifest findings when a lockfile changes.    |
| `--staged`                                           | Scopes local scan findings to git staged files (`git diff --cached --name-only --diff-filter=ACMR`) with an immediate empty-diff fast path when nothing is staged. Cannot be combined with `--diff`. |
| `--format sarif\|json\|markdown\|pr-markdown\|table` | Controls stdout format: `table` (default), `json`, `markdown`, `pr-markdown` (sticky `<!-- panoptes-pr-gate -->` PR gate report with fix hints and `<details>` overflow), or `sarif` (SARIF 2.1.0).  |
| `--include-fix-hints` / `--no-include-fix-hints`     | Controls deterministic zero-LLM suggested fix hints (from `packages/core/src/remediation-recipes.ts`) in `pr-markdown` output (enabled by default).                                                  |
| `--sarif <path>`                                     | Writes merged SARIF 2.1.0 findings across all executed native engines (compatible with `panoptes sarif` and GitHub Code Scanning).                                                                   |
| `--summary-markdown <path>`                          | Writes a strictly sanitized Markdown summary table (severity counts, engine coverage, partial-engine warning, and top findings with `file:line`).                                                    |
| `--github-step-summary`                              | Appends the sanitized Markdown summary table to `$GITHUB_STEP_SUMMARY` when set in CI.                                                                                                               |
| `--fail-on <level>`                                  | Fails with exit code `1` when findings meet or exceed `critical`, `high`, `medium`, or `low` (`none` disables severity failure).                                                                     |
| `--fail-on-partial-engine`                           | Fails with exit code `1` when any requested engine fails or reports `not_run` so CI never greenwashes incomplete coverage.                                                                           |
| `--attack-delta-out <path>`                          | Writes the structured JSON Attack-Path Delta report for downstream gating with `panoptes sarif --attack-delta`.                                                                                      |
| `--json`                                             | Alias for `--format json`; prints a machine-readable JSON summary (including `changed_files_scanned` when `--diff` or `--staged` is active) to stdout.                                               |

## Deterministic remediation preview (`panoptes fix-preview`)

Generate a strictly read-only, zero-LLM remediation playbook and patch preview offline from any SARIF 2.1.0 report or Panoptes findings JSON file. `panoptes fix-preview` groups shared dependency upgrades and recurring rule fixes across lockfiles and paths without hiding any individual affected file path, assigns breaking-change risk badges (`safe_drop_in`, `minor_upgrade`, `requires_migration_testing`), enforces strict package/version command-safety allowlists, and never modifies repository files automatically. See [deterministic remediation recipes](./remediation-recipes.md) for the full domain catalog and programmatic `@panoptes/core` API.

```sh
# Generate a grouped Markdown remediation playbook from a SARIF 2.1.0 report:
pnpm panoptes fix-preview --sarif panoptes-native.sarif

# Emit machine-readable JSON remediation groups and verification steps:
pnpm panoptes fix-preview --sarif panoptes-native.sarif --format json

# Preview recipes from a Panoptes findings JSON export:
pnpm panoptes fix-preview --json findings.json --format markdown
```

| Flag                        | Purpose                                                                                |
| --------------------------- | -------------------------------------------------------------------------------------- |
| `--sarif <file>`            | Input SARIF 2.1.0 document (for example output from `panoptes scan --sarif <file>`).   |
| `--json <findings.json>`    | Input findings JSON array or object with `findings`, `results`, or `items`.            |
| `--format markdown \| json` | Selects Markdown playbook output (default) or structured JSON remediation plan output. |

- **Exit code `0`:** Input parsed and advisory remediation playbook printed to stdout.
- **Exit code `2`:** Invalid CLI flag, missing or unreadable input file, malformed JSON, or invalid SARIF structure.

## Temporary WAF mitigation preview (`panoptes waf-suggest`)

Generate strictly offline, zero-LLM temporary WAF and edge rule suggestions from any SARIF 2.1.0 report or Panoptes findings JSON file. `panoptes waf-suggest` performs zero network calls, zero mutations, and rejects `--token` arguments (exit `2`). Every output prominently displays the **Temporary Mitigation Only (Not a Remediation)** disclaimer, reports honest **Not Applicable** counts and explanations for non-HTTP findings, emits both Audit/Log and Enforce/Block rule expressions with false-positive risk, coverage gaps, and severity-bounded TTLs across selected providers (all 7 native providers), pairs every finding with a **Mandatory Root-Cause Remediation Follow-Up** blueprint, and optionally outputs copyable Jira / GitHub / Linear root-cause remediation tickets with a 4-step post-fix WAF retirement runbook (`--ticket`). See [Behavioral ML, WAF mitigations, eBPF EDR, and SIEM](./behavioral-edr-siem.md#smart-multi-vendor-waf-mitigations-and-remediation-follow-ups).

```sh
# Preview temporary WAF rules across all 7 native providers in Markdown:
pnpm panoptes waf-suggest --sarif panoptes-native.sarif

# Target a single WAF provider and include a copyable Jira remediation ticket + 4-step retirement runbook:
pnpm panoptes waf-suggest --sarif panoptes-native.sarif --provider cloudflare --ticket --tracker jira --format markdown

# Emit machine-readable JSON suggestions (including Fastly VCL or Envoy / Istio) and follow-up blueprints:
pnpm panoptes waf-suggest --json findings.json --provider fastly --format json
```

| Flag                                                                                                | Purpose                                                                                                                            |
| --------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------- |
| `--sarif <file>`                                                                                    | Input SARIF 2.1.0 document (for example output from `panoptes scan --sarif <file>`).                                               |
| `--json <findings.json>`                                                                            | Input findings JSON array or object with `findings`, `results`, or `items`.                                                        |
| `--provider all \| cloudflare \| aws_waf \| modsecurity \| nginx \| cloud_armor \| fastly \| envoy` | Filters generated provider rule snippets across all 7 native providers (`all` default).                                            |
| `--ticket`                                                                                          | Emits copyable root-cause remediation ticket Markdown and a 4-step post-fix WAF retirement runbook alongside each mitigation plan. |
| `--tracker generic \| github \| jira \| linear`                                                     | Selects issue-tracker formatting for `--ticket` (`generic` default).                                                               |
| `--format markdown \| json`                                                                         | Selects pure-ASCII Markdown report output (default) or structured JSON output.                                                     |

- **Exit code `0`:** Input parsed and temporary WAF mitigation previews plus root-cause follow-up blueprints printed to stdout.
- **Exit code `2`:** Invalid CLI flag, forbidden `--token` flag, missing or unreadable input file, malformed JSON, or invalid SARIF structure.

## Offline WAF rule simulation and consolidation (`panoptes waf-simulate`)

Run strictly offline, zero-LLM dry-run simulations of candidate temporary WAF rules against inert attack-evasion vectors and a benign false-positive traffic corpus, check provider rule capacity/WCU/byte budgets, and consolidate duplicate findings sharing attack class, host, and route prefix into minimal provider rule groups paired with a unified root-cause remediation sprint plan. Like `waf-suggest`, `panoptes waf-simulate` performs zero network calls, zero mutations, and rejects `--token` arguments (exit `2`).

```sh
# Simulate temporary Envoy / Istio rules and print consolidated groups + sprint plan in Markdown:
pnpm panoptes waf-simulate --input panoptes-native.sarif --provider envoy

# Simulate AWS WAFv2 rules and emit structured JSON (coverage, bypass risks, WCU budget, consolidation):
pnpm panoptes waf-simulate --sarif panoptes-native.sarif --provider aws_waf --format json
```

| Flag                                                                                         | Purpose                                                                                           |
| -------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------- |
| `--input <file>`                                                                             | Input SARIF 2.1.0 or findings JSON file (auto-detected).                                          |
| `--sarif <file>`                                                                             | Explicit SARIF 2.1.0 input file (mutually exclusive with `--input` and `--json <findings.json>`). |
| `--json <findings.json>`                                                                     | Explicit findings JSON input file (mutually exclusive with `--input` and `--sarif`).              |
| `--provider cloudflare \| aws_waf \| modsecurity \| nginx \| cloud_armor \| fastly \| envoy` | Target WAF provider for dry-run rule simulation, bypass analysis, and capacity/WCU/byte budgets.  |
| `--format markdown \| json`                                                                  | Selects pure-ASCII Markdown report output (default) or structured JSON output.                    |

- **Exit code `0`:** Simulation and consolidation completed and printed to stdout.
- **Exit code `2`:** Invalid CLI flag, forbidden `--token` flag, missing or unreadable input file, malformed JSON, or invalid SARIF structure.

## Purple-team cross-layer detection replay (`panoptes replay`)

Run Panoptes's deterministic, strictly defensive 10-scenario purple-team cross-layer detection replay harness (`packages/core/src/detection-replay.ts`) offline to validate SIEM parsing and correlation (38 rules), eBPF kernel EDR detection (22 rules), Behavioral ML v2 (`panoptes-behavioral-v2.0.0`, 48 features / 16 classes / 3-member calibrated ensemble + Mahalanobis OOD), cross-layer attack stories, and WAF dry-run simulation with zero network calls and zero LLM spend.

The 10 built-in scenarios cover 8 cross-layer attack chains (`sqli_waf_bypass_to_edr_shell`, `imds_ssrf_to_cloud_iam_takeover`, `dns_tunnel_and_c2_jitter_beacon`, `credential_stuffing_to_impossible_travel`, `container_escape_memfd_and_ebpf_rootkit`, `ai_agent_mcp_secret_harvest`, `scm_branch_bypass_supply_chain_push`, `slow_burn_insider_off_hours_exfil`) and 2 hard-negative operational benign baselines (`ci_bot_benign_hard_negative`, `sre_break_glass_benign_hard_negative`) verifying 100% TPR / 0% FPR.

```sh
# Run all 10 purple-team scenarios and print the Markdown validation scorecard:
pnpm panoptes replay --format markdown

# Replay a single cross-layer scenario and emit structured JSON:
pnpm panoptes replay --scenario sqli_waf_bypass_to_edr_shell --format json
```

| Flag                        | Purpose                                                                                             |
| --------------------------- | --------------------------------------------------------------------------------------------------- |
| `--scenario <id>`           | Filters replay to one or more comma-separated scenario IDs (omitting runs all 10 scenarios).        |
| `--format markdown \| json` | Selects Markdown scorecard output (default) or structured JSON output (`--json` shorthand allowed). |

- **Exit code `0`:** All replayed scenarios passed their expected detection and false-positive assertions.
- **Exit code `1`:** One or more replayed scenarios failed an expected assertion.
- **Exit code `2`:** Invalid CLI flag, unknown scenario ID, or forbidden `--token` argument.

## Remote CI policy and budgeted PR audit (`panoptes ci-gate`)

Inspect a repository's resolved remote CI gate policy, active unexpired Risk Exceptions, VEX `not_affected` advisories, and monthly LLM budget status, or trigger and wait on a budgeted `cloudflare/security-audit-skill` PR diff audit directly from the CLI. Target repositories never store LLM provider API keys: every request authenticates strictly with a scoped Panoptes bearer token (read only from `--token-file <path>`, `PANOPTES_TOKEN`, or `PANOPTES_MCP_TOKEN`; raw `--token` CLI arguments are rejected with exit `2`) over HTTPS (loopback `http://127.0.0.1` and `http://localhost` are permitted for local tests only).

```sh
# Print the resolved remote CI gate policy and monthly budget status for a repository:
PANOPTES_TOKEN="<run-token>" pnpm panoptes ci-gate policy \
  --repo owner/repo \
  --url https://panoptes.example.com

# Machine-readable JSON policy snapshot:
pnpm panoptes ci-gate policy \
  --repo owner/repo \
  --url https://panoptes.example.com \
  --token-file ~/.config/panoptes/run.token \
  --json

# Trigger and wait for a budgeted cloudflare/security-audit-skill PR diff audit:
PANOPTES_TOKEN="<run-token>" pnpm panoptes ci-gate audit \
  --repo owner/repo \
  --branch feat/auth-refresh \
  --base-branch main \
  --diff-base origin/main \
  --head-sha "$(git rev-parse HEAD)" \
  --pr 42 \
  --wait \
  --url https://panoptes.example.com
```

| Subcommand and flags                                                                                  | Purpose                                                                                                                                                                                                                                                                                                                                                                                                                  |
| ----------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `ci-gate policy --repo <owner/repo> [--url <url>] [--token-file <path>] [--json]`                     | Calls `ci_gate.policy_get` and prints effective deterministic engines, severity threshold, Risk Exception / VEX policy, trigger mode, 3-tier spend caps, and `$0` local `llama.cpp`/Ollama status.                                                                                                                                                                                                                       |
| `ci-gate audit --repo <owner/repo> --branch <head> --base-branch <base> [--diff-base <ref>] [--wait]` | Computes canonical changed files and SHA-256 diff hash locally (when `--diff-base` is provided), calls `ci_gate.audit_request`, and polls `ci_gate.audit_status` with bounded backoff when `--wait` is set. Add `--head-sha <sha>` to tie the verdict to that commit: without it the desk can't tell which commit you mean, and it reuses a result only when the scanner reviewed the commit that run was requested for. |
| `--pr <number>`, `--label <name>`, `--is-fork`, `--has-risk-signal`, `--force-mode policy\|request`   | Supplies PR context to the desk's trigger policy (desk `off` mode and fork protection always remain authoritative).                                                                                                                                                                                                                                                                                                      |
| `--timeout-seconds <n>`                                                                               | Maximum wait duration when `--wait` is set (default `300`). Timeouts fail open as `advisory` (`exit 0`) with a clear warning.                                                                                                                                                                                                                                                                                            |

- **Exit code `0`:** Policy fetched, or audit passed, skipped, cached (`$0.00`), advisory, budget-capped, or timed out fail-open.
- **Exit code `1`:** Audit returned a blocking `verdict: "fail"` (two-pass verified `confirmed` finding meeting `llm_audit_block_on`), or remote HTTP/network failure.
- **Exit code `2`:** Invalid CLI flag, non-HTTPS remote URL, invalid git `--diff-base` ref, missing token, or forbidden `--token` argument.

## Inbound VEX validation and ingestion (`panoptes vex`)

Validate OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX JSON documents strictly offline (max 2 MiB, max 500 statements, zero network fetches, mandatory justification or impact statement for `not_affected`), then optionally upload them to `vex.import` or inspect imported statements with `vex.list`. Vendor VEX statements are strictly advisory provenance and never auto-close findings.

```sh
# Offline validation only (zero network traffic):
pnpm panoptes vex import advisory.openvex.json --dry-run

# Validate offline first, then upload to a running Panoptes server:
PANOPTES_TOKEN="<triage-token>" pnpm panoptes vex import advisory.openvex.json --url http://127.0.0.1:58080

# List active imported VEX statements correlated with a CVE:
PANOPTES_TOKEN="<read-token>" pnpm panoptes vex list --url http://127.0.0.1:58080 --vuln-id CVE-2026-1001
```

Bearer tokens are read ONLY from `--token-file <path>`, `PANOPTES_TOKEN`, or `PANOPTES_MCP_TOKEN` (never `--token`).

## Live read-only MCP probe (`panoptes mcp test`)

Verify a running Streamable HTTP `/mcp` endpoint without triggering any mutating tools. `panoptes mcp test` sends strictly read-only JSON-RPC `initialize` (with `MCP-Protocol-Version: 2025-11-25` and `Accept: application/json, text/event-stream`) followed by `tools/list`, then prints server identity (`name`, `version`), negotiated protocol version, discovered tool counts (read-only vs write breakdown), per-step latency in milliseconds, and actionable troubleshooting for HTTP `401` and `403` errors.

Bearer tokens are read ONLY from `--token-file <path>`, `PANOPTES_MCP_TOKEN`, or `PANOPTES_TOKEN`. Raw secret tokens on CLI arguments (`--token`) are explicitly rejected (exit `2`) so credentials never appear in process listings, and token values are never printed in output or error diagnostics.

```sh
# Probe using an env token loaded from your OS secret store:
PANOPTES_MCP_TOKEN="$(security find-generic-password -a "$USER" -s panoptes-mcp-token -w)" \
  pnpm panoptes mcp test --url http://127.0.0.1:8090

# Probe in CI/automation using a chmod 0400 token file and JSON output:
pnpm panoptes mcp test \
  --url http://127.0.0.1:8090 \
  --token-file ~/.config/panoptes/mcp.token \
  --json

# Test Origin validation behavior explicitly:
pnpm panoptes mcp test --url http://127.0.0.1:8090 --origin http://127.0.0.1:8090
```

| Flag                  | Purpose                                                                                                                                                           |
| --------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--url <url>`         | Target Panoptes base URL or `/mcp` endpoint (automatically appends `/mcp` when omitted). Falls back to `PANOPTES_MCP_URL`, `PANOPTES_URL`, or `127.0.0.1:<port>`. |
| `--port <port>`       | Loopback shortcut (`http://127.0.0.1:<port>/mcp`) when `--url` is omitted (default `8090` for dual-listener setups).                                              |
| `--token-file <path>` | Reads a single-line bearer token from a restricted file (takes precedence over `PANOPTES_MCP_TOKEN` and `PANOPTES_TOKEN`).                                        |
| `--origin <origin>`   | Optional `Origin` header to include on `/mcp` requests. Helpful for validating `Unexpected request origin` HTTP `403` enforcement.                                |
| `--timeout-ms <ms>`   | Per-request HTTP timeout in milliseconds (`100` to `60000`, default `10000`).                                                                                     |
| `--json`              | Emits a machine-readable JSON probe report for CI and operator automation.                                                                                        |

- **Exit code `0`:** Both `initialize` and `tools/list` succeeded.
- **Exit code `1`:** Endpoint unreachable, redirect blocked, HTTP `401`/`403`/`5xx`, or JSON-RPC failure (with diagnosis and troubleshooting steps).
- **Exit code `2`:** Invalid CLI flag, missing token, or forbidden `--token` argument.

## Redacted MCP client configuration (`panoptes mcp config`)

Generate ready-to-paste Streamable HTTP MCP client configurations with topology awareness (`local`, `tailscale`, `kubernetes`, or `ssh`), explicit separation between your public browser URL (for SSO and `/tokens`) and private MCP client port (default `8090` for dual-listener setups), and OS secret-store recipes (macOS Keychain, Linux `secret-tool`, 1Password `op`, and `chmod 600` env files). Every snippet uses `<PASTE_TOKEN_FROM_/tokens>` or `PANOPTES_MCP_TOKEN` and never hardcodes real credentials. Create a least-privilege expiring token (start with `read`) at `/tokens`; see [integrations and permissions](./api.md) and [agent operating guide](./agents.md).

`panoptes mcp-config` remains supported as an alias for `panoptes mcp config`.

```sh
# Local / loopback dual-listener default (private client port 8090):
pnpm panoptes mcp config --topology local --port 8090 --format claude

# Private Tailnet / VPN route (no SSH tunnel):
pnpm panoptes mcp config --topology tailscale --port 8090 --public-url https://panoptes.example.com --format codex

# Kubernetes in-cluster Service endpoint:
pnpm panoptes mcp config --topology kubernetes --port 8090 --format json

# Optional SSH local port-forward fallback:
pnpm panoptes mcp config --topology ssh --port 8090 --format claude

# Cursor (.cursor/mcp.json):
pnpm panoptes mcp config --port 8090 --format cursor
```

| Flag                                           | Purpose                                                                                                                                                              |
| ---------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `--topology local\|tailscale\|kubernetes\|ssh` | Selects the client network topology (`local` default). `ssh` includes a hardened `ssh -N -L` command matching the private client port on both ends.                  |
| `--port <port>`                                | Private client listener port for MCP bearer traffic (`1` to `65535`). Defaults to `PANOPTES_ACCESS_CLIENT_PORT`, `PANOPTES_CLIENT_PORT`, `PANOPTES_PORT`, or `8090`. |
| `--public-url <url>`                           | Public browser URL where operators sign in and manage `/tokens` (default `PANOPTES_PUBLIC_URL` or `https://panoptes.example.com`). Kept separate from MCP port.      |
| `--format claude\|codex\|cursor\|json`         | Output format (`json` default includes structured `secretStores`, `originGuidance`, and all client snippets).                                                        |

On shared installations behind any external access gateway or OIDC SSO ([universal access gateways](./access-gateways.md) -- Tailscale Serve, Cloudflare Access, reverse proxy forward-auth, OIDC SSO, or Gateway JWT), always point `--port` at the private client listener (`PANOPTES_ACCESS_CLIENT_PORT`, default `8090` in dual-listener setups, `58081` in Compose `compose.access.yaml`, or `8081` in interactive local setup).
