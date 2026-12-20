---
name: panoptes-dogfood
description: Run a strictly defensive, surface-first security dogfooding and coverage-ledger assessment using Panoptes (panoptes-dogfood). Use when security-reviewing your own repository, APIs, RLS policies, CI workflows, desktop updaters, or MCP tools with dual-principal authorization checks, secret-leak protection, SARIF 2.1.0, and PTaaS reporting.
---

# Panoptes Defensive Security Dogfooding (`panoptes-dogfood`)

Use this skill to run a disciplined, repeatable, strictly defensive security dogfooding assessment against software you own or are explicitly authorized to review.

## Non-negotiable defensive boundary

1. **Strictly defensive only:** Verify controls via static source inspection, configuration and schema analysis, automated unit/integration/RLS test suites, and Panoptes deterministic scanners (`opengrep`, `gitleaks`, `kingfisher`, `trivy`, `syft`, `osv-scanner`, `zizmor`, `actionlint`, `pqc`).
2. **Prohibited actions:** Never run active exploitation payloads, fuzzers, brute-force scripts, out-of-band callback listeners, or unauthorized network probes. Never send unapproved traffic to staging or production.
3. **Zero raw credentials:** Principal records store metadata ONLY (`name`, `role`, `tenant`, `description`). Never pass or paste real passwords, API keys, JWTs, private keys, or session cookies into CLI flags, notes, evidence, or findings. The ledger hard-blocks known secret patterns.
4. **No handwaving:** A check that did not run or lacks evidence is NEVER a `pass`. Mark it `blocked` with an explicit `--unblock-reason` or leave it `open` so it appears verbatim in the `Not Checked & Blocked Coverage` table.
5. **Dual-principal authorization gate:** Closing `authz-object` as `pass` requires verification across at least two registered principals in **distinct tenants/identities**. Closing `authz-role` as `pass` requires verification across at least two registered principals with **distinct roles**.

## CLI invocation

From a Panoptes checkout, invoke the zero-dependency Node.js 24 CLI with any of:

```sh
node scripts/panoptes-dogfood.mjs --help
pnpm dogfood --help
pnpm panoptes dogfood --help
```

Pass `--dir <repo-root>` when running from outside the target repository. State is stored privately in `<dir>/.panoptes-dogfood/engagement.json` (`0600`) inside a `0700` directory with an auto-generated `.gitignore` (`*`). Pass `--json` on any command for structured agent output.

## Six-step defensive workflow

### Step 1: Intake, scope boundaries, and test principals

Initialize the engagement, pin explicit scope rules (hosts, `host:port`, path prefixes, IPv4/IPv6 CIDRs, and repo-relative file globs), and register principal metadata for authorization testing.

```sh
node scripts/panoptes-dogfood.mjs init \
  --dir /path/to/repo \
  --name "Northwind API Q2 Defensive Dogfood" \
  --mode internal-dogfood \
  --env local \
  --repo demo/northwind-api \
  --branch main

# Add explicit scope boundaries (out-of-scope targets are refused and logged)
node scripts/panoptes-dogfood.mjs scope add "apps/**" --dir /path/to/repo
node scripts/panoptes-dogfood.mjs scope add "supabase/**" --dir /path/to/repo
node scripts/panoptes-dogfood.mjs scope add ".github/workflows/**" --dir /path/to/repo
node scripts/panoptes-dogfood.mjs scope add "api.northwind.example:443" --dir /path/to/repo

# Register principal metadata ONLY (never pass passwords, tokens, or cookies)
node scripts/panoptes-dogfood.mjs principal add --dir /path/to/repo \
  --name alice-admin --role admin --tenant tenant-alpha \
  --description "Tenant Alpha administrator fixture"
node scripts/panoptes-dogfood.mjs principal add --dir /path/to/repo \
  --name bob-member --role member --tenant tenant-alpha \
  --description "Tenant Alpha standard member fixture"
node scripts/panoptes-dogfood.mjs principal add --dir /path/to/repo \
  --name carol-member --role member --tenant tenant-beta \
  --description "Tenant Beta standard member fixture"
```

If planning non-read-only test items against `staging` or `production`, obtain explicit authorization first and pass `--acknowledge-write-guard` during `init`.

### Step 2: Map every surface

Map all entry points statically before starting ad-hoc code review so high-risk boundaries (Edge Functions with `verify_jwt = false`, `SECURITY DEFINER` SQL functions, `pull_request_target` workflows, desktop updaters, MCP servers, exposed Compose ports) are never skipped.

```sh
# Static symlink-safe multi-surface repository scan
node scripts/panoptes-dogfood.mjs surface scan /path/to/repo --dir /path/to/repo

# Optional: import OpenAPI 3.x / Swagger 2.x specs and custom JSONL surfaces
node scripts/panoptes-dogfood.mjs surface import-openapi openapi.json --dir /path/to/repo
node scripts/panoptes-dogfood.mjs surface import-jsonl extra-surfaces.jsonl --dir /path/to/repo

# Optional: register a multi-step business flow or custom IPC/config surface
node scripts/panoptes-dogfood.mjs surface add --dir /path/to/repo \
  --kind flow --id "flow:invite-accept-role-escalation" \
  --reach authenticated --auth --tenant-params \
  --file apps/api/src/invites.ts --line 42

node scripts/panoptes-dogfood.mjs surface list --dir /path/to/repo
```

### Step 3: Derive the deterministic risk-ordered review plan

Generate the risk-ordered checklist across all mapped surfaces. Re-running `plan` is idempotent and preserves all previously closed checks.

```sh
node scripts/panoptes-dogfood.mjs plan --dir /path/to/repo
node scripts/panoptes-dogfood.mjs check next --dir /path/to/repo --json
```

### Step 4: Verify via source, automated tests, and Panoptes scanners

Work from the top of `check next` downward:

1. Inspect the exact source files, SQL policies, workflow YAML, or configuration referenced by the surface entry.
2. Execute focused unit, integration, or local RLS tests that exercise the exact invariant (including cross-tenant denial for `authz-object` and low-privilege denial for `authz-role`).
3. Run Panoptes deterministic scanners (`opengrep`, `gitleaks`, `trivy`, `osv-scanner`, `zizmor`, `actionlint`, `pqc`) when evaluating `injection-sink`, `secrets-hygiene`, `supply-chain`, or `crypto-hndl`.
4. Record concrete evidence via `evidence add` citing exact file paths, line numbers, and test commands (redacting any sensitive values).

```sh
node scripts/panoptes-dogfood.mjs evidence add --dir /path/to/repo \
  --kind rls-test \
  --title "Cross-tenant project isolation RLS test" \
  --summary "Verified bob-member (tenant-alpha) cannot read or mutate tenant-beta project rows via psql RLS suite." \
  --file supabase/tests/projects_rls.test.sql --line 84 \
  --command "pnpm test:db:rls"
```

### Step 5: Close the anti-handwaving coverage ledger

Record every check honestly:

- **Pass (single-principal class):** Cite concrete source/test evidence (`--note` >= 10 chars) and link `--evidence`.
- **Pass (`authz-object` / `authz-role`):** MUST pass `--principals` naming at least two registered principals across distinct tenants (`authz-object`) or distinct roles (`authz-role`).
- **Finding:** Record with `finding add` (requires `--surface`, `--class`, `--severity`, `--title`, `--summary`, `--remediation`, `--evidence`), which automatically marks the ledger check as `finding`. Use `finding recheck` after verifying a fix or secondary confirmation.
- **Blocked:** Record with `--status blocked --unblock-reason "<exact missing test/access>"`. Never fudge a blocked check into `pass`.
- **Bulk updates:** Use `check bulk updates.jsonl` to apply multiple validated outcomes atomically.

```sh
# Example: passing authz-object with two distinct tenants
node scripts/panoptes-dogfood.mjs check set <checkId> --dir /path/to/repo \
  --status pass \
  --principals bob-member,carol-member \
  --evidence ev_123456789abc \
  --note "Verified projects_rls.test.sql:84 denies tenant-alpha reads on tenant-beta records."

# Example: recording a verified finding
node scripts/panoptes-dogfood.mjs finding add --dir /path/to/repo \
  --surface <surfaceId> \
  --class authz-role \
  --severity high \
  --confidence confirmed \
  --rechecked \
  --title "Member role can invoke tenant billing export endpoint" \
  --summary "Route handler apps/api/src/billing.ts:61 checks authentication but omits admin role guard; verified by unit test billing.test.ts:104." \
  --remediation "Enforce requireRole('admin') middleware before querying billing export data and add negative member test." \
  --evidence ev_123456789abc

# Example: honestly marking an unverified item blocked
node scripts/panoptes-dogfood.mjs check set <checkId> --dir /path/to/repo \
  --status blocked \
  --unblock-reason "Staging reverse-proxy header config is managed outside this repo; request edge config export to complete proxy-parity check."
```

### Step 6: Export honest reports and hand off to Panoptes PTaaS

Check coverage totals and generate Markdown, SARIF 2.1.0, and PTaaS JSON exports:

```sh
node scripts/panoptes-dogfood.mjs coverage --dir /path/to/repo

# Honest Markdown report with explicit "Not Checked & Blocked Coverage" table
node scripts/panoptes-dogfood.mjs report --dir /path/to/repo \
  --format markdown --out dogfood-report.md

# SARIF 2.1.0 validated for Panoptes report intake and GitHub Code Scanning
node scripts/panoptes-dogfood.mjs report --dir /path/to/repo \
  --format sarif --out dogfood-findings.sarif

# Panoptes PTaaS (/pentests) engagement + finding intake payload
node scripts/panoptes-dogfood.mjs report --dir /path/to/repo \
  --format ptaas --out dogfood-ptaas.json
```

When handing results to a human team:

- Highlight critical/high confirmed findings first with exact file/line locations and remediation steps.
- Always surface the `unclosedChecks` count and the `Not Checked & Blocked Coverage` table prominently.
- Import `dogfood-ptaas.json` into Panoptes via `ptaas.engagement_create` (using `engagement_create`) and `ptaas.report_import` (using `report_import_template`, which embeds the compatible `dogfood-findings.sarif` payload) to track remediation SLAs and strictly defensive proof-of-fix retests.
