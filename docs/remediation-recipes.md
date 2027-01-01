# Deterministic Remediation Recipes (`panoptes fix-preview`)

[Documentation](./README.md) / [Operator CLI](./cli.md) / [Scanning](./scanning.md) / [GitHub Action](./github-action.md)

Panoptes includes a 100% deterministic, zero-LLM **Remediation Recipe and Patch Preview Engine** (`packages/core/src/remediation-recipes.ts`) exposed offline through `panoptes fix-preview`. It converts any SARIF 2.1.0 report or Panoptes findings JSON file into a grouped remediation playbook with exact upgrade commands, before/after configuration previews, breaking-change classifications, and local verification steps.

## Read-only advisory boundary

`panoptes fix-preview` is strictly read-only and offline:

- **Zero automatic mutations:** This command never edits source files, lockfiles, Terraform state, Kubernetes manifests, or Git branches automatically. Engineers review and test every command or diff locally before committing.
- **Zero LLM or network calls:** Every recipe is generated deterministically in-process with zero external runtime dependencies and zero paid model API requests.
- **Zero shell-injection interpolation:** Package names and fixed versions from untrusted SARIF or JSON reports are checked against strict ecosystem allowlists before entering any command snippet. Any value containing shell metacharacters, flag prefixes (`-`), or path traversal (`..`) is rejected, resulting in zero emitted shell commands and an explicit manual-review step.
- **Pure ASCII and secret redaction:** All emitted text, JSON fields, and Markdown blocks are scrubbed to printable ASCII and pass through linear-time credential redaction so embedded tokens or private keys are never echoed.

For a license finding, check the package and distribution context under **Licenses** before choosing a replacement. The offline preview cannot read a stored policy or apply an exception. Check the updated SBOM against the applicable [license policy](scanning.md) before closing the finding.

## CLI usage

Run `panoptes fix-preview` offline against any SARIF 2.1.0 or findings JSON file:

```sh
# Render a grouped Markdown remediation playbook from a SARIF 2.1.0 scan report:
pnpm panoptes fix-preview --sarif northwind-scan.sarif

# Emit machine-readable JSON for downstream review tooling:
pnpm panoptes fix-preview --sarif northwind-scan.sarif --format json

# Preview remediation recipes from a Panoptes findings JSON export:
pnpm panoptes fix-preview --json findings.json --format markdown
```

| Flag                        | Purpose                                                                                            |
| --------------------------- | -------------------------------------------------------------------------------------------------- |
| `--sarif <file>`            | Reads a SARIF 2.1.0 report (for example output from `panoptes scan --sarif ...`).                  |
| `--json <findings.json>`    | Reads a JSON array of findings or an object with a `findings`, `results`, or `items` array.        |
| `--format markdown \| json` | Controls stdout output format (`markdown` default, or structured `json` containing the full plan). |

- **Exit code `0`:** Input parsed cleanly and the advisory remediation playbook was written to stdout.
- **Exit code `2`:** Invalid CLI arguments, unreadable file, malformed JSON, or invalid SARIF structure.

## Supported security domains

The deterministic engine covers 10+ security domains across dependencies, cryptography, CI/CD, containers, cloud IaC, database isolation, AI/MCP supply chain, secrets, and host posture:

| Domain                    | Matched rule prefixes                                                         | Deterministic fix guidance                                                                                 |
| ------------------------- | ----------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Dependency CVEs & license | `osv:*`, `trivy:*`, `trivy_vuln:*`, `CVE-*`, `GHSA-*`, `PYSEC-*`, `RUSTSEC-*` | Ecosystem-specific upgrade commands (pnpm, npm, yarn, pip, cargo, go, maven, bundler, composer, nuget).    |
| PQC & legacy cryptography | `pqc:*`, `pqc_hndl:*`, `pqc_tls:*`, `hndl-pqc:*`                              | TLS 1.3 with `X25519MLKEM768`, SHA-256/384/512, ML-KEM/ML-DSA or RSA-3072+, JWT allowlists, AES-256-GCM.   |
| GitHub Actions            | `zizmor:*`, `actionlint:*`, `attack-delta:gha-*`, `panoptes-gha-*`            | 40-char SHA pinning, `permissions: {}`, safe `pull_request_target` split, `env:` expression hardening.     |
| Kubernetes & containers   | `kspm:*`, `trivy_config:*`, `attack-delta:k8s-*`, `panoptes-k8s-*`            | Non-root `securityContext`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `NetworkPolicy`. |
| Terraform & Cloud CSPM    | `cspm:*`, `attack-delta:tf-*`, `trivy_config:AVD-{AWS,GCP,AZU}-*`             | Scoped CIDR ingress replacement, S3/GCS block-public-access, least-privilege IAM, private DB & IMDSv2.     |
| PostgreSQL RLS & auth     | `attack-delta:pg-*`, `auth-parity:*`, `auth-parity-*`, `drift:rls_off_live`   | `ENABLE ROW LEVEL SECURITY`, `SET search_path = ''` on `SECURITY DEFINER`, tenant `USING`/`WITH CHECK`.    |
| Agent & MCP supply chain  | `agent:*`, `agent-*`, `mcp-*`, `ide-*`, `panoptes:mcp-*`                      | Exact version/digest MCP launcher pins, hidden Unicode stripping, scoped env allowlists, tool isolation.   |
| Secrets                   | `gitleaks:*`, `kingfisher:*`, `secret:*`, `panoptes:secret-*`                 | Immediate revocation/rotation, `chmod 600`/Keychain/Vault/K8s Secret migration, `git-filter-repo` purge.   |
| Supply-chain intent drift | `supply:*`, `intent-drift:*`                                                  | Lockfile diff review, typosquat/install-script rollback, frozen-lockfile verification.                     |
| Host CIS hardening        | `host_cis:*`                                                                  | Key-only SSH with PQC KEX, strict file modes (`0600`/`0700`/`0400`), Docker socket and firewall controls.  |

## Shared-fix batch grouping and path transparency

`buildBatchRemediationPlan(findings)` consolidates shared dependency upgrades and identical rule recipes across monorepos without hiding individual evidence:

- Findings targeting the same dependency upgrade across multiple lockfiles (for example `apps/api/pnpm-lock.yaml`, `apps/worker/pnpm-lock.yaml`, and `services/billing/package-lock.json`) merge into one shared-fix group with deduplicated ecosystem upgrade commands.
- Every affected file path is listed explicitly in `affected_paths` and rendered in the Markdown output along with per-occurrence line numbers, rule IDs, advisories, and exact finding counts.
- Groups are ordered deterministically by highest severity (`critical` to `info`), then descending finding count, then `recipe_id`.

## Breaking-change badges and closure policy

Every recipe assigns a deterministic `breaking_risk` classification and an honest `auto_closable_after_fix` flag:

| Breaking risk                | Meaning                                                                                                   |
| ---------------------------- | --------------------------------------------------------------------------------------------------------- |
| `safe_drop_in`               | Patch-level dependency bump, 40-char Action SHA pin, JWT `alg=none` removal, or invisible Unicode strip.  |
| `minor_upgrade`              | Minor dependency upgrade, scoped `permissions: {}`, TLS 1.3 hybrid KEX addition, or storage access block. |
| `requires_migration_testing` | Major dependency upgrade, RLS or IAM narrowing, `pull_request_target` refactor, or credential rotation.   |

### Manual verification for secrets and tool drift

Removing a secret literal from the latest commit does not invalidate an exposed credential or erase it from Git history, forks, or CI caches. Secret recipes (`gitleaks:*`, `kingfisher:*`), hardcoded MCP secret findings, unapproved MCP tool-drift findings, and unvalidated dependency inputs always set `auto_closable_after_fix: false` and include an explicit `closure_note` explaining the revocation, rotation, history-purge, and operator verification steps required before closing the finding.

## Red-team evidence and cleanup

An accepted [red-team finding](redteam.md#start-map-and-review) enters the existing PTaaS finding lifecycle. Its reproduction evidence and proposed remediation remain inputs for an engineer to review, not commands that `panoptes fix-preview` executes. Keep the affected revision and fresh verification evidence with the root-cause fix.

Marking a test artifact cleaned up records removal of that artifact; it does not prove the underlying vulnerability is fixed or close its finding. A temporary WAF or edge mitigation likewise cannot replace remediation or pause its SLA. Verify the root cause separately, then record the required [proof-of-fix retest](workflow.md#review-a-report) and any remaining cleanup.

## Programmatic API (`@panoptes/core`)

Import the pure zero-dependency helpers directly from `@panoptes/core`:

```ts
import {
  buildBatchRemediationPlan,
  buildRemediationRecipe,
  formatRemediationPlanMarkdown,
} from '@panoptes/core';

const single = buildRemediationRecipe({
  rule_id: 'pqc:tls_1_2_classical',
  path: 'deploy/nginx.conf',
  severity: 'medium',
});

const plan = buildBatchRemediationPlan([
  {
    rule_id: 'osv:GHSA-35jh-r3h4-6jhm',
    severity: 'high',
    path: 'apps/api/pnpm-lock.yaml',
    package: 'lodash',
    package_version: '4.17.20',
    fixed_version: '4.17.21',
    ecosystem: 'npm',
  },
]);

const markdown = formatRemediationPlanMarkdown(plan, { sourceLabel: 'northwind.sarif' });
```
