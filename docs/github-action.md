# GitHub Action and SARIF 2.1.0 PR gate

Add the reusable **Panoptes Security Gate** (`action.yml`) to any GitHub repository to run deterministic multi-engine security checks inside the hardened `ghcr.io/eventools-io/panoptes/scanner` container, redact matched secrets before writing a unified **SARIF 2.1.0** report, upload annotations to GitHub Code Scanning, gate pull requests by severity, and optionally file an intake receipt on your self-hosted Panoptes desk.

## Quickstart workflow

Create `.github/workflows/panoptes-gate.yml` in your target repository (pin the action reference to a commit SHA or release tag):

```yaml
name: Panoptes Security Gate

on:
  pull_request:
  push:
    branches: [main]

permissions: {}

jobs:
  panoptes:
    name: Multi-engine SARIF gate
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
    steps:
      - name: Check out repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - name: Run Panoptes Security Gate
        uses: eventools-io/panoptes@v1
        with:
          engines: opengrep,gitleaks,trivy,zizmor,actionlint,pqc,agent-guard,auth-parity,hndl-pqc
          fail-on: high
          sarif-output: panoptes-results.sarif
          upload-sarif: 'true'
          write-job-summary: 'true'
          fail-on-partial-engine: 'true'
```

## CI scans do not authorize offensive jobs

The Action runs its selected static engines and optional budgeted source review. It does not queue red-team HTTP actions or repository builds. Sharing the scanner image, including its npm/pnpm toolchain, grants no execution authority; the Action keeps its read-only workspace and container restrictions.

A CI bearer token cannot satisfy the [red-team account-only boundary](redteam.md#api-and-mcp-boundaries). A signed-in active administrator must separately review scope and acknowledge execution in **Pentests -> Red team**. Keep CI receipts, source-review verdicts, and active-test evidence distinct: a passing static gate does not claim an offensive test ran or that an untested target passed.

## Action inputs

| Input                        | Default                                                                          | Description                                                                                                                                                                                                       |
| ---------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `image`                      | `ghcr.io/eventools-io/panoptes/scanner:latest`                                   | Scanner container image. Pin an immutable `@sha256` digest in regulated pipelines.                                                                                                                                |
| `engines`                    | `opengrep,gitleaks,trivy,zizmor,actionlint,pqc,agent-guard,auth-parity,hndl-pqc` | Comma-separated engines: `opengrep`, `gitleaks`, `kingfisher`, `trivy`, `osv-scanner`, `zizmor`, `actionlint`, `pqc`, `agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc`.                   |
| `fail-on`                    | `high`                                                                           | Blocking severity threshold: `critical`, `high`, `medium`, `low`, or `none`.                                                                                                                                      |
| `sarif-output`               | `panoptes-results.sarif`                                                         | Workspace-relative path for the generated redacted SARIF 2.1.0 file.                                                                                                                                              |
| `upload-sarif`               | `'true'`                                                                         | Upload the generated SARIF 2.1.0 file to GitHub Code Scanning (`security-events: write` required).                                                                                                                |
| `write-job-summary`          | `'true'`                                                                         | Append a strictly sanitized Markdown summary (severity counts, engine coverage, partial-engine warning, and top findings with `file:line`) to `$GITHUB_STEP_SUMMARY`.                                             |
| `fail-on-partial-engine`     | `'false'`                                                                        | Fail the gate when any requested scanner engine crashes or does not run (`true` or `false`). Partial-engine warnings always appear in Job Summary and workflow warnings.                                          |
| `panoptes-url`               | `''`                                                                             | Optional HTTPS origin of a self-hosted Panoptes desk (for example `https://panoptes.example.com`).                                                                                                                |
| `panoptes-token`             | `''`                                                                             | Optional bearer token with `run` scope stored in GitHub Actions Secrets (`secrets.PANOPTES_TOKEN`).                                                                                                               |
| `working-directory`          | `'.'`                                                                            | Relative directory to scan within the checked-out repository.                                                                                                                                                     |
| `channel`                    | `'Panoptes Action'`                                                              | Intake channel label used when uploading receipts to Panoptes.                                                                                                                                                    |
| `base-ref`                   | `''`                                                                             | Optional git base ref or commit SHA for diff-based engines (`intent-drift`, `attack-delta`). Defaults to the pull request base SHA when available.                                                                |
| `diff-base`                  | `''`                                                                             | Optional git base ref or commit SHA for PR diff-scoped scanning. Filters findings to changed files since `diff-base` while retaining lockfile/manifest findings when a lockfile changes.                          |
| `post-pr-comment`            | `'false'`                                                                        | Strictly opt-in sticky PR comment (`<!-- panoptes-pr-gate -->`) on same-repository `pull_request` events (`true` or `false`). Requires `pull-requests: write`; fails open on permission errors.                   |
| `include-fix-hints`          | `'true'`                                                                         | Include deterministic zero-LLM suggested fix hints (from `packages/core/src/remediation-recipes.ts`) in Job Summary and sticky PR comments (`true` or `false`).                                                   |
| `attack-delta-path`          | `''`                                                                             | Optional workspace-relative path to a Pre-Merge Attack-Path Delta JSON report (see [Attack-Path Delta Scanner](attack-path-delta-scanner.md)).                                                                    |
| `fail-on-new-attack-paths`   | `'false'`                                                                        | Fail the gate when the attack-delta report introduces new attack paths or barrier-zero shortened paths (`true` or `false`).                                                                                       |
| `fail-on-toxic-combinations` | `'false'`                                                                        | Fail the gate when the attack-delta report introduces new multi-layer toxic combinations (`true` or `false`).                                                                                                     |
| `fail-on-license-violation`  | `'false'`                                                                        | Fail the gate when a dependency that ships has a license the policy denies, and when the licenses could not be checked (`true` or `false`). Adds `osv-scanner` to the engines. See [License gate](#license-gate). |
| `policy`                     | `'local'`                                                                        | Policy source: `'local'` (uses workflow inputs) or `'remote'` (pulls repository engines, thresholds, active unexpired Risk Exceptions, reachability gating, and VEX IDs from Panoptes).                           |
| `llm-audit`                  | `'policy'`                                                                       | Budgeted `cloudflare/security-audit-skill` PR diff audit mode: `'policy'` (obeys remote Panoptes policy), `'off'` (disabled), or `'true'` (requests audit under desk policy and spend caps).                      |
| `llm-audit-timeout-seconds`  | `'300'`                                                                          | Maximum seconds (`10` to `900`) to wait for an asynchronous Panoptes Deep Security Audit before failing open as advisory so deterministic gate results are preserved.                                             |

## Action outputs

- `sarif-file`: path to the generated SARIF 2.1.0 report.
- `sarif-output`: workspace-relative path to the generated SARIF 2.1.0 report (mirrors `sarif-file`).
- `finding-count`: total deduplicated findings across executed engines.
- `blocking-count`: count of findings at or above `fail-on` (plus attack-delta and partial-engine blockers when enabled).
- `gate-result`: `pass` or `fail`.
- `partial-engine`: `true` if any requested scanner engine failed or did not run; `false` otherwise.
- `partial-engine-count`: count of requested scanner engines that failed or did not run.
- `attack-delta-verdict`: `block`, `warn`, `pass`, `improved`, or `not_run` when `attack-delta-path` is omitted.
- `new-attack-paths`: count of newly introduced attack paths from the attack-delta report.
- `new-toxic-combinations`: count of newly introduced multi-layer toxic combinations from the attack-delta report.
- `license-gate-status`: `off`, `evaluated`, `incomplete` or `not_run`. Only `evaluated` can pass.
- `denied-license-count`: count of dependencies under a license the policy denies.
- `changed-files-scanned`: count of changed files scanned when `diff-base` is configured (`0` when `diff-base` is empty or the diff is empty).
- `policy-source`: effective policy source applied (`local` or `remote`).
- `llm-audit-status`: Deep Security Audit lifecycle status (`done`, `cached`, `skipped`, `budget_capped`, `budget_exhausted`, `timeout`, or `failed`).
- `llm-audit-verdict`: Deep Security Audit verdict (`pass`, `fail`, `advisory`, `budget_capped`, `pending`, `failed`, or `not_run`).
- `llm-audit-confirmed-count`: count of two-pass verified `confirmed` Deep Security Audit findings.
- `llm-audit-spent-usd`: USD spent by this Deep Security Audit run (formatted to 2 decimal places, for example `0.00` on diff-hash cache hits or local models).
- `llm-audit-run-id`: Panoptes Deep Security Audit run ID when an audit executed or hit cache (empty when skipped).

## Optional PR diff scoping and sticky PR comments

Enable `diff-base` to scope gate findings to files changed in a pull request (while automatically retaining lockfile and manifest findings whenever a lockfile changes), and opt in to `post-pr-comment: 'true'` (granting `pull-requests: write` on the job) to post or update a single idempotent `<!-- panoptes-pr-gate -->` PR comment with deterministic zero-LLM suggested fix hints and collapsible `<details>` overflow when more than 15 findings are present:

```yaml
jobs:
  panoptes:
    runs-on: ubuntu-latest
    timeout-minutes: 20
    permissions:
      contents: read
      security-events: write
      pull-requests: write
    steps:
      - name: Check out repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Run Panoptes PR Security Gate
        uses: eventools-io/panoptes@v1
        with:
          fail-on: high
          diff-base: ${{ github.event.pull_request.base.sha }}
          post-pr-comment: 'true'
          include-fix-hints: 'true'
          fail-on-partial-engine: 'true'
```

- Sticky comment upsert (`scripts/panoptes-pr-comment.mjs`) runs only on same-repository `pull_request` events, redacts secrets before sending, and **fails open** with a workflow warning if `pull-requests: write` is absent or the GitHub API returns an error so comment permissions never mask the actual security gate exit code.
- Degraded or partial engine runs are labeled explicitly (`DEGRADED COVERAGE`) and never masquerade as a clean `PASS`.

## Remote CI policy and budgeted Cloudflare `security-audit-skill` PR audits

Set `policy: 'remote'` with `panoptes-url` and a scoped `run` token (`secrets.PANOPTES_RUN_TOKEN`) to manage deterministic engines, severity thresholds, active Risk Exceptions, reachability gating, VEX `not_affected` rules, and budgeted two-pass `cloudflare/security-audit-skill` PR diff audits centrally from your self-hosted Panoptes desk:

```yaml
jobs:
  panoptes:
    runs-on: ubuntu-latest
    timeout-minutes: 25
    permissions:
      contents: read
      security-events: write
      pull-requests: write
    steps:
      - name: Check out repository
        uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          fetch-depth: 0
          persist-credentials: false

      - name: Run Panoptes Security Gate (remote policy + budgeted deep audit)
        uses: eventools-io/panoptes@v1
        with:
          policy: remote
          llm-audit: policy
          llm-audit-timeout-seconds: '300'
          diff-base: ${{ github.event.pull_request.base.sha }}
          panoptes-url: https://panoptes.example.com
          panoptes-token: ${{ secrets.PANOPTES_RUN_TOKEN }}
```

Key security and cost controls:

- **Zero LLM API keys in target repositories:** Only `PANOPTES_RUN_TOKEN` is stored in GitHub Actions Secrets. All model provider keys and local inference endpoints live exclusively on your self-hosted Panoptes desk.
- **3-tier spend caps and `$0.00` diff caching:** Every PR audit is bounded atomically by (1) the per-PR cap, (2) the monthly repository cap, and (3) the desk-wide monthly cap. A repeated request returns the cached result at `$0.00` when the repository, diff hash, skill version and base branch match and the scanner reviewed that same head commit.
- **One verdict per commit:** An audit counts only for the commit it reviewed. A new push gets a run of its own, even while the audit of the last commit is still going. If the branch moves before the scanner checks it out, that run ends as `failed` without a model call. The queued runs of one branch reserve the budget of one run between them, so a burst of pushes can't use up the monthly cap. The scanner checks the monthly repository cap again just before a run's first model call, lowers the run's budget to what is left, and ends it as `budget_capped` if that is too little. A verdict for another commit is reported as `advisory`, with a warning, and never passes or fails the gate. This comparison needs a desk that reports `commit` in `ci_gate.audit_status`, so update the desk along with the Action.
- **`$0` local `llama.cpp` / Ollama mode:** When your Panoptes desk uses a local `llama.cpp` (`llama-server`) or Ollama provider, PR diff audits run completely free of external API spend (`$0.00`) while preserving two-pass verification and spend-meter transparency.
- **Confirmed-only blocking and fail-open timeouts:** Only two-pass verified `confirmed` findings matching the repository's `llm_audit_block_on` policy (`confirmed_critical` or `confirmed_high_critical`) can fail a PR. `primitive`, `refuted`, `unclear`, `budget_capped`, and timed-out audits never fail merges and never corrupt deterministic gate results.
- **Honored Risk Exceptions, reachability, VEX, and license gate:** When `policy: 'remote'` is active, unexpired Panoptes Risk Exceptions (`rule_id` + `path`) are transparently listed in a collapsible PR comment section with their exact expiry date instead of blocking; `fail_on_reachable_only` downgrades non-KEV `dev_or_test_only` SCA findings while keeping `direct_prod_imported` and non-SCA findings blocking; VEX `not_affected` IDs add advisory provenance and only downgrade blocking when `honor_vex_not_affected` is explicitly enabled on the desk; enabling `fail_on_license_violation` turns on the [license gate](#license-gate) with the license policy and ignore rules stored on the desk.

## License gate

`fail-on-license-violation: 'true'`, or `fail_on_license_violation` in the desk's CI policy, blocks a pull request that ships a dependency under a denied license, whatever `fail-on` says. Either one turns the gate on; the desk can't turn off a gate the workflow asked for. When the desk's CI policy is disabled, such a gate still runs, alone: only OSV-Scanner runs, and nothing but the license gate can block.

1. OSV-Scanner reads the lockfiles and manifests and asks deps.dev for each package's licenses, so package names and versions go to that service as well as to OSV. The gate gives OSV-Scanner a configuration of its own, so an `osv-scanner.toml` in the repository can't override or ignore a license, and a `.gitignore` can't hide a committed lockfile. Vulnerabilities that file ignores are reported too while the gate is on.
2. The scanner image classifies the licenses. With `policy: remote` it uses the [license policy and ignore rules](scanning.md#set-a-license-policy) in force for the repository, and matches a rule's path pattern against the path in the repository, whatever `working-directory` is. Otherwise, or when the desk returns no license policy, it uses the built-in policy: GPL, AGPL and use-restricted licenses are denied, and LGPL, MPL and unrecognized ones need a review.
3. The gate files `osv:license_<license>` findings. A denied license is medium and blocks. One that needs a review is low and blocks only when `fail-on` reaches it.

Packages only development or tests use are not judged. With `diff-base`, only findings in a changed lockfile or manifest block. An approved Risk Exception for the rule and path lets a denied license through.

The gate does not pass when it could not check the licenses. `license-gate-status` is then `not_run` or `incomplete`, the gate fails, and the Job Summary says why. That is the case when:

- there is no lockfile, OSV-Scanner fails, or its report leaves packages out
- no package that ships has a license in the report
- no package of one ecosystem has one. deps.dev doesn't cover every ecosystem OSV-Scanner reads, and the summary names the ones it had nothing for
- more packages lack a license than have one
- the desk's license policy can't be read, or the scanner image is too old to classify licenses

Other packages without a license get the policy's `unknown` action, a review by default, and the summary counts them. With `policy: remote`, an ignore rule for a package or an ecosystem settles the ones you have checked by hand.

## Optional receipt upload to a self-hosted Panoptes desk

Keep CI receipts separate from [hourly behavioral analysis](behavioral-edr-siem.md#capabilities-and-console-views). The desk worker owns that schedule. Uploading a receipt requires no behavioral triage permissions.

Supply `panoptes-url` and a scoped bearer token (`run` scope; never an admin account token) via GitHub Secrets to preview and apply the redacted SARIF receipt directly into Panoptes:

```yaml
- name: Run Panoptes Security Gate
  uses: eventools-io/panoptes@v1
  with:
    engines: opengrep,gitleaks,kingfisher,trivy,osv-scanner,zizmor,actionlint,pqc
    fail-on: high
    panoptes-url: https://panoptes.example.com
    panoptes-token: ${{ secrets.PANOPTES_RUN_TOKEN }}
```

## Standalone CLI usage

You can invoke `scripts/panoptes-sarif-gate.mjs` directly with Node.js 24 (zero external runtime dependencies) to normalize local or CI engine JSON exports into one redacted SARIF 2.1.0 file:

```sh
node scripts/panoptes-sarif-gate.mjs \
  --input opengrep=./out/opengrep.json \
  --input gitleaks=./out/gitleaks.json \
  --input trivy=./out/trivy.json \
  --engines opengrep,gitleaks,trivy,zizmor \
  --fail-on high \
  --fail-on-partial-engine \
  --summary-markdown panoptes-summary.md \
  --output panoptes-results.sarif
```

To enforce pre-merge blast-radius gating alongside engine scans, pass `--attack-delta <file>` with optional `--fail-on-new-attack-paths`, `--fail-on-toxic-combinations`, `--diff-base <git-ref>`, `--include-fix-hints` / `--no-include-fix-hints`, `--format pr-markdown`, and `--pr-comment-out <file>` flags. See [Pre-Merge Attack-Path Delta Scanner](attack-path-delta-scanner.md).

`--fail-on-license-violation` with `--license-report <file>` applies the license gate to a report the scanner image wrote (`node /opt/desk/scanner/bin/license-gate.js --osv <osv-scanner.json> --out <file>`, with OSV-Scanner run with `--licenses --all-packages --no-ignore`). The script does not classify licenses itself, and without the report the gate fails.

Partial-engine honesty is enforced across both CLI and GitHub Action runs:

- Engines listed in `--engines` without an input report are recorded as `not_run` (`invocations[0].properties.enginesNotRun`), while engines that exited non-zero (recorded via `--engine-status-file <file>` or `--failed-engine <engine[=reason]>`) or emitted malformed JSON are recorded as `failed` (`invocations[0].properties.enginesFailed`, setting `invocations[0].executionSuccessful` to `false`).
- A check that failed or did not run is never presented as a pass. Partial-engine warnings always appear in terminal tables, `--summary-markdown`, and `$GITHUB_STEP_SUMMARY`. Enable `--fail-on-partial-engine` (or `fail-on-partial-engine: 'true'` in `action.yml`) to block merges whenever any requested engine fails or does not run.
- A gate summary or SARIF report the Action can't read is a failure of its own. A missing, oversized or malformed summary adds a critical `panoptes:summary-unreadable` finding and fails the gate, and no Risk Exception or `fail-on` value waives it.
- With `policy: remote` or a Deep Security Audit, the final verdict is read back from the SARIF report. A report that is missing, malformed or over 32 MiB counts as one critical finding (`panoptes:sarif-unreadable`), not as no findings.

## Secret redaction, Markdown sanitization, and container hardening

- The composite Action passes every input through `env:` variables (zero direct `${{ inputs.* }}` interpolation inside shell `run:` scripts), validates relative output paths against traversal or newline injection, and runs the scanner image with `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, a read-only `/work:ro` workspace mount, and a private temporary directory removed immediately after normalization.
- `scripts/panoptes-sarif-gate.mjs` replaces raw Gitleaks and Kingfisher secrets with a truncated prefix (at most 4 characters and never more than 25 percent of secret length), total length, and a 12-character SHA-256 fingerprint, scrubs credential patterns from all freeform messages before writing SARIF, and sanitizes all untrusted paths, rule IDs, finding messages, and engine errors against Markdown and HTML injection before writing `--summary-markdown` or `$GITHUB_STEP_SUMMARY`.
- SARIF upload runs before the final gate exit step so reviewers see inline PR annotations even when the gate blocks a merge.

## Related guides

- [Operator handbook](README.md)
- [Pre-Merge Attack-Path Delta Scanner](attack-path-delta-scanner.md)
- [Repository scanning and engines](scanning.md)
- [Report intake](report-intake.md)
- [Kubernetes deployment with Helm](kubernetes.md)
- [API and MCP contracts](api.md)
