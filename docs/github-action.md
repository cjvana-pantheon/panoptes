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

## Action inputs

| Input                        | Default                                                                          | Description                                                                                                                                                                                     |
| ---------------------------- | -------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `image`                      | `ghcr.io/eventools-io/panoptes/scanner:latest`                                   | Scanner container image. Pin an immutable `@sha256` digest in regulated pipelines.                                                                                                              |
| `engines`                    | `opengrep,gitleaks,trivy,zizmor,actionlint,pqc,agent-guard,auth-parity,hndl-pqc` | Comma-separated engines: `opengrep`, `gitleaks`, `kingfisher`, `trivy`, `osv-scanner`, `zizmor`, `actionlint`, `pqc`, `agent-guard`, `auth-parity`, `intent-drift`, `attack-delta`, `hndl-pqc`. |
| `fail-on`                    | `high`                                                                           | Blocking severity threshold: `critical`, `high`, `medium`, `low`, or `none`.                                                                                                                    |
| `sarif-output`               | `panoptes-results.sarif`                                                         | Workspace-relative path for the generated redacted SARIF 2.1.0 file.                                                                                                                            |
| `upload-sarif`               | `'true'`                                                                         | Upload the generated SARIF 2.1.0 file to GitHub Code Scanning (`security-events: write` required).                                                                                              |
| `write-job-summary`          | `'true'`                                                                         | Append a strictly sanitized Markdown summary (severity counts, engine coverage, partial-engine warning, and top findings with `file:line`) to `$GITHUB_STEP_SUMMARY`.                           |
| `fail-on-partial-engine`     | `'false'`                                                                        | Fail the gate when any requested scanner engine crashes or does not run (`true` or `false`). Partial-engine warnings always appear in Job Summary and workflow warnings.                        |
| `panoptes-url`               | `''`                                                                             | Optional HTTPS origin of a self-hosted Panoptes desk (for example `https://panoptes.example.com`).                                                                                              |
| `panoptes-token`             | `''`                                                                             | Optional bearer token with `run` scope stored in GitHub Actions Secrets (`secrets.PANOPTES_TOKEN`).                                                                                             |
| `working-directory`          | `'.'`                                                                            | Relative directory to scan within the checked-out repository.                                                                                                                                   |
| `channel`                    | `'Panoptes Action'`                                                              | Intake channel label used when uploading receipts to Panoptes.                                                                                                                                  |
| `base-ref`                   | `''`                                                                             | Optional git base ref or commit SHA for diff-based engines (`intent-drift`, `attack-delta`). Defaults to the pull request base SHA when available.                                              |
| `attack-delta-path`          | `''`                                                                             | Optional workspace-relative path to a Pre-Merge Attack-Path Delta JSON report (see [Attack-Path Delta Scanner](attack-path-delta-scanner.md)).                                                  |
| `fail-on-new-attack-paths`   | `'false'`                                                                        | Fail the gate when the attack-delta report introduces new attack paths or barrier-zero shortened paths (`true` or `false`).                                                                     |
| `fail-on-toxic-combinations` | `'false'`                                                                        | Fail the gate when the attack-delta report introduces new multi-layer toxic combinations (`true` or `false`).                                                                                   |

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

## Optional receipt upload to a self-hosted Panoptes desk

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

To enforce pre-merge blast-radius gating alongside engine scans, pass `--attack-delta <file>` with optional `--fail-on-new-attack-paths`, `--fail-on-toxic-combinations`, and `--pr-comment-out <file>` flags. See [Pre-Merge Attack-Path Delta Scanner](attack-path-delta-scanner.md).

Partial-engine honesty is enforced across both CLI and GitHub Action runs:

- Engines listed in `--engines` without an input report are recorded as `not_run` (`invocations[0].properties.enginesNotRun`), while engines that exited non-zero (recorded via `--engine-status-file <file>` or `--failed-engine <engine[=reason]>`) or emitted malformed JSON are recorded as `failed` (`invocations[0].properties.enginesFailed`, setting `invocations[0].executionSuccessful` to `false`).
- A check that failed or did not run is never presented as a pass. Partial-engine warnings always appear in terminal tables, `--summary-markdown`, and `$GITHUB_STEP_SUMMARY`. Enable `--fail-on-partial-engine` (or `fail-on-partial-engine: 'true'` in `action.yml`) to block merges whenever any requested engine fails or does not run.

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
