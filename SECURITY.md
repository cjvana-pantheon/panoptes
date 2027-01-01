# Security Policy

Panoptes (`https://github.com/eventools-io/panoptes`) is an authorized open-source security operations platform, defensive by default with a separately acknowledged offensive red-team mode. This document defines how to report vulnerabilities privately, which versions receive security updates, and the core trust boundaries of a self-hosted installation.

## Supported versions

| Version / branch    | Security updates | Notes                                                                              |
| ------------------- | ---------------- | ---------------------------------------------------------------------------------- |
| `v2.1.x` (`latest`) | Supported        | Current MIT release line published to GHCR with SLSA provenance and SBOM bundles.  |
| `main`              | Supported        | Release branch; security fixes and weekly nightly promotions land here first.      |
| `nightly`           | Supported        | Pre-release qualification branch; validated daily before promotion to `main`.      |
| `< 2.1`             | Not supported    | Upgrade to the current `v2.1.x` release using verified GHCR digests or Helm chart. |

Keep advisory drafts, fleet exports, Jira previews and gateway diagnostics private. Approval of advisory wording in Panoptes does not send a report to the maintainers.

## Report a vulnerability privately

Do **not** open a public GitHub issue, pull request, or discussion for suspected security vulnerabilities.

Report security issues privately using **GitHub Private Vulnerability Reporting** on `https://github.com/eventools-io/panoptes/security/advisories/new`.

Include:

- Affected release tag, container image digest, or commit SHA.
- Affected surface (API, worker, scanner engine, MCP adapter, database role, web console, or auto-updater).
- Expected behavior, observed behavior, and a minimal reproduction using synthetic data only (`example.test`, `demo/api-service`).
- Exclude live credentials, sign-in links, customer records, private reports, and internal hostnames.

### Response SLA

- **Acknowledgement:** Within 48 hours of submission.
- **Initial triage and severity assessment:** Within 5 business days.
- **Remediation and coordinated disclosure:** Target 30 days for critical/high issues and up to 90 days for standard coordinated disclosure, or earlier once a reviewed patch and signed GHCR release are published.

## Authorized execution scope

Default scanners are defensive and non-destructive. The [red-team offensive mode](docs/redteam.md#offensive-actions) is a separate, off-by-default boundary:

- Offensive HTTP actions require an active signed-in administrator, explicit scope, workflow and action acknowledgements, fresh admission checks, and one-attempt execution. Model drafts never execute by themselves.
- Repository builds require the isolated Linux Bubblewrap runner and verified delegated cgroup-v2 resource limits, a private size-limited checkout, no network or scanner secret mounts, bounded output and runtime, and process cleanup. Missing runner support blocks execution.
- Every optional scanner engine, outbound probe, cloud/Kubernetes/host posture collector, provider feed, alert sink, and LLM provider starts **off** by default.
- Passive surface checks and outbound webhooks enforce strict HTTPS/host allowlists, disable unexpected redirects, and block private, loopback, link-local, and cloud metadata IP ranges.

## Operate a trusted installation

For concurrent [behavioral reviews](docs/api.md#query-the-live-rest-contract), submit the revision that the operator saw. Treat evidence and campaign membership as untrusted context. A conflict calls for another review.

- **Shared access:** For [shared access](docs/shared-access.md), require exact approved identities, protect the entire hostname, preserve the public `Host` header, verify the signed application assertion at the origin, and keep bearer API/MCP traffic on a separate loopback listener.
- **Isolation and host access:** Keep one team per installation. Restrict Docker socket access, local accounts, network exposure, backup storage, and `mode 0600` `.env` or secret files.
- **Least-privilege tokens and DB roles:** Grant the narrowest [token scope](docs/api.md) per integration and revoke unused tokens. Runtime containers connect as least-privilege PostgreSQL roles (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`), never as `postgres` or table owners.
- **Untrusted evidence:** Treat imported reports, repository files, commit messages, provider logs, and AI drafts as untrusted data. Review findings, handoffs, and exports before sharing.
- **Encrypted secrets and optional AI:** Optional [model providers](docs/models.md) and [ChatGPT drafts](docs/investigations.md) are off by default, enforce hard daily and monthly spend caps, redact sensitive fields before sending, and store UI-managed credentials encrypted with AES-256-GCM under a host key file (`PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE`). Plaintext secrets are never returned by capabilities or written to backups.
- **Host CLI snapshots:** The optional [Mac reader](docs/provider-sync.md) uses the operator's signed-in CLIs on the host. Mount only the bounded snapshot directory read-only into the worker, keeping login files and CLI homes outside the container.
- **Backups and recovery:** Backups contain confidential operational records. Store encrypted copies off-host and test restoration using [the recovery guide](docs/recovery.md) before relying on them.

## Supply-chain verification and maintenance

Scanner images bind their notice labels to the resolved engine manifest and pinned verbatim license/notice texts. The [scanner notice gate](docs/agents/scanners.md#scanner-notice-provenance) refuses unreviewed upstream tags before generating the artifact. Parser compatibility and a verified release-asset download do not replace that release-specific license review.

The public repository enforces automated security controls on every change:

- **CodeQL** (`.github/workflows/codeql.yml` with `.github/codeql/codeql-config.yml`) scanning JavaScript/TypeScript and GitHub Actions with `security-extended` queries (excluding immutable SHA-256-pinned `vendor/**` bundles).
- **Dependency Review** (`.github/workflows/dependency-review.yml`) blocking PRs with high/critical vulnerabilities or copyleft/AGPL/GPL license regressions.
- **Workflow & Helm Lint Gate** (`.github/workflows/verify.yml`) verifying SHA-256-pinned `actionlint`, 40-character Action SHA pinning, top-level `permissions: {}`, `helm lint charts/panoptes`, and POSIX shell scripts on every pull request.
- **OpenSSF Scorecard** (`.github/workflows/scorecard.yml`) auditing pinned 40-character Action SHAs, SHA-256-pinned standalone `pnpm` downloads, deterministic + `fast-check` property-based security fuzz suites (`.github/workflows/fuzz.yml`, `packages/core/src/fuzz.test.ts`, `apps/api/src/webauthn-fuzz.test.ts`, `packages/capabilities/src/fuzz.test.ts`, `apps/scanner/src/parity/fuzz.test.ts`), minimal token permissions, Repository Rulesets, and immutable releases.
- **Dependabot** ([.github/dependabot.yml](.github/dependabot.yml)) proposing weekly grouped updates with supply-chain version cooldowns for npm/pnpm workspaces and GitHub Actions (alongside Docker and Compose tracking and immediate un-delayed security alerts).
- **Signed immutable releases** (`.github/workflows/release-ghcr.yml`) with multi-arch GHCR images (`linux/amd64`, `linux/arm64`), CycloneDX SBOMs attested via `actions/attest`, SLSA Build Provenance attested via `actions/attest-build-provenance`, signed Helm OCI charts, and attached `panoptes-release.sigstore.json` Sigstore bundles for release assets.

### Verify SLSA provenance and Sigstore bundles

Before deploying a release image or verifying downloaded release assets, check cryptographic provenance and SBOM attestations with the GitHub CLI (`gh attestation verify`):

```sh
# 1. Verify SLSA Build Provenance on published multi-arch GHCR images (pin by @sha256 digest):
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk@sha256:<digest> \
  --owner eventools-io

gh attestation verify oci://ghcr.io/eventools-io/panoptes/scanner@sha256:<digest> \
  --owner eventools-io

gh attestation verify oci://ghcr.io/eventools-io/panoptes/edr-sensor@sha256:<digest> \
  --owner eventools-io

# 2. Verify attached CycloneDX SBOM attestations on GHCR images:
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk@sha256:<digest> \
  --owner eventools-io \
  --predicate-type https://cyclonedx.org/bom

# 3. Verify GitHub Release checksums using the attached offline Sigstore bundle:
gh attestation verify SHA256SUMS.txt \
  --owner eventools-io \
  --bundle panoptes-release.sigstore.json

sha256sum -c SHA256SUMS.txt
```

For unattended upgrades with verified pre-update backups and automatic rollback, see [automatic GHCR updates](docs/auto-updates.md). Review changes and run [the build and recovery checks](CONTRIBUTING.md) before upgrading production installations. A passing automated check does not establish that an installation is secure.
