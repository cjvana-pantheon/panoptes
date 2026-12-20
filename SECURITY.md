# Security Policy

Panoptes (`https://github.com/eventools-io/panoptes`) is a strictly defensive, authorized, non-destructive open-source security operations platform. This document defines how to report vulnerabilities privately, which versions receive security updates, and the core trust boundaries of a self-hosted installation.

## Supported versions

| Version / branch | Security updates | Notes                                                             |
| ---------------- | ---------------- | ----------------------------------------------------------------- |
| `1.x` (`latest`) | Supported        | Current MIT release line published to GHCR with SLSA provenance.  |
| `main`           | Supported        | Active development branch; security fixes land before tagging.    |
| `< 1.0`          | Not supported    | Upgrade to the current `1.x` release using verified GHCR digests. |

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

## Defensive-only scope

Panoptes is strictly defensive and non-destructive:

- Zero offensive exploit payloads, weaponized PoCs, automated exploitation harnesses, or credential-stuffing tools.
- Every optional scanner engine, outbound probe, cloud/Kubernetes/host posture collector, provider feed, alert sink, and LLM provider starts **off** by default.
- Passive surface checks and outbound webhooks enforce strict HTTPS/host allowlists, disable unexpected redirects, and block private, loopback, link-local, and cloud metadata IP ranges.

## Operate a trusted installation

- **Shared access:** For [shared access](docs/shared-access.md), require exact approved identities, protect the entire hostname, preserve the public `Host` header, verify the signed application assertion at the origin, and keep bearer API/MCP traffic on a separate loopback listener.
- **Isolation and host access:** Keep one team per installation. Restrict Docker socket access, local accounts, network exposure, backup storage, and `mode 0600` `.env` or secret files.
- **Least-privilege tokens and DB roles:** Grant the narrowest [token scope](docs/api.md) per integration and revoke unused tokens. Runtime containers connect as least-privilege PostgreSQL roles (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`), never as `postgres` or table owners.
- **Untrusted evidence:** Treat imported reports, repository files, commit messages, provider logs, and AI drafts as untrusted data. Review findings, handoffs, and exports before sharing.
- **Encrypted secrets and optional AI:** Optional [model providers](docs/models.md) and [ChatGPT drafts](docs/investigations.md) are off by default, enforce hard daily and monthly spend caps, redact sensitive fields before sending, and store UI-managed credentials encrypted with AES-256-GCM under a host key file (`PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE`). Plaintext secrets are never returned by capabilities or written to backups.
- **Host CLI snapshots:** The optional [Mac reader](docs/provider-sync.md) uses the operator's signed-in CLIs on the host. Mount only the bounded snapshot directory read-only into the worker, keeping login files and CLI homes outside the container.
- **Backups and recovery:** Backups contain confidential operational records. Store encrypted copies off-host and test restoration using [the recovery guide](docs/recovery.md) before relying on them.

## Supply-chain verification and maintenance

The public repository enforces automated security controls on every change:

- **CodeQL** (`.github/workflows/codeql.yml` with `.github/codeql/codeql-config.yml`) scanning JavaScript/TypeScript and GitHub Actions with `security-extended` queries (excluding immutable SHA-256-pinned `vendor/**` bundles).
- **Dependency Review** (`.github/workflows/dependency-review.yml`) blocking PRs with high/critical vulnerabilities or copyleft/AGPL/GPL license regressions.
- **OpenSSF Scorecard** (`.github/workflows/scorecard.yml`) auditing pinned 40-character Action SHAs, SHA-256-pinned standalone `pnpm` downloads, `fast-check` property-based security fuzz suites, minimal token permissions, Repository Rulesets, and immutable releases.
- **Dependabot** ([.github/dependabot.yml](.github/dependabot.yml)) proposing weekly grouped updates for npm/pnpm workspaces, GitHub Actions, Docker, and Compose alongside immediate security alerts.
- **Signed immutable releases** with multi-arch GHCR images (`linux/amd64`, `linux/arm64`), CycloneDX SBOMs, and SLSA Build Provenance attestations for both OCI images and release assets (including attached `panoptes-release.sigstore.json` bundles verifiable via `gh attestation verify`).

For unattended upgrades with verified pre-update backups and automatic rollback, see [automatic GHCR updates](docs/auto-updates.md). Review changes and run [the build and recovery checks](CONTRIBUTING.md) before upgrading production installations. A passing automated check does not establish that an installation is secure.
