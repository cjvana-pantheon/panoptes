# Testing, CI, GHAS security, and release lifecycle

[Agent handbook](README.md) / [Root AGENTS.md](../../AGENTS.md) / [Contributing guide](../../CONTRIBUTING.md)

Panoptes treats verification, supply-chain security, and unattended self-hosted upgrades as first-class engineering contracts. Never claim a change is verified from mocks alone when a real PostgreSQL, browser, Docker, or recovery boundary changed.

## Local verification matrix

Select checks proportional to the change, and re-run every invalidated check after your final edit:

| Command                                                                  | Scope proven                                                                                                                                                         | Required when changing                                                                                                              |
| ------------------------------------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| `pnpm lint`                                                              | ESLint (`--max-warnings=0`) across all workspaces + Prettier formatting check.                                                                                       | Every PR (mandatory).                                                                                                               |
| `pnpm typecheck`                                                         | Root + workspace strict TypeScript (`tsc --noEmit`).                                                                                                                 | Every PR touching `.ts`/`.tsx` or configs.                                                                                          |
| `pnpm test`                                                              | Workspace unit & integration tests (core, db, models, capabilities, analytics, api, worker, scanner, site) + root Vitest suites.                                     | Every code PR.                                                                                                                      |
| `pnpm check`                                                             | Combined `pnpm lint && pnpm typecheck && pnpm test`.                                                                                                                 | Baseline gate on every PR.                                                                                                          |
| `pnpm build`                                                             | Full production build across all packages and apps (`apps/site` Vite bundle + TS builds).                                                                            | Every PR before handoff.                                                                                                            |
| `pnpm run docs:generate`                                                 | Regenerates [docs/operations.md](../operations.md) and [docs/operations.json](../operations.json) from the capability registry.                                      | Any capability, input/output schema, scope, or MCP change.                                                                          |
| `pnpm run docs:check`                                                    | Verifies generated reference parity + all doc links, heading anchors, `AGENTS.md`/`CLAUDE.md` contract sync, and `pnpm` script names.                                | Every PR (mandatory).                                                                                                               |
| `pnpm run brand`                                                         | Builds offline `dist/brand.html`, `dist/design.html`, and `dist/panoptes.tokens.json`, verifying embedded fonts, SVG assets, specimens, and WCAG contrast ratios.    | Any `brand/`, `apps/site/src/brand.css`, `parts.css`, `queue-filters.css`, `docs/BRAND_GUIDE.md`, or `docs/DESIGN_GUIDE.md` change. |
| `shellcheck -s sh -S style install.sh && sh -n install.sh`               | Validates POSIX `sh` compatibility and zero warnings for the one-line installer on Linux and macOS.                                                                  | Any `install.sh` change.                                                                                                            |
| `pnpm exec vitest run scripts/install-wizard.test.ts`                    | Verifies runtime detection, secret file hygiene (`0400`/`0600`), Compose config validation, passive Nuclei opt-in, provider env parsing, and systemd/launchd units.  | Any `install.sh` or `scripts/install-wizard.*` change.                                                                              |
| `pnpm e2e`                                                               | Playwright browser operations suite (`e2e/operations.config.ts`), multi-viewport layout, filter focus, offline handbooks, and `@axe-core/playwright` a11y checks.    | Any UI, auth/session, filter, export, or brand handbook change.                                                                     |
| `PANOPTES_TEST_RECOVERY=1 pnpm exec vitest run scripts/recovery.test.ts` | Two-project disposable Docker PostgreSQL backup, side-by-side restore, fresh-cluster restore, role restriction, and corrupt-archive rejection drill.                 | Any migration, DB role, trigger, or `scripts/backup.mjs`/`restore.mjs` change.                                                      |
| `PANOPTES_DEMO_SEED=true pnpm demo`                                      | Idempotent synthetic `Northwind Ledger` (`acme.example`) live demo seed against a disposable local PostgreSQL 17 database (`scripts/demo-seed.test.ts`).             | Any core or enterprise parity table schema or `scripts/demo-seed.mjs` change.                                                       |
| `docker buildx build --platform linux/amd64,linux/arm64 ...`             | Multi-arch image builds (`runtime` -> `desk`, `scanner` -> `scanner`) verifying dual-arch SHA-256 scanner binary checksums and read-only non-root container startup. | Any `Dockerfile`, `compose*.yaml`, `SCANNER_PINNED_VERSIONS.json`, or native dependency change.                                     |

### Focused workspace testing tips

- Target single packages during fast iteration using `pnpm --filter @panoptes/<pkg> test` or `pnpm --filter @panoptes/<pkg> exec vitest run src/path.test.ts`.
- Keep database tests isolated on a dedicated `COMPOSE_PROJECT_NAME` and unused loopback port (`127.0.0.1:<port>`), and tear down cleanly with `docker compose down -v` afterward.
- Playwright browser workers run concurrently (up to 6 workers); give every browser test its own isolated fixture so parallel runs never collide.
- Keep Git hooks (`husky`, `lint-staged`, `commitlint`) intact. Never commit with `--no-verify`.

## Public-repository GitHub Advanced Security (GHAS) controls

Because `github.com/eventools-io/panoptes` is a public MIT repository, Panoptes enables and enforces the full suite of free GitHub security and supply-chain controls in `.github/workflows/` and `.github/dependabot.yml`:

| Control                                | Workflow or setting                                                                             | What it enforces                                                                                                                                                                                                 |
| -------------------------------------- | ----------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **CodeQL**                             | `.github/workflows/codeql.yml` + `.github/codeql/codeql-config.yml`                             | Automated JavaScript/TypeScript and GitHub Actions static security analysis on every PR, `main` push, and weekly schedule (`paths-ignore: vendor/**` excludes immutable SHA-256-pinned upstream vendor bundles). |
| **Dependabot**                         | `.github/dependabot.yml`                                                                        | Automated version and security update PRs for `npm`/`pnpm`, `github-actions`, and `docker` ecosystems; human review required before merge.                                                                       |
| **Dependency Review**                  | `.github/workflows/dependency-review.yml`                                                       | Blocks PRs introducing vulnerable dependencies or disallowed licenses (enforcing MIT / Apache-2.0 / BSD / ISC / unmodified LGPL-2.1; denying AGPL/GPL).                                                          |
| **Secret Scanning + Push Protection**  | Repository security settings                                                                    | Blocks accidental pushes of API keys, private keys, or provider tokens before commits enter history.                                                                                                             |
| **OpenSSF Scorecard**                  | `.github/workflows/scorecard.yml`                                                               | Weekly and `main`-branch supply-chain posture audit (pinned Actions SHAs, minimal `GITHUB_TOKEN` permissions, branch protection, SARIF upload).                                                                  |
| **SLSA Build Provenance Attestations** | `.github/workflows/release-ghcr.yml` (`actions/attest-build-provenance`, `actions/attest-sbom`) | Cryptographically signs SLSA build provenance and CycloneDX SBOM attestations for every published multi-arch GHCR image digest (`ghcr.io/eventools-io/panoptes/{desk,scanner}`).                                 |
| **Static Docs Portal**                 | `.github/workflows/pages.yml` (`scripts/build-pages-site.mjs`)                                  | Builds `dist/pages/` with embedded Brand/Design guides, Design Tokens JSON, and sanitized HTML guides with zero inline scripts and deploys via pinned GitHub Pages actions.                                      |

## Reusable GitHub Action, SARIF 2.1.0 gate, and Kubernetes Helm chart

- **Reusable GitHub Action (`action.yml` + `scripts/panoptes-sarif-gate.mjs`):** Runs selected engines inside the read-only `ghcr.io/eventools-io/panoptes/scanner` container, strictly redacts secrets before emitting SARIF 2.1.0, optionally uploads annotations via SHA-pinned `github/codeql-action/upload-sarif`, evaluates `--fail-on`, and optionally uploads receipts to a self-hosted Panoptes desk. Verified by `scripts/panoptes-sarif-gate.test.ts`; operator docs in [docs/github-action.md](../github-action.md).
- **Hardened Kubernetes Helm chart (`charts/panoptes/`):** Deploys non-root UID `1000`, `readOnlyRootFilesystem: true`, `capabilities.drop: ["ALL"]`, `RuntimeDefault` seccomp, `automountServiceAccountToken: false`, pre-install/pre-upgrade `job-migrate`, optional cluster-internal MCP Service, and default-deny NetworkPolicies with ExternalSecrets-compatible `existingSecret` refs (zero plaintext passwords). Verified by `scripts/helm-chart.test.ts`; operator docs in [docs/kubernetes.md](../kubernetes.md).

### GitHub Actions hardening rules for agents

Whenever editing any file under `.github/workflows/`:

1. Pin every third-party Action to a **full 40-character commit SHA** with a trailing version comment (never mutable `@v4` or `@main` tags).
2. Declare explicit minimal `permissions:` at workflow and job level (default `contents: read`; grant `packages: write`, `id-token: write`, `attestations: write`, or `security-events: write` ONLY on the exact job that needs it).
3. Never interpolate untrusted PR titles, branch names, commit messages, or issue bodies inside `run:` shell commands (`${{ github.event.pull_request.title }}`); pass via sanitized `env:` variables if needed.
4. Keep PR workflows isolated from release/publishing credentials; never expose GHCR publish tokens to fork pull requests (`pull_request_target` is prohibited for untrusted code execution).
5. Run `actionlint` and `zizmor` against modified workflows before pushing.

## GHCR publishing and `panoptes-autoupdate` systemd release lifecycle

Tagged releases and `main` builds publish signed, multi-arch (`linux/amd64`, `linux/arm64`) OCI images to GitHub Container Registry via `.github/workflows/release-ghcr.yml`:

- `ghcr.io/eventools-io/panoptes/desk` (`--target runtime`: API, Worker, Migrations, static Site)
- `ghcr.io/eventools-io/panoptes/scanner` (`--target scanner`: Optional 9-binary read-only Scanner)

Each release publishes exact immutable digests, semantic tags (`vX.Y.Z`, `vX.Y`), CycloneDX SBOMs, and SLSA Build Provenance attestations verifiable with `gh attestation verify`.

### Self-hosted `panoptes-autoupdate` systemd lifecycle

For self-hosted Linux servers running Docker Compose, Panoptes provides `pnpm run autoupdate` (`scripts/autoupdate.mjs`) and an opt-in `infra/systemd/panoptes-autoupdate.service` + `infra/systemd/panoptes-autoupdate.timer` systemd unit pair designed for safe, reversible upgrades:

1. **Channel pinning:** Tracks an explicit tag or release channel (never unverified arbitrary branches) and checks upstream digest + provenance attestation (when `gh` or `cosign` verification is enabled) before pulling.
2. **Pre-upgrade backup gate:** Runs `pnpm backup` (or container-backed logical snapshot) to a mode `0600` archive and verifies gzip + SHA-256 integrity BEFORE touching any running container or running migrations. If backup fails, the update aborts cleanly with zero service disruption.
3. **Preserve host overlays and secrets:** Retains all host-local Compose overlays (`compose.access.yaml`, `compose.scanner.yaml`, `compose.models.yaml`, local `.env`, `0400` secret files, and PostgreSQL data volumes) untouched.
4. **Atomic migrate and health wait:** Runs the `migrate` service first (single-transaction forward-only `public.schema_migrations` check), then recreates `api`, `worker`, and enabled `scanner` with `--wait` healthchecks and verifies `/healthz` readiness.
5. **Safe failure handling:** Never deletes the previous database snapshot or previous image digest during rollout. If migrations fail, PostgreSQL rolls back cleanly and prior containers stay intact; if post-upgrade healthchecks fail, logs exit non-zero and alerts the operator with the exact pre-upgrade backup path for deterministic side-by-side `pnpm restore`.

### One-line installer (`install.sh`) and setup wizard (`scripts/install-wizard.mjs`)

For turnkey self-hosted deployments, [install.sh](../../install.sh) and [scripts/install-wizard.mjs](../../scripts/install-wizard.mjs) (`pnpm run install:wizard`) stage the minimal runtime bundle into `~/.local/share/panoptes` (`0700`) and enforce these operational invariants:

1. **Runtime detection priority:** Checks `docker` (`docker compose` + reachable `docker info`), then `podman` (`podman compose` or `podman-compose`), then `nerdctl` (`nerdctl compose`), then falls back to Bare-Metal Native Mode with OS-specific prerequisite instructions.
2. **Secret-file discipline:** Always writes the 32-byte AES-256-GCM host vault key (`secrets/model-key-encryption.private`), optional LLM provider keys (`secrets/<provider>.key`), OIDC client secrets (`secrets/oidc-client-secret.private`), scanner GitHub tokens (`secrets/scanner-github-token.private`), and cloud posture files with mode `0400` (never in `.env`), mounts them read-only via `0600` `compose.local.yaml`, and preserves existing secrets and overlays across idempotent re-runs.
3. **Opt-in boundaries:** Keeps passive Nuclei off by default (`PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=false`) unless explicitly enabled with validated owned public hostnames, keeps worker provider feeds in `0600` `worker.env` matching `apps/worker/src/providers/settings.ts`, and supports `--demo` (`PANOPTES_DEMO_SEED=true`) with zero external credentials.
4. **Update and backup timers:** Generates user-level Linux `systemd` units (`panoptes-autoupdate.{service,timer}`, `panoptes-backup.{service,timer}`) or macOS `LaunchAgents` (`io.eventools.panoptes.{autoupdate,backup}.plist`) plus bare-metal service templates, keeping `compose.local.yaml`, `.env`, `worker.env`, and `scanner.env` protected across `scripts/autoupdate.mjs` upgrades.

## Same-PR documentation sync

Update `docs/agents/testing-ci-and-release.md`, [AGENTS.md](../../AGENTS.md), [CONTRIBUTING.md](../../CONTRIBUTING.md), and [SECURITY.md](../../SECURITY.md) in the same PR whenever you change test commands, CI/GHAS workflows, license policies, Docker build steps, or the `panoptes-autoupdate` release flow.
