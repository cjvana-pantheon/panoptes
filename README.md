[![Panoptes - Every scanner reports. Few tell you what connects. Argus Panoptes with an orange sight line, eye brackets and a graduated dial.](docs/panoptes-banner.png)](docs/argus-panoptes.png)

<p align="center">
  <strong>All-seeing security operations, self-hosted on your terms.</strong>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-0a0a0b" alt="MIT License"></a>
  <a href="https://github.com/eventools-io/panoptes/actions/workflows/verify.yml"><img src="https://github.com/eventools-io/panoptes/actions/workflows/verify.yml/badge.svg" alt="Verify CI"></a>
  <a href="https://github.com/eventools-io/panoptes/actions/workflows/codeql.yml"><img src="https://github.com/eventools-io/panoptes/actions/workflows/codeql.yml/badge.svg" alt="CodeQL"></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/eventools-io/panoptes"><img src="https://api.scorecard.dev/projects/github.com/eventools-io/panoptes/badge" alt="OpenSSF Scorecard"></a>
  <a href="https://github.com/eventools-io/panoptes/pkgs/container/panoptes%2Fdesk"><img src="https://img.shields.io/badge/ghcr.io-amd64%20%7C%20arm64-ff6b35" alt="GHCR Multi-Arch Images"></a>
</p>

---

Panoptes is an MIT-licensed, self-hosted, strictly defensive security operations platform built on PostgreSQL 17 and Docker Compose. It runs deterministic multi-engine code, secret, SBOM, IaC, cloud/Kubernetes/host posture, and post-quantum cryptography (PQC) checks on your own infrastructure, connects findings to services, attack paths, compliance controls, and incidents, and offers optional spend-capped AI drafts that humans review and decide.

> **Why the name Panoptes?** Panoptes takes its name from **[Argus Panoptes](docs/argus-panoptes.png)** ("all-seeing"), the hundred-eyed watchman of Greek mythology. The name reflects the platform's goal: continuous, wide-spectrum visibility across code, dependencies, secrets, cloud accounts, databases, and post-quantum cryptography from your own infrastructure, while keeping humans in charge of every decision.

[Operator handbook](docs/README.md) | [MCP setup guide](docs/mcp.md) | [Auto-updates](docs/auto-updates.md) | [Agent guide](docs/agents.md) | [Agent engineering handbook](docs/agents/README.md) | [Brand guide](docs/BRAND_GUIDE.md) | [Design guide](docs/DESIGN_GUIDE.md) | [Change instructions](AGENTS.md)

![The Trends tab shows open work, opening and closing trends, overdue items and severity. All data is fictional.](docs/overview.png)

## What makes Panoptes different

Most open-source security stacks either stop at isolated scanner CLI output or act as passive ticket aggregators without native scanning, graph diffing, or incident context. Panoptes ships deterministic multi-engine scanning, cross-layer correlation, attack-path diffing, compliance evidence, and human-reviewed case workflows in one MIT-licensed PostgreSQL 17 and Docker Compose deployment:

- **Cross-layer Auth-Parity and Route-Outlier Matrix (`auth-parity`):** Extracts routes across 14 frameworks (Hono, Express, Fastify, Next.js App Router and Pages API, FastAPI, Flask, Django/DRF, Go `chi`/`gin`/`net/http`, Rust `axum`/`actix-web`, and Supabase Edge `verify_jwt` settings) and 5 proxy layers (Nginx, Caddy, Traefik, Netlify, Cloudflare) to catch missing-auth sibling routes, role downgrades, BOLA/IDOR missing tenant scope, and proxy path-normalization mismatches with peer evidence ([Auth-Parity guide](docs/auth-parity-scanner.md)).
- **Pre-merge Attack-Path Delta Graph-Diff PR Gate (`attack-delta`):** Computes deterministic blast-radius diffs across Terraform, Kubernetes, Docker Compose, GitHub Actions, IAM JSON, CORS/ingress, and Supabase RLS diffs, blocking pull requests in GitHub Actions on net-new reachable paths and 7 multi-layer toxic combinations ([Attack-Path Delta guide](docs/attack-path-delta-scanner.md)).
- **Multi-ecosystem zero-day Intent-Drift (`intent-drift`):** Performs deterministic behavioral capability diffing (`postinstall` hooks on patch bumps, `env_harvest` + network/exec trojan trifecta, same-version integrity hash mutations, Shannon-entropy obfuscation, SLSA provenance regression, and typosquatting) across `pnpm`, `npm`, `Cargo`, `uv`/`poetry`, and GitHub Actions before any CVE advisory exists ([Intent-Drift guide](docs/intent-drift-scanner.md)).
- **Mosca (`X + Y > Z`) HNDL Cryptographic Lifespan Urgency (`hndl-pqc`):** Combines CycloneDX 1.7 CBOMs, SSRF-guarded live TLS 1.3 `X25519MLKEM768` probing, and data-sensitivity retention modeling to separate immediate Harvest-Now-Decrypt-Later emergencies from ephemeral classical noise ([HNDL PQC guide](docs/hndl-pqc-scanner.md)).
- **Unified AI agent, MCP, and IDE supply-chain guard (`agent-guard`):** Ships 27 deterministic rules covering invisible Unicode Tag (`U+E0000`-`U+E007F`) ASCII smuggling, BiDi Trojan Source, variation-selector steganography, HTML-comment prompt smuggling, MCP cross-tool poisoning, canonical SHA-256 rug-pull drift (`panoptes-mcp-lock.json`), and IDE/Devcontainer/git hooks natively inside the same finding, graph, and SARIF platform ([Agent Guard guide](docs/agent-supply-chain-scanner.md)).
- **Surface-first defensive security dogfooding (`panoptes dogfood`):** Supports 12 static surface kinds, deterministic risk-ordered review plans, dual-principal sign-off enforcement for `authz-object` and `authz-role`, and mandatory **Not Checked & Blocked Coverage** tables exported to PTaaS/SARIF alongside a drop-in agent skill (`.agents/skills/panoptes-dogfood/SKILL.md`; [Dogfooding guide](docs/security-dogfooding.md)).
- **Deterministic Static Package Reachability & Inbound VEX (`reachability`, `panoptes vex`):** Zero-LLM static import reachability across JS/TS, Python, Go, and Rust (`findings.evidence.reachability` with `file:line` import-site citations integrated into Composite Risk Scoring without ever auto-closing findings) paired with strictly offline OpenVEX v0.2.0 and CycloneDX 1.4-1.6 VEX ingestion (`vex.import`/`list`/`revoke`/`for_finding`, `panoptes vex import`, advisory provenance only) ([Scanning guide](docs/scanning.md), [Operator CLI](docs/cli.md)).
- **Formal Risk Exception Register & Developer PR Security Gate (`workflow`, `panoptes scan --diff`):** Time-boxed risk exceptions (1-90 days; critical `<= 30` days with mandatory compensating controls, risk owners, early revocation, linked renewal chains, and automatic worker expiry notifications) alongside diff-scoped local/CI scanning (`panoptes scan --diff` / `--staged`, `--format pr-markdown`) and strictly opt-in sticky PR comments in `action.yml` ([Workflow guide](docs/workflow.md), [GitHub Action guide](docs/github-action.md)).
- **7 access gateways, local passwords/passkeys, configurable OIDC trust modes, and 8 AI drafting providers:** Self-host with built-in local **Email & Password**, **WebAuthn / FIDO2 Passkeys**, and live UI-configured **OIDC SSO** (`/providers`, zero restarts, supporting `allowlist`, `existing_accounts`, `idp_groups`, and `issuer` trust modes plus `allowed_groups` / `admin_groups`), or deploy behind Localhost, Tailscale Serve, Cloudflare Access, Reverse Proxy (Caddy, Nginx, Traefik, **Pangolin** `preset: pangolin`, HAProxy with Authelia, Authentik, oauth2-proxy, or Custom headers), Gateway JWT (Pomerium, Google Cloud IAP, AWS ALB, or Custom JWKS), or VPN/LAN ([Access Gateways guide](docs/access-gateways.md), [OIDC SSO guide](docs/oidc-sso.md)). Optional AI drafting supports 7 server/workstation providers (OpenRouter, Anthropic, OpenAI, Google Gemini, local Ollama, local `llama.cpp` `llama-server`, and self-hosted LiteLLM AI gateways) plus optional ChatGPT Codex case drafts -- all off by default, spend-capped, source-redacted, and human-decided ([models](docs/models.md), [investigations](docs/investigations.md)).

### How Panoptes compares

| Capability                                                 | Panoptes                                        | Aikido Security                     | Wiz                                  | DefectDojo                           | Trivy + Prowler + Gitleaks       | Socket.dev / GuardDog            | Wazuh + Falco                     |
| ---------------------------------------------------------- | ----------------------------------------------- | ----------------------------------- | ------------------------------------ | ------------------------------------ | -------------------------------- | -------------------------------- | --------------------------------- |
| **License and hosting**                                    | MIT, self-hosted (Postgres 17 + Compose)        | Commercial SaaS                     | Commercial SaaS                      | BSD-3 / Pro, self-hosted             | Apache-2.0 / MIT CLI tools       | Commercial SaaS / Apache-2.0 CLI | GPL-2.0 / Apache-2.0, self-hosted |
| **Unified scan + triage desk**                             | Built-in (9 external binaries + native engines) | Built-in (SaaS)                     | Built-in (cloud + code SaaS)         | Aggregation only (external scanners) | DIY glue (no unified desk or DB) | Supply-chain only                | Host SIEM / runtime alerts        |
| **Cross-layer Auth-Parity & BOLA matrix (`auth-parity`)**  | Built-in (14 frameworks, 5 proxies)             | No (generic SAST/DAST)              | No (cloud API inventory)             | No                                   | No                               | No                               | No                                |
| **Pre-merge Attack-Path Delta PR gate (`attack-delta`)**   | Built-in (graph diff + 7 toxic combos)          | Partial (reachability / PR checks)  | Built-in (cloud graph + Wiz CLI)     | No                                   | No (isolated findings)           | No                               | No                                |
| **Zero-day Intent-Drift (`intent-drift`)**                 | Built-in (`pnpm`, `npm`, `Cargo`, PyPI, GHA)    | Partial (malware feed / Safe Chain) | Partial (package malware intel)      | No                                   | No (advisory CVEs only)          | Built-in (primary focus)         | No                                |
| **Mosca (`X + Y > Z`) HNDL PQC + TLS ML-KEM (`hndl-pqc`)** | Built-in (CBOM + TLS probe + Mosca)             | No                                  | Partial (crypto / TLS inventory)     | No                                   | No                               | No                               | No                                |
| **AI agent, MCP & IDE guard (`agent-guard`)**              | Built-in (27 rules + MCP lockfile)              | Partial (AI code / MCP checks)      | Partial (AI-SPM cloud models)        | No                                   | No                               | Partial (MCP package checks)     | No                                |
| **Surface-first dogfooding ledger (`panoptes dogfood`)**   | Built-in (12 surfaces, dual-principal)          | No                                  | No                                   | Partial (manual engagements)         | No                               | No                               | No                                |
| **Access gateways & optional AI drafting**                 | 7 gateways; 7 server + Codex AI (off)           | SaaS SSO; vendor AI autofix         | SaaS SSO; vendor AI                  | OIDC/SAML; no native AI drafting     | CLI only                         | SaaS SSO / CLI                   | OIDC/RBAC; no native AI drafting  |
| **eBPF kernel EDR & high-volume SIEM**                     | No (defensive desk + OTLP intake)               | Partial (in-app Zen firewall)       | Built-in (Wiz Defend runtime sensor) | No                                   | No                               | No                               | Built-in (primary focus)          |

**When to pair or choose another tool:** Pair Panoptes with **Falco** or **Wazuh** when you need eBPF kernel/syscall runtime EDR or high-volume petabyte SIEM log retention (Panoptes ingests OTLP alerts and correlates cases, rather than deploying kernel agents or a raw log lake). Choose **Wiz** or **Aikido Security** if you prefer a managed commercial SaaS control plane with vendor-operated cloud connectors and commercial SLAs. Choose **DefectDojo** if you primarily want a standalone vulnerability aggregator with parsers for 150+ commercial enterprise scanners.

## Capabilities at a glance

Every scanner engine, cloud collector, alert sink, and LLM provider starts **off** by default. Core triage, correlation, compliance scoring, attack-path graphs, and search work 100% deterministically with zero external calls.

| Domain                                   | What Panoptes includes                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                     |
| ---------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **9 External Binaries & Native Engines** | Dual-arch SHA-256-verified **OpenGrep** (86 rules across 12 packs), **Gitleaks**, **Kingfisher**, **Trivy** (IaC + CVE), **Syft** (CycloneDX 1.7 / SPDX 2.3 SBOMs), **OSV-Scanner**, **Zizmor**, **Actionlint**, opt-in strictly passive **Nuclei** (exploit tags stripped, SSRF socket-pinned) plus native engines (13 core `SCANNER_ENGINES` toggles + 5 flagship native analyzers: **[Agent Guard](docs/agent-supply-chain-scanner.md)**, **[Intent-Drift](docs/intent-drift-scanner.md)**, **[Auth-Parity](docs/auth-parity-scanner.md)**, **[Attack-Path Delta](docs/attack-path-delta-scanner.md)**, and **[HNDL PQC](docs/hndl-pqc-scanner.md)** with CBOM + TLS 1.3 `X25519MLKEM768`, plus deterministic zero-LLM **Static Package Reachability** across JS/TS, Python, Go, and Rust, `panoptes dogfood`, **CSPM / KSPM / Host CIS**, CIEM/DSPM, and Postgres `security_monitor` checks). See [scanning](docs/scanning.md).        |
| **16 Read-Only Providers & 6 Sinks**     | Read-only collectors for **GitHub**, **Netlify**, **Supabase**, **Cloudflare**, **Stripe**, **Dependabot**, **AWS**, **GCP**, **Azure / Entra ID**, **GitLab**, **Vercel**, **Okta**, **Auth0**, **Google Workspace**, **Sentry**, and **Datadog** (plus [OpenTelemetry](docs/telemetry.md) and the optional [Mac reader](docs/provider-sync.md)); alert/ticketing fanout to **Discord**, **Slack**, **PagerDuty**, **Linear**, **Jira**, and **HMAC-SHA256 Webhooks**. See [providers](docs/providers.md) and [inbox](docs/inbox.md).                                                                                                                                                                                                                                                                                                                                                                                                     |
| **7 Compliance Frameworks & Exceptions** | Declarative catalogs and audit evidence exports (`JSON`, `CSV`, `Markdown`, `OSCAL`) for **SOC 2**, **ISO 27001**, **NIST CSF 2.0**, **CIS v8.1**, **OWASP ASVS**, **OWASP LLM Top 10 / MCP Guardrails**, and **NSA CNSA 2.0 / NIST PQC** with dual-clock severity SLAs and a **Formal Risk Exception Register** (1-90d / critical `<= 30d` with compensating controls, risk owners, early revocation, renewal chains, and automatic expiry). See [controls](docs/controls.md), [workflow](docs/workflow.md), and [governance](docs/governance.md).                                                                                                                                                                                                                                                                                                                                                                                        |
| **CTEM, MITRE, VEX & PTaaS**             | Multi-hop attack-path blast-radius and crown-jewel scoring, pre-merge [Attack-Path Delta & Graph-Diff PR Gate](docs/attack-path-delta-scanner.md) with 7 multi-layer toxic combinations and opt-in sticky PR comments, **MITRE ATT&CK** detection coverage matrix across 23 detection rules and 24 playbooks with explicit blind spots, inbound **OpenVEX v0.2.0 & CycloneDX 1.4-1.6 VEX** provenance (`vex.import`/`list`/`revoke`/`for_finding`), defensive **STRIDE** and purple-team tabletop briefs, **PTaaS** pentest report intake (SARIF, Burp, ZAP, Nuclei, Trivy, CycloneDX, CSV, Markdown, `panoptes-ptaas-dogfood-v1`) with safe proof-of-fix retests, and surface-first [defensive security dogfooding](docs/security-dogfooding.md) (`panoptes dogfood`). See [report intake](docs/report-intake.md).                                                                                                                        |
| **7 Optional Multi-LLM Providers**       | **OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, local **Ollama**, local **llama.cpp** (`llama-server`), and self-hosted **LiteLLM AI Gateways** (dual OpenAI/Anthropic wire, `/model/info` discovery, `/key/info` cost/budget accounting, OIDC token broker support, host allowlists, and operator ZDR attestation) behind an AES-256-GCM encrypted vault, Zero Data Retention (ZDR) routing guards, hard daily/monthly spend caps, source redaction, and draft-only human approvals. Also supports optional [ChatGPT case drafts](docs/investigations.md). See [models](docs/models.md).                                                                                                                                                                                                                                                                                                                                    |
| **Security & Operations Built In**       | Least-privilege PostgreSQL roles (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`), internal-only Compose PostgreSQL default (`compose.db-loopback.yaml` opt-in) with container-first admin bootstrap, read-only non-root containers (`cap_drop: [ALL]`), universal zero-trust [access gateways](docs/access-gateways.md) (Tailscale, Authelia, Authentik, oauth2-proxy, Pomerium, Google IAP, AWS ALB, [Cloudflare Access](docs/shared-access.md), [OIDC SSO](docs/oidc-sso.md) with 4 configurable trust modes and `allowed_groups`) with loopback listener separation, strictly opt-in proxied `/mcp` (`PANOPTES_PUBLIC_MCP_ENABLED=true` and Helm `config.publicMcp.enabled`), verified logical [backup and recovery](docs/recovery.md), Streamable HTTP **MCP** ([docs/mcp.md](docs/mcp.md)) and REST API ([docs/api.md](docs/api.md), [OpenAPI 3.1](docs/openapi.json)), and atomic GHCR [auto-updates](docs/auto-updates.md). |

## 5-minute GHCR self-host quickstart

Install Panoptes with the POSIX one-line installer and interactive setup wizard (`install.sh` and `scripts/install-wizard.mjs`), which auto-detects `docker`, `podman`, `nerdctl`, or bare-metal Node.js 24, generates `0400` host vault keys (never in `.env`), and validates Compose before launch:

```sh
curl -fsSL https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh | sh
```

Prefer to inspect the script before running it (verify-first), or launch a zero-credential Interactive Demo Sandbox (`--demo`):

```sh
curl -fsSL -o install.sh https://raw.githubusercontent.com/eventools-io/panoptes/main/install.sh
less install.sh
sh install.sh
# Optional zero-credential demo sandbox or non-interactive dry run:
sh install.sh --demo --yes --dry-run
```

Or configure manually with signed multi-arch (`linux/amd64`, `linux/arm64`) containers straight from GitHub Container Registry using [docker-compose.yml](docker-compose.yml):

1. Create a private `.env` file (`mode 0600`) with generated PostgreSQL passwords:

```sh
umask 077
cat > .env <<EOF
COMPOSE_PROJECT_NAME=panoptes
PANOPTES_PORT=58080
PANOPTES_DB_NAME=panoptes
POSTGRES_PASSWORD=$(openssl rand -hex 32)
PANOPTES_APP_DB_PASSWORD=$(openssl rand -hex 32)
PANOPTES_PUBLIC_URL=http://127.0.0.1:58080
EOF
```

2. Verify image SLSA build provenance (optional, requires `gh` CLI) and launch Panoptes:

```sh
gh attestation verify oci://ghcr.io/eventools-io/panoptes/desk:latest --owner eventools-io
docker compose -f docker-compose.yml up -d --wait
```

3. Include the optional read-only scanner container whenever you are ready (every engine remains off until explicitly enabled):

```sh
docker compose -f docker-compose.yml --profile scanner up -d --wait
```

4. Check readiness at `http://127.0.0.1:58080/healthz`, then create your first administrator account using the bundled CLI (`docker compose exec -T api node /opt/desk/api/bin/admin-create.js --email owner@example.test --name "Desk owner" --password-stdin`, or `kubectl exec -i deploy/panoptes-api -- node /opt/desk/api/bin/admin-create.js ...` on Kubernetes) or a 15-minute one-time link (no default password). Once signed in, manage local passwords and WebAuthn passkeys from **Account menu -> Account security**, or configure live **OIDC SSO** under **Settings -> Integrations** (`/providers`). See [setup and upgrades](docs/setup.md), [universal access gateways](docs/access-gateways.md) (Tailscale, Cloudflare Access, reverse proxies including Pangolin, OIDC SSO, Gateway JWT, VPN/LAN), and [shared access](docs/shared-access.md) for production deployment.

## Operator CLI (`panoptes`)

Run `pnpm panoptes doctor` to verify Node.js 24, container runtime, `0400`/`0600` secret file permissions, `.env` secret-key hygiene, Compose overlays, `/healthz`, and update/backup timers; run `pnpm panoptes scan --diff origin/main --format pr-markdown` (or `--staged`, or `--engines agent-guard,auth-parity,intent-drift,attack-delta,hndl-pqc --sarif panoptes.sarif`) to run native deterministic analyzers locally or in PR gates; validate and upload OpenVEX v0.2.0 or CycloneDX 1.4-1.6 advisories with `pnpm panoptes vex import <file.json> --dry-run`; or run `pnpm panoptes mcp config --topology local --format claude` and `pnpm panoptes mcp test` for redacted MCP client setup and read-only connectivity verification ([MCP setup guide](docs/mcp.md)). See [docs/cli.md](docs/cli.md) for `doctor`, `status`, `scan`, `fix-preview`, `vex import`, `vex list`, `mcp config`, `mcp test`, and forwarded `install`, `autoupdate`, `backup`, `restore`, `demo`, `sarif`, and `dogfood` commands, and [docs/security-dogfooding.md](docs/security-dogfooding.md) for surface-first defensive security dogfooding.

## Automatic GHCR updates

Keep self-hosted servers on signed releases with verified pre-update backups, forward migrations, `/healthz` gating, and automatic rollback on any failure. Host-local overlays (`compose.local.yaml`, `compose.access.yaml`, `compose.db-loopback.yaml`, `compose.models.yaml`, `compose.litellm.yaml`, `compose.scanner.yaml`, `.env`, and secret files) are never overwritten:

```sh
node scripts/autoupdate.mjs --dry-run --channel latest
```

For unattended 15-minute update checks using the hardened systemd service and timer (`infra/systemd/panoptes-autoupdate.service` and `infra/systemd/panoptes-autoupdate.timer`), see [docs/auto-updates.md](docs/auto-updates.md).

## Local development quickstart

Use Node.js 26 (24 is the minimum), pnpm 12.3.4, and Docker Compose v2. From a fresh checkout with port 58080 free (PostgreSQL stays internal on `db:5432` by default; layer [compose.db-loopback.yaml](compose.db-loopback.yaml) when running host-side DB tests or `pnpm admin:create` from the host):

```sh
pnpm install --frozen-lockfile
pnpm run setup
pnpm start
printf '%s\n' 'REPLACE_WITH_STRONG_PASSWORD' | docker compose exec -T api \
  node /opt/desk/api/bin/admin-create.js --email owner@example.test --name "Desk owner" --password-stdin
```

Or layer `compose.db-loopback.yaml` to issue a one-time link from the host with `pnpm admin:create --email owner@example.test --name "Desk owner" --out "$HOME/first.signin"` (open within 15 minutes and discard the file afterward).

Preview [the checkout example](examples/checkout.issues.json) without starting services or configuring credentials:

```sh
pnpm report --file examples/checkout.issues.json --repo demo/shop --workspace apps/checkout \
  --branch main --commit aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa --dry-run
```

## Trace findings from code to release

1. **Import or scan evidence.** Bring [SARIF, OpenGrep JSON, CycloneDX, pentest reports, or inbound OpenVEX / CycloneDX VEX statements](docs/report-intake.md) from CI, or enable opt-in [repository and posture scanners](docs/scanning.md) with zero-LLM static package reachability.
2. **Map ownership.** Connect [services](docs/services.md) and [workspaces](docs/workspaces.md) to trace shared packages across apps.
3. **Coordinate work and incidents.** Assign [owners, dual-clock SLAs, and time-boxed formal risk exceptions](docs/workflow.md), share [developer handoffs](docs/sharing.md), follow [alerts and cases](docs/incidents.md) across [timelines](docs/timeline.md), [playbooks](docs/playbooks.md), [manual responses](docs/responses.md), [event questions](docs/event-questions.md), and [saved views](docs/views.md), and verify [release checks](docs/releases.md).
4. **Export evidence.** Generate [reports](docs/reports.md) and [compliance bundles](docs/controls.md) with explicit timestamps, scope, and gaps.

![A selected component leads to four workspaces, three services and the latest supporting inventories. Example data only.](docs/component-map.png)

## Strictly defensive scope

Panoptes is a single-team, authorized, non-destructive security operations desk. It ships zero offensive exploit payloads, zero automated active pentest attacks, and zero autonomous code pushes. A check that did not run is never presented as a pass, and every AI draft requires a signed-in human decision. All screenshots and examples use synthetic data.

## Documentation and community

- [Operator handbook](docs/README.md), [setup and upgrades](docs/setup.md), [universal access gateways](docs/access-gateways.md), [OIDC SSO](docs/oidc-sso.md), and [Kubernetes Helm chart](docs/kubernetes.md)
- [MCP setup guide](docs/mcp.md), [REST and integration permissions](docs/api.md), and [OpenAPI 3.1.0 specification](docs/openapi.json)
- [AI agent, MCP, and instruction-file security scanner (`agent-guard`)](docs/agent-supply-chain-scanner.md)
- [GitHub Action and SARIF 2.1.0 PR gate](docs/github-action.md) and [Pre-Merge Attack-Path Delta Scanner](docs/attack-path-delta-scanner.md)
- [Harvest-Now, Decrypt-Later (HNDL) PQC lifespan scanner](docs/hndl-pqc-scanner.md)
- [Deterministic remediation recipes (`panoptes fix-preview`)](docs/remediation-recipes.md) and [Static Customer Security and Trust Center](docs/trust-center.md)
- [Defensive security dogfooding and coverage ledger (`panoptes-dogfood`)](docs/security-dogfooding.md)
- [Automatic GHCR updates and systemd rollback](docs/auto-updates.md)
- [Backup and recovery](docs/recovery.md)
- [Agent operating guide](docs/agents.md), [agent engineering handbook](docs/agents/README.md), and [AGENTS.md](AGENTS.md)
- [Brand guide](docs/BRAND_GUIDE.md) and [design guide](docs/DESIGN_GUIDE.md)
- [Security policy and private vulnerability reporting](SECURITY.md)
- [Contributing guide](CONTRIBUTING.md) and [Code of Conduct](CODE_OF_CONDUCT.md)

Panoptes is released under the [MIT License](LICENSE). Source repository: `https://github.com/eventools-io/panoptes`. The built application serves verbatim third-party notices at `/NOTICE.txt`.
