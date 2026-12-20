# Architecture and package boundaries

[Agent handbook](README.md) / [Root AGENTS.md](../../AGENTS.md) / [Operator handbook](../README.md)

Panoptes is a TypeScript ESM monorepo running on Node.js 24, pnpm workspaces, and PostgreSQL 17. Every user-facing screen, REST endpoint, MCP tool, CLI command, worker loop, and scanner lane shares one canonical domain and capability core.

## Monorepo map

| Path                    | Package name             | Responsibility                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            | Allowed internal dependencies                                                  |
| ----------------------- | ------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------ |
| `packages/core`         | `@panoptes/core`         | Pure domain schemas, enums, Zod contracts, redaction (`redactCaseText`, `redactBriefProse`), prompt builders, fingerprinting, intake parsers, error taxonomy, and monitor definitions.                                                                                                                                                                                                                                                                                                                    | None (leaf workspace)                                                          |
| `packages/db`           | `@panoptes/db`           | PostgreSQL 17 pool/client factory, forward-only `public.schema_migrations` runner, SCRAM-SHA-256 role bootstrap (`panoptes_app`, `panoptes_worker`, `panoptes_scanner`), and isolated DB test helpers.                                                                                                                                                                                                                                                                                                    | `@panoptes/core`                                                               |
| `packages/models`       | `@panoptes/models`       | Multi-LLM adapters (OpenRouter, Anthropic, OpenAI, Google Gemini, Ollama), AES-256-GCM secret vault (`secret-box.ts`), key file loader, source redaction, and ZDR request guards.                                                                                                                                                                                                                                                                                                                         | `@panoptes/core`                                                               |
| `packages/capabilities` | `@panoptes/capabilities` | Authoritative capability registry (`src/index.ts`), scope/role/source authorization (`src/define.ts`, `src/invoke.ts`), transactional read/write handlers, audit logging, and spend ledger orchestration.                                                                                                                                                                                                                                                                                                 | `@panoptes/core`, `@panoptes/db`, `@panoptes/models`                           |
| `packages/analytics`    | `@panoptes/analytics`    | Opt-in, off-by-default allowlisted usage event vocabulary and privacy-stripped emitter.                                                                                                                                                                                                                                                                                                                                                                                                                   | `@panoptes/core`                                                               |
| `apps/api`              | `@panoptes/api`          | HTTP server hosting browser sessions, mutually exclusive access gateways (Cloudflare Access, optional OIDC SSO `/auth/oidc/{status,start,callback}`, Trusted Forward-Auth Proxy, and Gateway JWT verification), `PANOPTES_ALLOWED_HOSTS`, REST (`/api/v1/capabilities/*`), stateless Streamable HTTP MCP (`/mcp`), OTLP logs (`/v1/logs`), health probes (`/healthz`), and static `apps/site` assets.                                                                                                     | `@panoptes/*`                                                                  |
| `apps/worker`           | `@panoptes/worker`       | Long-running background scheduler executing detection rules, cloud/SCM/identity collectors, alert/ticketing sinks, retention/IP minimization, LLM case investigations, and search query planning.                                                                                                                                                                                                                                                                                                         | `@panoptes/*`                                                                  |
| `apps/scanner`          | `@panoptes/scanner`      | Optional, strictly defensive, read-only, off-by-default multi-engine scanner executing pinned OSS binaries, PQC CBOM/TLS/HNDL lifespan urgency checks, Agent Guard (AI agent, MCP, instruction-file, and IDE hook checks), zero-day supply-chain Intent-Drift, auth-parity route-outlier matrix, and platform checks, CSPM/CWPP/KSPM cloud/host/Kubernetes posture, OCI layer reads, passive surface/DNS/crawl/probe checks, attack-path blast-radius graphs, and Postgres `security_monitor` collection. | `@panoptes/core`, `@panoptes/db`, `@panoptes/models`, `@panoptes/capabilities` |
| `apps/site`             | `@panoptes/site`         | Dark-first React + Vite + Tailwind web console consuming `src/brand.css` and `src/parts.css` with WCAG 2.2 AA accessibility and warm-paper print layouts.                                                                                                                                                                                                                                                                                                                                                 | `@panoptes/core`, `@panoptes/analytics`                                        |
| `rules/`                | Static assets            | Deterministic OpenGrep YAML rulepacks (`rules/opengrep/*.yaml`, 86 rules across 12 rulepacks) and compliance control frameworks (`rules/frameworks/{soc2,iso27001,nist-csf-2,cis,owasp-asvs,owasp-llm,cnsa2-pqc}.json`) plus `mitre-attack-map.json` for GRC rollups, MITRE ATT&CK coverage, and pentest/audit exports.                                                                                                                                                                                   | Data only (no runtime imports)                                                 |

### Dependency discipline

- Keep `packages/core` completely pure: zero PostgreSQL connections, zero outbound HTTP calls, and zero filesystem secret reads.
- Never import `apps/*` modules from `packages/*`, and never cross-import between `apps/api`, `apps/worker`, `apps/scanner`, and `apps/site`. Promote shared logic to `packages/core`, `packages/models`, or `packages/capabilities`.
- Declare every external package explicitly in the consuming workspace's `package.json`.

## Capability registry pattern

Every business operation in Panoptes lives in `packages/capabilities/src/index.ts` and is constructed through the shared `define.ts` and `invoke.ts` pipeline. Do not write ad-hoc SQL queries directly inside HTTP routes or MCP handlers.

Each capability declaration specifies:

1. **`name`**: Dot-delimited canonical identifier (for example, `cases.get`, `findings.triage`, `scans.launch`, `models.settings_set`).
2. **`input` and `output` Zod schemas**: Authoritative runtime validation AND source of truth for `pnpm run docs:generate` (`docs/operations.md` and `docs/operations.json`).
3. **`roles` / `scope`**: Required capability scope (`read`, `triage`, `run`, `admin`) plus optional source-pinned CI/release/collector grant checks.
4. **`account_only`**: Boolean flag enforcing that only a signed-in human browser session (never a bearer API token or MCP client) may invoke sensitive operations such as `models.key_set`, `models.settings_set`, `repos.add`, `scans.launch`, or exception approvals.
5. **`write`**: Distinguishes read-only queries (`BEGIN READ ONLY`) from audited mutations (`BEGIN` with mandatory `audit_log` recording inside the same transaction, plus a separate failure-audit path on denied or failed writes).
6. **`mcp`**: Controls whether the operation is exposed over `/mcp` (`mcp_name` uses underscores, e.g., `cases_get`). Account-only, CI-only, secret-vault, and collector operations set `mcp: false`.

After adding or changing any capability, ALWAYS run `pnpm run docs:generate` and `pnpm run docs:check` in the same PR.

## Request lifecycle

Trace any browser, REST, or MCP call through these exact layers:

1. **Listener and transport (`apps/api/src/server.ts`, `app.ts`, `mcp.ts`):** Enforces body size ceiling (`1 MiB` default, smaller per capability), content type, CORS/origin rules, and request deadlines.
2. **Authentication (`apps/api/src/auth.ts`, `session.ts`, `oidc.ts`, `cloudflare-access.ts`, `trusted-proxy.ts`, `access-page.ts`):** Resolves the authenticated actor from the session cookie, mutually exclusive access gateway (Cloudflare Access, standard OIDC PKCE `S256` + JWKS callback with `0400` client secret file, Trusted Forward-Auth Proxy with strict TCP socket CIDR allowlist, optional `0400` constant-time shared proxy secret, and header injection hardening, or Cloud/Zero-Trust Gateway JWT verifier for Pomerium/Google IAP/AWS ALB/custom-jwt with SSRF-guarded DNS-pinned HTTPS fetches and strict algorithm allowlists), or bearer token hash. Never trust an actor ID supplied in a request body or header outside verified auth middleware, and never use `X-Forwarded-For` for peer IP trust decisions.
3. **Capability invocation (`packages/capabilities/src/invoke.ts`):**
   - Checks caller scope, `account_only` constraint, and source-bound grant limits.
   - Parses input strictly with Zod (returning `400 invalid_input` on violation).
   - Opens a PostgreSQL transaction under `panoptes_app` (`READ ONLY` for reads; `READ WRITE` with revision/concurrency checks for mutations).
   - Honors optional `AbortSignal` on read operations via `assertActive()` between count and detail queries without cancelling committed writes.
   - Validates output against the output schema so accidental column leaks fail closed before serialization.
   - Records an audit entry for writes and failed authorization attempts.
4. **Error contract (`packages/core/src/errors.ts`):** Maps domain failures deterministically to `invalid_input` (400), `unauthenticated` (401), `forbidden` (403), `not_found` (404), `conflict` (409), `rate_limited` (429), and `internal` (500) without echoing secrets or stack traces.

## Background job and scan lifecycles

Panoptes separates worker jobs from scanner jobs into two isolated queues and services:

- **Worker loop (`apps/worker/src/loop.ts`, `loop-queue.ts`, `schedule.ts`):** Connects as `panoptes_worker` (or `panoptes_app` in simplified single-role setups). Uses leased claims with heartbeat renewal, automatic reclamation of expired leases after crashes, bounded retries with backoff, and transactional commit of job output plus queue status. Runs detection evaluation, provider feeds, alert/ticketing delivery, retention/IP truncation, server case investigations, and plain-language search planning.
- **Scanner loop (`apps/scanner/src/loop.ts`, `schedule.ts`):** Connects as the least-privilege `panoptes_scanner` role (zero access to `accounts`, `sessions`, `signin_links`, `api_tokens`, `model_provider_secrets`, or `alert_sink_secrets`). Runs in a read-only root filesystem container with non-root UID, bounded scratch volume, and per-engine `PANOPTES_SCANNER_*_ENABLED` opt-in switches. Never executes repository build scripts or git hooks.

## Trust boundaries and listener separation

Panoptes isolates untrusted inputs and credential domains at process and network boundaries:

| Listener or boundary           | Default binding                                                                                     | Accepted auth                                                                                         | Prohibited traffic                                                         |
| ------------------------------ | --------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------- | -------------------------------------------------------------------------- |
| Local standalone listener      | `127.0.0.1:58080` (`PANOPTES_PORT`)                                                                 | Browser session cookies, bearer REST/MCP tokens, OTLP collector tokens                                | Untrusted public internet exposure without TLS + auth proxy                |
| Shared public browser listener | Reverse proxy / Access origin (`PANOPTES_PUBLIC_URL` + optional `PANOPTES_ALLOWED_HOSTS`)           | Verified browser sessions / gateway assertions only                                                   | Bearer API tokens, MCP clients, `accounts.create_signin_link`, OTLP intake |
| Shared private client listener | Loopback/VPN port (`PANOPTES_ACCESS_CLIENT_PORT` / `PANOPTES_CLIENT_PORT`, e.g., `127.0.0.1:58081`) | Scoped bearer tokens for REST, `/mcp`, `/v1/logs`, and loopback `/healthz` (any gateway or OIDC mode) | Browser cookie sessions, gateway assertion headers, or anonymous requests  |
| Worker secret boundary         | Worker container only                                                                               | Provider tokens, webhook URLs, mounted LLM key file                                                   | Never mounted into `apps/site` build or exposed to browser responses       |
| Scanner isolation boundary     | Scanner container only (`compose.scanner.yaml`)                                                     | Read-only SCM token file + `panoptes_scanner` DB role                                                 | Never receives user sessions, API token tables, or write SCM scopes        |

## Live demo seeding (`scripts/demo-seed.mjs`)

`PANOPTES_DEMO_SEED=true pnpm demo` runs an idempotent Node.js 24 seeder against a disposable local PostgreSQL 17 database using synthetic `Northwind Ledger` (`acme.example`) records across workspaces, services, findings from all 10 engines, open cases, attack paths, CTEM blast-radius scores, cloud/K8s/host posture checks, PQC CBOM + `X25519MLKEM768` TLS probes, 7 compliance frameworks + SLA rules, MITRE ATT&CK coverage, defensive STRIDE threat models, PTaaS engagements + retests, and read-only provider feeds, then prints a one-time sign-in URL for `demo@northwind.example`. It fails closed unless `PANOPTES_DEMO_SEED=true` is explicitly present in the process environment.

## When to update this guide

Update `docs/agents/architecture.md` in the same PR whenever you add or rename a workspace package, change dependency direction, alter the capability invocation pipeline, add a listener or transport, or modify trust/process boundaries.
