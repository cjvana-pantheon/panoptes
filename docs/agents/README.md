# Panoptes agent engineering handbook

This directory is the deep engineering reference for coding agents and human contributors working on **Panoptes** (`github.com/eventools-io/panoptes`). Pair it with the root contract in [AGENTS.md](../../AGENTS.md), the concise entry point in [CLAUDE.md](../../CLAUDE.md), the [MCP setup guide](../mcp.md), the runtime API/MCP guide in [docs/agents.md](../agents.md), and the operator handbook in [docs/README.md](../README.md).

## Mandatory governance rules

Every PR authored by a human or agent MUST satisfy two mandatory gates:

1. **Brand and design compliance:** Follow [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md) and [docs/DESIGN_GUIDE.md](../DESIGN_GUIDE.md) on every UI, CSS token, icon, voice, badge, screenshot, fixture, and documentation change.
2. **Same-PR documentation sync:** Whenever a PR changes architecture, scanners, providers, models/AI, capabilities, database migrations, environment variables, MCP/API contracts, UI/brand tokens, security controls, or CI/release workflows, update [AGENTS.md](../../AGENTS.md), [CLAUDE.md](../../CLAUDE.md), the affected guides in `docs/agents/`, [docs/agents.md](../agents.md), and [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md) in the **same PR**. Run `pnpm run docs:check` (and `pnpm run docs:generate` / `pnpm run brand` when applicable) before handoff.

## Agent onboarding checklist

Complete these five checks before editing any file in the repository:

1. **Inspect checkout state:** Run `git status --short --branch` and check recent commits so you preserve unrelated work.
2. **Verify toolchain:** Confirm Node.js 26 (24 is the minimum for host tools) and the exact pnpm version declared in [package.json](../../package.json).
3. **Read the subsystem guide:** Open the exact guide from the index below covering every workspace you plan to touch.
4. **Trace boundaries end to end:** Identify affected database migrations/roles, Zod contracts in `@panoptes/core`, capability definitions in `@panoptes/capabilities`, worker/scanner loops, UI screens, and test suites.
5. **Prepare isolated verification:** Use a dedicated disposable PostgreSQL 17 database and synthetic data (`Northwind Ledger`, `Acme Cloud`, `demo/api-service`, `example.com`) -- never test against a live installation.

## Subsystem guide index

| Guide                                                          | Primary workspaces covered                                                                     | Read this before modifying                                                                                                                                                                                                                                                                                      |
| -------------------------------------------------------------- | ---------------------------------------------------------------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| [architecture.md](architecture.md)                             | `apps/{api,worker,scanner,site}`, `packages/{core,db,capabilities,models,analytics}`           | Package boundaries, capability registry, auth/listeners, request/job lifecycles.                                                                                                                                                                                                                                |
| [scanners.md](scanners.md)                                     | `apps/scanner/`, `rules/opengrep/`, `third-party/scanner/`, `Dockerfile`                       | Any of the 9 upstream external binaries + native engines (13 core `SCANNER_ENGINES` toggles + 5 flagship native analyzers `agent-guard`, `intent-drift`, `auth-parity`, `attack-delta`, `hndl-pqc`, plus `panoptes dogfood`), rulepacks, SHA-256 verification, license notices, or Postgres `security_monitor`. |
| [providers-and-integrations.md](providers-and-integrations.md) | `apps/worker/src/providers/`, `apps/worker/src/inbox*`, `packages/core/src/providers.ts`       | Cloud/SCM/identity collectors, alert/ticketing sinks, webhook HMAC signing, or polling checkpoints.                                                                                                                                                                                                             |
| [models-and-ai.md](models-and-ai.md)                           | `packages/models/`, `packages/capabilities/src/models.ts`, `packages/core/src/investigator.ts` | Multi-LLM adapters, AES-256-GCM key vault, ZDR pinning, spend ledger, citation bounds, or `redactBriefProse`.                                                                                                                                                                                                   |
| [database-and-migrations.md](database-and-migrations.md)       | `packages/db/`, `scripts/backup.mjs`, `scripts/restore.mjs`                                    | Forward migrations, `public.schema_migrations`, `panoptes_app`/`panoptes_worker`/`panoptes_scanner` roles, or recovery drills.                                                                                                                                                                                  |
| [ui-and-brand-engineering.md](ui-and-brand-engineering.md)     | `apps/site/`, `brand/`, `scripts/brand.mjs`, `e2e/`                                            | Any web console view, CSS token, icon, copy string, attack-path or AI UX, Playwright test, or brand handbook.                                                                                                                                                                                                   |
| [testing-ci-and-release.md](testing-ci-and-release.md)         | `.github/workflows/`, `compose*.yaml`, `e2e/`, `scripts/`                                      | Verification gates, GHAS security workflows, multi-arch GHCR builds, provenance attestations, or `panoptes-autoupdate`.                                                                                                                                                                                         |
| [mcp-and-automation.md](mcp-and-automation.md)                 | `apps/api/src/mcp.ts`, `apps/api/src/auth.ts`, `scripts/*.ts`                                  | Streamable HTTP MCP tools, bearer token scopes, CLI workflows, or autonomous agent playbooks.                                                                                                                                                                                                                   |

For a change spanning several services, start with the [gateway key and retention rules](models-and-ai.md), [license policy evaluation](scanners.md) and [fleet and Jira workflows](providers-and-integrations.md). Verify the corresponding [console journeys](ui-and-brand-engineering.md) against an isolated database.

## PR documentation update decision table

Before opening a pull request (using [.github/pull_request_template.md](../../.github/pull_request_template.md)), verify every applicable row:

| Change type in your PR                                                     | Mandatory doc updates in the same PR                                                                                                               | Mandatory verification commands                              |
| -------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------ |
| Added, renamed, or changed a capability or Zod schema                      | [architecture.md](architecture.md), [mcp-and-automation.md](mcp-and-automation.md), [docs/agents.md](../agents.md)                                 | `pnpm run docs:generate`, `pnpm run docs:check`              |
| Added or updated a scanner engine, rulepack, framework JSON, or binary pin | [scanners.md](scanners.md), [architecture.md](architecture.md), [docs/scanning.md](../scanning.md), `NOTICE.txt`                                   | `pnpm check`, `pnpm run docs:check`                          |
| Added or changed a cloud/SCM/identity provider or alert sink               | [providers-and-integrations.md](providers-and-integrations.md), [docs/providers.md](../providers.md), [docs/configuration.md](../configuration.md) | `pnpm check`, `pnpm run docs:check`                          |
| Changed LLM providers, vault crypto, redaction, or spend caps              | [models-and-ai.md](models-and-ai.md), [docs/models.md](../models.md), [docs/investigations.md](../investigations.md)                               | `pnpm check`, `pnpm run docs:check`                          |
| Added a SQL migration, DB role grant, or backup/restore rule               | [database-and-migrations.md](database-and-migrations.md), [docs/recovery.md](../recovery.md)                                                       | `pnpm check`, isolated Postgres tests, `pnpm run docs:check` |
| Changed UI tokens, copy, layouts, SVGs, or brand assets                    | [ui-and-brand-engineering.md](ui-and-brand-engineering.md), [docs/BRAND_GUIDE.md](../BRAND_GUIDE.md), [docs/DESIGN_GUIDE.md](../DESIGN_GUIDE.md)   | `pnpm run brand`, `pnpm e2e`, `pnpm run docs:check`          |
| Changed CI workflows, GHAS, Dockerfiles, or autoupdate                     | [testing-ci-and-release.md](testing-ci-and-release.md), [AGENTS.md](../../AGENTS.md), [CONTRIBUTING.md](../../CONTRIBUTING.md)                     | `pnpm check`, `pnpm build`, `pnpm run docs:check`            |

## Cross-cutting invariants

- **Strict ASCII everywhere:** All markdown guides, YAML rulepacks, source files, and scripts use pure ASCII characters (no curly quotes, em dashes, or emoji).
- **Zero private leaks:** Never commit internal hostnames, private deployment ports, personal accounts, real API tokens, or proprietary strings. Allowed repository URLs use `github.com/eventools-io/panoptes` and `ghcr.io/eventools-io/panoptes` only.
- **100% defensive boundary:** Panoptes supports defensive CSPM/CWPP/KSPM posture, compliance frameworks (SOC 2, ISO 27001, NIST CSF 2.0, CIS, OWASP ASVS, OWASP LLM Top 10, NIST PQC / CNSA 2.0), defensive STRIDE threat modeling, MITRE ATT&CK detection-coverage mapping, OWASP LLM/MCP guardrail auditing, and pentest retest tracking. Zero offensive exploit payloads or automated exploitation tools are permitted.
- **Deterministic-first:** Every security check, graph query, compliance rollup, and fallback search MUST succeed when all LLM providers are disabled.
- **Honest status semantics:** Never report `not_run`, `skipped`, `failed`, or `stale` as `pass` or `0 findings`.
