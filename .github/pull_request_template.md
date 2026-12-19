## Summary

- **Problem:** Describe the security, operational, UI, or engineering issue this PR addresses.
- **Behavior change:** Summarize what changed across API, worker, scanner, database, UI, or tooling.
- **Linked issue:** `Fixes #...` (omit if none; do not invent an issue link).

## Brand and design compliance

Required for every PR touching UI, CSS tokens, icons, microcopy, badges, logos, screenshots, or documentation (see [docs/BRAND_GUIDE.md](../docs/BRAND_GUIDE.md) and [docs/DESIGN_GUIDE.md](../docs/DESIGN_GUIDE.md)):

- [ ] Brand naming is exact (`Panoptes` capitalized in prose; `panoptes` lowercase in CLI/packages/env/roles) and tone is calm, factual, and evidence-first.
- [ ] UI uses shipped tokens from `apps/site/src/brand.css` and `apps/site/src/parts.css` with WCAG 2.2 AA contrast, keyboard focus rings, and distinct `pass`/`warn`/`fail`/`not_run` and severity semantics.
- [ ] Screenshots, examples, and test fixtures use strictly synthetic data (`Northwind Ledger`, `Acme Cloud`, `example.com`) with zero real credentials, tokens, IPs, or private hosts.
- [ ] Ran `pnpm run brand` if tokens, shared controls, `brand/`, `docs/BRAND_GUIDE.md`, or `docs/DESIGN_GUIDE.md` changed (or N/A -- no brand/UI/doc changes).

## Mandatory agent documentation sync

PRs that change system behavior without updating affected agent and operator documentation in the same PR are incomplete (see freshness matrix in [AGENTS.md](../AGENTS.md)):

- [ ] Updated [AGENTS.md](../AGENTS.md) and [CLAUDE.md](../CLAUDE.md) if top-level rules, architecture, commands, or freshness matrix changed (or confirmed no change needed).
- [ ] Updated affected subsystem guides in [docs/agents/](../docs/agents/README.md) (`architecture.md`, `scanners.md`, `providers-and-integrations.md`, `models-and-ai.md`, `database-and-migrations.md`, `ui-and-brand-engineering.md`, `testing-ci-and-release.md`, `mcp-and-automation.md`) and [docs/agents.md](../docs/agents.md).
- [ ] Updated affected operator guides under `docs/` and ran `pnpm run docs:generate` if capabilities or schemas changed.
- [ ] Ran `pnpm run docs:check` and verified all links, heading anchors, and command names pass.

## Security, migrations, and hygiene

- [ ] Untrusted inputs (repo content, reports, provider feeds, model outputs) remain isolated and redacted; no prompt-injection or SSRF regressions introduced.
- [ ] Secrets are never read from raw env vars where secret files are required, never logged, never placed in backups, and never committed; leak scan confirms zero internal hostnames, private IDs, or real credentials.
- [ ] Any database change uses an append-only forward migration in `packages/db/migrations/`, preserves `panoptes_app`/`panoptes_worker`/`panoptes_scanner` least privilege and `search_path = pg_catalog`, and was tested on isolated PostgreSQL 17 (or N/A -- zero migrations).
- [ ] Any new third-party dependency or scanner binary complies with MIT/Apache-2.0/BSD/ISC/unmodified-LGPL-2.1 license policy (zero AGPL/GPL), is SHA-256 pinned, and updates `third-party/` and `NOTICE.txt` (or N/A).
- [ ] All modified docs, rules, and source files are pure ASCII (zero smart quotes, em dashes, or stray non-ASCII characters).

## Verification evidence

- **Exact tested commit SHA:** `<40-char SHA>`
- **Checks run:**
  - [ ] `pnpm check` (`lint`, `typecheck`, `test`)
  - [ ] `pnpm build`
  - [ ] `pnpm run docs:check`
  - [ ] Affected DB / E2E (`pnpm e2e`) / accessibility (axe-core) / recovery tests (list exact commands and pass counts below)
- **Known limits or unverified boundaries:** Explicitly note anything not exercised locally (e.g., live cloud provider APIs, hosted CI multi-arch push).
