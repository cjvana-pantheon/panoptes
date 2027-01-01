# Contributing to Panoptes

Thank you for contributing to Panoptes (`https://github.com/eventools-io/panoptes`). Panoptes is MIT-licensed open-source software for defensive, self-hosted security operations. All participants must follow the [Code of Conduct](CODE_OF_CONDUCT.md).

Use synthetic fictional data (`Northwind Ledger`, `Acme Cloud`, `demo/api-service`, `example.test`) in all code, tests, screenshots, and documentation. Never include real credentials, deployment hostnames, internal ports, or live operational records in issues or pull requests. Report security vulnerabilities [privately](SECURITY.md).

## Mandatory gates for every pull request

Two repository-wide gates apply to every human contributor and coding agent:

1. **Brand and design compliance:** Follow the [Panoptes Brand Guide](docs/BRAND_GUIDE.md) and [Panoptes Design Guide](docs/DESIGN_GUIDE.md) for all UI, tokens, microcopy, icons, severity/status states, badges, and documentation. Keep `not_run`, `pass`, `warn`, and `fail` strictly distinct. Run `pnpm run brand` whenever brand tokens, shared styles, SVGs, or handbook prose change.
2. **Human and agent documentation sync:** Update [AGENTS.md](AGENTS.md), [CLAUDE.md](CLAUDE.md), affected subsystem guides in [docs/agents/](docs/agents/README.md), and human guides in [docs/README.md](docs/README.md) in the **same PR** whenever behavior, capabilities, scanners, providers, models, migrations, configuration, or CI/release workflows change. Run `pnpm run docs:generate` after changing capability schemas to update the Markdown/JSON operations references and OpenAPI together. Verify `pnpm run docs:check` passes all three freshness checks, OpenAPI contract tests, links and guide checks.

## Set up a development checkout

Use Node.js 26 (24 is the minimum), pnpm 12.3.4, and Docker Compose v2 in a dedicated checkout. Set an isolated Compose project name and ports before running setup so database tests never touch a shared installation:

```sh
pnpm install --frozen-lockfile
node scripts/notices.mjs --check
pnpm exec vitest run scripts/maintenance.test.ts
COMPOSE_PROJECT_NAME=panoptes-dev PANOPTES_PORT=58180 PANOPTES_DB_PORT=55532 pnpm run setup
docker compose -f compose.yaml -f compose.db-loopback.yaml up -d --wait db
pnpm check
pnpm run docs:check
pnpm run inventory
pnpm run brand
pnpm build
```

For browser journeys, UI chaos crawling, and recovery drills:

```sh
pnpm exec playwright install chromium
pnpm e2e
pnpm run test:buttonmash
docker compose pull db
PANOPTES_TEST_RECOVERY=1 pnpm exec vitest run scripts/recovery.test.ts
```

`pnpm check` runs ESLint (`--max-warnings=0`), Prettier formatting checks, strict TypeScript (`tsc --noEmit`), workspace unit/integration and `fast-check` property-based security fuzz tests, and root script tests (including `scripts/autoupdate.test.ts`). Each Playwright worker clones an isolated migrated database template so browser journeys never share state. See [the browser fixture](e2e/desk.ts) and [database tests](packages/db/src/template.test.ts).

The [shared browser fixture](e2e/desk.ts) closes the HTTP connection after its setup request while the browser remains signed in. To verify the phone evidence layout, run `pnpm e2e --project=phone e2e/controls.operations.spec.ts`. GitHub runs every spec file on each pull request, divided over four jobs. If job 2 fails, `pnpm e2e --shard=2/4` runs the same tests on your computer.

The [Codex browser journeys](e2e/chatgpt.operations.spec.ts) exercise the scheduled desktop draft, and [the accessibility journey](e2e/accessibility.operations.spec.ts) enforces WCAG 2.2 AA rules via `@axe-core/playwright`. Keep keyboard focus order, accessible roles, labels, and contrast intact when changing views.

Typed lint uses [a single compiler project](tsconfig.eslint.json) for server workspaces and separate projects for `apps/site` and root scripts. [The alignment test](scripts/lint-projects.test.ts) verifies compiler option parity across workspaces. Use `pnpm run lint:source .` when running typed ESLint alone.

For CLI script changes (`scripts/`), verify direct and symlinked execution (`scripts/entrypoints.test.ts`) as well as exit codes and output files. Test user-visible changes in [the running application](docs/setup.md) across loading, empty, error, keyboard, and role states.

After a production build, exercise gateway configuration, license policies, fleet records, advisory approvals and Jira previews against the disposable database with `pnpm e2e e2e/gateway.operations.spec.ts e2e/licenses.operations.spec.ts e2e/fleet.operations.spec.ts e2e/exploitability.operations.spec.ts e2e/ticketing.operations.spec.ts`. The worker tests use a simulated Jira service. Keep live integration credentials out of the test environment.

After building, run `pnpm e2e e2e/behavioral-waf-edr-siem.operations.spec.ts -g '[Bb]ehavioral\s'` to exercise desktop, tablet and phone layouts. The first test checks that the insight list stays empty after analysis updates one profile from a single sign-in. The others cover campaign counts, concurrent decisions, filtered conflicts and retries. The trailing `\s` matches the space in the test titles so the spec filename alone cannot select unrelated tests.

## Work on the brand and design guides

Read [the brand guide](docs/BRAND_GUIDE.md) and [the design guide](docs/DESIGN_GUIDE.md) before writing public or in-app copy. Run `pnpm run brand` to regenerate `dist/brand.html`, `dist/design.html`, and `dist/panoptes.tokens.json`, and `pnpm run guides:print` to produce printable PDFs and assets in `dist/identity`.

The interactive chart shares [line geometry](apps/site/src/screens/finding-trace.ts) with Overview and sample rows in [brand/guide.html](brand/guide.html). Filter examples use [apps/site/src/queue-filters.css](apps/site/src/queue-filters.css). After visual changes, rebuild handbooks and verify `pnpm e2e e2e/guides.operations.spec.ts`.

### Rebuild the layered illustration

Optional Blender sources live in [brand/assembly.py](brand/assembly.py). Keep generated WebPs listed by exact path in [.dockerignore](.dockerignore) and confirm with `pnpm exec vitest run scripts/maintenance.test.ts` and `docker compose build`:

```sh
IMAGE=assembly blender --background --factory-startup --disable-autoexec -noaudio --python-exit-code 1 --python /path/to/brand/assembly.py
IMAGE=assembly-small blender --background --factory-startup --disable-autoexec -noaudio --python-exit-code 1 --python /path/to/brand/assembly.py
```

The [README](README.md) also supplies the Pages overview. Keep its [banner](docs/panoptes-banner.png) and [full-size Argus portrait](docs/argus-panoptes.png) in `docs/`. The portrait includes the sight line, eye brackets, dial and caption so it renders without site styles. After `pnpm run brand`, run `node scripts/build-pages-site.mjs` and open the banner in `dist/pages/overview.html` to check the full-size image.

## CI, GHAS, and license discipline

Public workflows run on GitHub-hosted `ubuntu-latest` runners (`.github/workflows/verify.yml`, `buttonmash.yml`, `nightly.yml`, `codeql.yml`, `dependency-review.yml`, `pages.yml`, `scorecard.yml`, `release-ghcr.yml`). See [docs/agents/testing-ci-and-release.md](docs/agents/testing-ci-and-release.md), [Kubernetes Helm chart](docs/kubernetes.md), [GitHub Action and SARIF gate](docs/github-action.md), and [the runner notes](docs/runners.md) for automation details.

Open pull requests against `nightly`. Changes merged there are candidates for the next [weekly release](docs/auto-updates.md#weekly-release). If operators have to do something before they upgrade, commit `.github/release-notes/vX.Y.Z.md` before the release is tagged. The release job puts it above the text it writes itself. A major version must have that file, with a "Before you upgrade" section.

When editing workflows or adding dependencies:

- Pin every third-party GitHub Action to a **full 40-character commit SHA** with a version comment.
- Keep `permissions: {}` at workflow root and grant minimal explicit `permissions:` per job.
- Set `persist-credentials: false` on `actions/checkout` and never use `pull_request_target` for untrusted code.
- Validate workflows with `actionlint`, shell scripts with `shellcheck`, and quickstart Compose with `docker compose -f docker-compose.yml config -q`.
- Follow the [MIT License](LICENSE) dependency policy: only MIT, Apache-2.0, BSD, ISC, or unmodified standalone LGPL-2.1 dependencies are permitted (zero AGPL or GPL dependencies). The one exception is Debian's unmodified `libelf1` in the optional EDR sensor image, linked dynamically under LGPL-3.0-or-later. Verify notices with `node scripts/notices.mjs --check`. Scanner packaging also checks its resolved release manifest against the [reviewed scanner notice registry](docs/agents/scanners.md#scanner-notice-provenance); a new upstream tag needs its exact license/notice review before the image can build.
- Keep all source files, rulepacks, and docs strictly ASCII-only.

## Where to make a change

- [Core contracts](packages/core/src) define schemas, enums, redaction, and error taxonomy with zero I/O side effects.
- [Capabilities](packages/capabilities/src) own authorization scopes, input/output validation, and shared business logic.
- [API](apps/api/src) serves browser sessions, REST, MCP, and [the web console](apps/site/src). [Worker](apps/worker/src) executes detections, provider feeds, alert sinks, and budgeted AI tasks. [Scanner](apps/scanner/src) runs opt-in read-only engines and the separately acknowledged [red-team action lanes](docs/redteam.md#offensive-actions).
- [Model providers](packages/models/src) run solely through [the spend ledger](packages/capabilities/src/models.ts) with ZDR guards and [the operator guide](docs/models.md).
- [Database migrations](packages/db/migrations) are append-only and forward-only. Update [scripts/backup.mjs](scripts/backup.mjs), least-privilege grants, and test [recovery](docs/recovery.md) whenever schema tables change.
- [CLI and ops tools](scripts) include `backup.mjs`, `restore.mjs`, `autoupdate.mjs`, and [browser journeys](e2e).

## Pull request checklist

Use conventional commits (`type(scope): lowercase subject`, checked by [commitlint.config.js](commitlint.config.js)), keep hooks intact (never bypass with `--no-verify`), and fill out [.github/pull_request_template.md](.github/pull_request_template.md) with problem summary, resulting behavior, exact tested commit SHA, verification output, and any unverified boundaries.
