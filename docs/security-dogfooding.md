# Defensive security dogfooding (`panoptes-dogfood`)

[Documentation](./README.md) / [Operator CLI](./cli.md) / [Repository scanning](./scanning.md) / [Report intake](./report-intake.md)

The Panoptes Surface-First Defensive Security Dogfooding & Coverage-Ledger Framework (`apps/scanner/src/dogfood/`, `scripts/panoptes-dogfood.mjs`) lets product teams and coding agents systematically security-review their own software without handwaving coverage gaps.

## Strictly defensive posture

`panoptes-dogfood` adapts defensive assessment governance (surface-first entry-point mapping, deterministic risk ordering, dual-principal authorization gates, and honest unverified-gap reporting) while permanently excluding offensive tooling:

- **Zero active network traffic or exploitation:** No HTTP/TCP request senders, no callback listeners, no exploit payload generators, and no automated attack wrappers.
- **Zero raw credentials stored:** Registered principals record metadata only (`name`, `role`, `tenant`, `description`). Credential-like fields (`password`, `token`, `cookie`, `secret`, `jwt`, `bearer`) and real secret patterns (`sk-or-v1-`, `sk-ant-`, `ghp_`, `AKIA`, PEM private keys, raw `Bearer` tokens, raw session cookies) are hard-blocked before persistence.
- **Honest status semantics:** An `open` or `blocked` check is never reported as a pass. Every report includes an explicit **Not Checked & Blocked Coverage** table listing all unverified items and their unblock actions.
- **Zero external runtime dependencies:** Runs standalone on Node.js 24 built-ins with symlink-safe single-descriptor file reads (`O_NOFOLLOW` + `fstatSync`) and atomic `0700`/`0600` private state storage in `.panoptes-dogfood/`.

## Quickstart workflow

Run the CLI directly with Node.js 24, `pnpm dogfood`, or `pnpm panoptes dogfood`:

```sh
# 1. Initialize private engagement state (.panoptes-dogfood/engagement.json + .gitignore)
pnpm dogfood init \
  --name "Northwind Ledger API Dogfood" \
  --mode internal-dogfood \
  --env local \
  --repo demo/northwind-api \
  --branch main

# 2. Define explicit scope boundaries (out-of-scope targets are refused and logged)
pnpm dogfood scope add "apps/**"
pnpm dogfood scope add "supabase/**"
pnpm dogfood scope add ".github/workflows/**"
pnpm dogfood scope add "api.northwind.example:443"

# 3. Register principal metadata for dual-principal authz checks (never pass credentials)
pnpm dogfood principal add --name alice-admin --role admin --tenant northwind-alpha \
  --description "Tenant Alpha admin test fixture"
pnpm dogfood principal add --name bob-member --role member --tenant northwind-alpha \
  --description "Tenant Alpha standard member fixture"
pnpm dogfood principal add --name carol-member --role member --tenant northwind-beta \
  --description "Tenant Beta standard member fixture"

# 4. Discover surfaces statically (plus optional OpenAPI 3.x / Swagger 2.x / JSONL imports)
pnpm dogfood surface scan .
pnpm dogfood surface import-openapi openapi.json

# 5. Derive deterministic risk-ordered review plan (idempotent)
pnpm dogfood plan
pnpm dogfood check next

# 6. Record evidence, close checks, log findings, and export reports
pnpm dogfood evidence add --kind rls-test --title "Cross-tenant RLS suite" \
  --summary "Verified bob-member cannot access northwind-beta rows in projects_rls.test.sql." \
  --file supabase/tests/projects_rls.test.sql --line 48

pnpm dogfood coverage
pnpm dogfood report --format markdown --out dogfood-report.md
pnpm dogfood report --format sarif --out dogfood-findings.sarif
pnpm dogfood report --format ptaas --out dogfood-ptaas.json
```

## Multi-surface static discovery (12 surface kinds)

`surface scan` performs bounded, symlink-safe (`O_NOFOLLOW` + `fstatSync`) static discovery without executing repository code, supporting all twelve surface kinds:

| Surface kind     | Static discovery sources and examples                                                                                                                                                                       |
| ---------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `http`           | Express, Hono, Fastify, Next.js App Router, FastAPI, Flask, Django, Go (`chi`/`gin`/`net/http`), Rust (`axum`/`actix-web`), Supabase `config.toml` Edge Functions, Compose ports, OpenAPI 3.x / Swagger 2.x |
| `db-policy`      | SQL migrations with `ENABLE ROW LEVEL SECURITY`, `CREATE POLICY`, and `SECURITY DEFINER` functions                                                                                                          |
| `cli`            | `package.json` `bin`, `pyproject.toml` `[project.scripts]`, `Cargo.toml` `[[bin]]`                                                                                                                          |
| `ai-mcp-tool`    | `.mcp.json`, `mcp.json`, `.cursor/mcp.json`, `AGENTS.md`, `CLAUDE.md`, and `SKILL.md` manifests                                                                                                             |
| `background-job` | `.github/workflows/*.yml` triggers (flagging `pull_request_target` and `issue_comment` as internet-reachable)                                                                                               |
| `update-channel` | `electron-builder` publish configs, `tauri.conf.json` updater endpoints, `latest*.yml`, `release-feed.json`                                                                                                 |
| `url-scheme`     | Desktop deep-link / custom URI protocol registrations (`electron-builder` protocols, Tauri `deep-link`)                                                                                                     |
| `ipc`            | Desktop IPC boundaries (`tauri.conf.json` allowlist/capabilities) and manually registered local IPC surfaces                                                                                                |
| `dependency`     | `package.json`, `pyproject.toml`, and `Cargo.toml` dependency manifests                                                                                                                                     |
| `config-parser`  | Custom config/template/header parser surfaces added via `surface add` or JSONL import                                                                                                                       |
| `crypto-tls`     | TLS termination, cipher/PQC, and signing boundaries                                                                                                                                                         |
| `flow`           | Multi-step workflows (invites, ownership transfers, billing transitions, account recovery)                                                                                                                  |

## Bounded OpenAPI imports

The shared OpenAPI importer limits operation/server expansion to 5,000 candidates per import, including combinations refused by scope, and reports `stats.truncated` when the budget is reached. Treat that result as partial coverage. It never authorizes network traffic or changes this CLI's offline defensive boundary.

The [red-team mapper](redteam.md#start-map-and-review) applies the 5,000-surface budget across at most 100 OpenAPI documents and also limits each operation to 100 inputs, 38 source tags, 40 security schemes, 2,000-character locations, and 4,000-character descriptions. Its evidence records truncation and skipped input. These additional metadata limits belong to automatic red-team mapping; sharing the importer does not make the offline CLI an execution runner.

## Deterministic scope engine

The scope matcher (`apps/scanner/src/dogfood/scope.ts`) evaluates targets with zero DNS or network calls:

- **Hostnames (`host`):** Exact hostnames (`api.northwind.example`) and subdomain wildcards (`*.northwind.example`).
- **Explicit host and port (`host-port`):** Strictly requires the exact port (`api.northwind.example:8443` rejects port `443`, port `8080`, and unspecified ports).
- **Path prefixes (`path-prefix`):** Segment-bounded path prefixes (`/api/v1` matches `/api/v1/items` and rejects `/api/v10`), optionally bound to an origin (`https://api.northwind.example:8443/api/v1`).
- **IPv4 and IPv6 CIDRs (`cidr`):** Exact BigInt bitmask evaluation (`10.20.0.0/16`, `2001:db8::/32`).
- **Repo-relative file globs (`glob`):** Linear segment dynamic programming (`**`, `*`, `?`) with zero regular expression backtracking (immune to ReDoS).

Every scope refusal from `scope check`, `surface scan`, `surface import-openapi`, or `surface import-jsonl` is appended to `engagement.scopeRefusals` with timestamp, source, target, reason, and count.

## Fifteen defensive check classes

Run `pnpm dogfood classes` to view the full catalog. Two authorization classes enforce dual-principal verification:

| Check class         | CWE     | Dual principal required      | Focus                                                                |
| ------------------- | ------- | ---------------------------- | -------------------------------------------------------------------- |
| `authn`             | CWE-287 | No                           | Session, JWT, and signed token verification                          |
| `authz-object`      | CWE-639 | **Yes (2 distinct tenants)** | Object-level ownership and cross-tenant isolation (IDOR / RLS)       |
| `authz-role`        | CWE-862 | **Yes (2 distinct roles)**   | Role, capability ladder, and privileged action enforcement           |
| `input-validation`  | CWE-20  | No                           | Strict schema, bounds, encoding, and path-traversal validation       |
| `injection-sink`    | CWE-89  | No                           | Parameterized SQL, `shell: false` argv arrays, safe templates        |
| `ssrf-egress`       | CWE-918 | No                           | Outbound host allowlists, redirect handling, private IP blocking     |
| `crypto-hndl`       | CWE-327 | No                           | AEAD/TLS 1.3 posture and PQC/CNSA 2.0 crypto-agility readiness       |
| `supply-chain`      | CWE-829 | No                           | SHA-pinned Actions, lockfiles, SBOM/CVE, and license hygiene         |
| `mcp-agent-surface` | CWE-284 | No                           | Untrusted-data framing, least-privilege MCP scopes, approval gates   |
| `proxy-parity`      | CWE-436 | No                           | Reverse-proxy/CDN headers, CSP/CORS, and listener parity             |
| `secrets-hygiene`   | CWE-798 | No                           | Zero hardcoded secrets, `0400`/`0600` files, automatic redaction     |
| `update-integrity`  | CWE-494 | No                           | HTTPS update feeds, digest/signature verification, rollback safety   |
| `data-isolation`    | CWE-200 | No                           | RLS projection, cache partitioning, hidden/soft-deleted field safety |
| `rate-limiting`     | CWE-770 | No                           | Rate caps, payload size bounds, pagination limits, timeouts          |
| `audit-logging`     | CWE-778 | No                           | Immutable state-change and denial audit trails without secret leaks  |

## Deterministic defensive probe-plan templates (v2)

`apps/scanner/src/dogfood/probe-templates.ts` extends the planner with six strictly defensive, offline probe-plan templates (`deriveProbePlan(engagement)`, `deriveSurfaceProbeTemplates(surface)`, `renderProbePlanMarkdown(plan)`). Every generated plan carries `mode: "defensive-plan-only"` and `executesLiveExploits: false`, opens zero network sockets, refuses raw secrets via `assertNoSecretLeak`, and attaches `recommendedProbeTemplates` to `nextCheck()`:

| Template ID                          | Check class         | CWE     | Dual-principal | Defensive boundary checks specified                                                                                                                   |
| ------------------------------------ | ------------------- | ------- | -------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ssrf-cloud-metadata-link-local`     | `ssrf-egress`       | CWE-918 | No             | IMDSv1/v2 (`169.254.169.254`, `fd00:ec2::254`, `metadata.google.internal`), loopback/IPv4-mapped IPv6/alt encodings, redirects, scheme allowlists.    |
| `oidc-email-verified-state-fixation` | `authn`             | CWE-287 | No             | `email_verified: false` / omitted auto-link refusal, single-use session-bound `state`, `nonce` replay, PKCE `S256`, exact `iss`/`aud`/`redirect_uri`. |
| `webauthn-rpid-origin-signcount`     | `authn`             | CWE-294 | No             | Exact `rpIdHash` and `clientDataJSON.origin`, monotonic `signCount` clone detection, single-use challenge TTL, `type`/`UP`/`UV` flag enforcement.     |
| `jwt-alg-none-key-confusion`         | `authn`             | CWE-347 | No             | `alg: none` rejection, RS256/ES256-to-HS256 key confusion prevention, untrusted `jwk`/`jku`/`x5u`/`kid` refusal, mandatory `exp`/`iss`/`aud`.         |
| `bola-cross-tenant-id`               | `authz-object`      | CWE-639 | **Yes**        | Cross-tenant GET/PUT/PATCH/DELETE denial, nested parent/child tenant mismatch, body-vs-path tenant override, soft-delete oracle uniformity.           |
| `untrusted-data-framing-escape`      | `mcp-agent-surface` | CWE-74  | No             | XML/tag delimiter breakout (`</untrusted_data>`), hidden Unicode/BiDi/Tag smuggling, indirect write-tool escalation gates, image exfil sanitization.  |

## Anti-handwaving coverage ledger rules

The ledger (`apps/scanner/src/dogfood/ledger.ts`) throws typed `DogfoodValidationError` failures whenever an entry violates structural evidence gates:

1. Closing any check as `pass` or `na` requires a concrete `--note` of at least 10 characters citing source lines, tests, or scanner output.
2. Closing any check as `blocked` requires an explicit `--unblock-reason` describing what is missing.
3. Closing `authz-object` as `pass` hard-fails unless `--principals` names at least two registered principals spanning distinct `tenant` values.
4. Closing `authz-role` as `pass` hard-fails unless `--principals` names at least two registered principals spanning distinct `role` values.
5. Recording a finding requires `surfaceId`, `checkClass`, `severity`, `title`, `verificationSummary`, `remediation`, and at least one recorded `evidenceId`, and automatically updates the matching check status to `finding`.
6. Recording a non-read-only test plan check (`--write-action`) in `staging` or `production` requires `--acknowledge-write-guard` on the engagement.
7. Bulk updates (`check bulk <jsonl>`) validate every row against a cloned ledger and commit atomically so a failing line never partially mutates state.

## SARIF 2.1.0 and PTaaS (`/pentests`) integration

- **`--format markdown`:** Generates a pure-ASCII executive summary, coverage scorecard by surface kind and check class, severity-grouped findings, the mandatory **Not Checked & Blocked Coverage** table, the full surface map, and the scope refusal audit trail.
- **`--format sarif`:** Emits SARIF 2.1.0 (`Panoptes Dogfood` driver, CWE/OWASP tags, `security-severity` scores, workspace-relative URIs, and stable fingerprints) directly accepted by `@panoptes/core` `readReportContainer` and Panoptes report intake ([report intake](./report-intake.md)).
- **`--format ptaas`:** Emits a JSON bundle containing an `engagement_create` object shaped for `ptaas.engagement_create`, a `report_import_template` embedding the SARIF document for `ptaas.report_import`, recommended defensive proof-of-fix retest modes (`static_scan`, `passive_probe`, `posture_check`, `manual_attestation`), and the explicit list of unclosed/blocked checks.

## Multi-agent coding skill

Coding agents (Claude Code, Codex, Antigravity) can load [.agents/skills/panoptes-dogfood/SKILL.md](../.agents/skills/panoptes-dogfood/SKILL.md) to execute the full six-step defensive workflow with `--json` output and automatic ledger verification.
