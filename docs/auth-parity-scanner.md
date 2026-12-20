# Auth-Parity and Route-Outlier Matrix Scanner

[Operator handbook](README.md) / [Repository scanning](scanning.md) / [Scanner engineering guide](agents/scanners.md)

Traditional static analysis rules inspect one file or call site in isolation and cannot tell whether an HTTP route was _supposed_ to require authentication, an admin role, or tenant scoping. Panoptes includes a deterministic, zero-dependency **Auth-Parity and Route-Outlier Matrix Scanner** (`apps/scanner/src/auth-parity/`) that builds a cross-layer matrix across application routes, middleware, handlers, Supabase Edge Functions, and reverse-proxy configurations, then flags high-signal outliers with exact peer evidence.

## How the route-to-auth matrix works

1. **Multi-framework route extraction (`extract-routes.ts`):** Scans source files in linear time using comment/string blanking and balanced delimiter tracking (zero backtracking regexes) to produce structured `ExtractedRoute` records with HTTP method, canonical normalized path, auth guards, role guards, explicit public opt-out markers, tenant parameters, actor-scope signals, and data-access signals. Cross-file router mounts (`app.use`, `app.route`, `fastify.register`, FastAPI `include_router`, Flask `register_blueprint`) and 1-hop local/imported auth helpers are resolved so routes protected by parent mounts do not generate false positives.
2. **Reverse-proxy and gateway extraction (`extract-proxy.ts`):** Parses path matchers, upstream targets, auth directives, deny blocks, trailing-slash rewrite semantics, case-sensitivity, and force flags from reverse-proxy and edge configurations.
3. **Namespace grouping and peer-parity analysis (`matrix.ts`):** Groups web routes by workspace root (`apps/<name>`, `services/<name>`, `packages/<name>`, or `.`) and canonical API namespace prefix (for example `/api/admin`, `/api/v1/projects`, `/api/v1/billing`, `/api/internal`), excludes inherently public endpoints and explicitly annotated public routes, and runs five deterministic analyses.
4. **SARIF 2.1.0 and Panoptes `code.scan` integration (`scan.ts`):** Exports an `AuthParityReport` (full route matrix, proxy rules, prefix coverage table, findings, and Markdown summary), converts results to native SARIF 2.1.0 via `authParityToSarif(report)` (including `relatedLocations` pointing to guarded peer routes), and runs automatically as a whole-tree pass inside `apps/scanner/src/code/scan.ts` filing `panoptes:auth-parity-*` findings with line-number-free anchors.

## Supported frameworks and proxies

### Application frameworks

| Framework                   | Route and auth constructs extracted                                                                                                                                                                                                                                                                                                                                      |
| --------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Hono**                    | `new Hono().basePath(...)`, `.get`/`.post`/`.put`/`.patch`/`.delete`/`.all`, `.use(...)`, `.route(prefix, subApp)`, inline middleware, handler checks (`requireAuth`, `requireAdmin`, `c.get('user')`, `c.var.user`, `access.actor`, `access.session`, `jwtVerify`).                                                                                                     |
| **Express**                 | `express()`, `Router()`, `.use(prefix, ...mw, subRouter)`, `.route(path).get(...).post(...)`, chained/cross-file mounted routers, inline/router middleware, `req.user`/`req.session` checks, and default case-insensitive routing awareness (`caseSensitive: false`).                                                                                                    |
| **Fastify**                 | `fastify()`, `Fastify()`, `.register(plugin, { prefix })`, `.addHook('onRequest' \| 'preHandler', ...)`, `{ preHandler }` route options, and `fastify.route({ method, url, preHandler, handler })`.                                                                                                                                                                      |
| **Next.js**                 | App Router `app/api/**/route.{ts,js}` (`GET`/`POST`/`PUT`/`PATCH`/`DELETE` functions, HOF wrappers like `withAuth(...)`, re-exports), Pages API `pages/api/**/*.{ts,js}`, and `middleware.ts` / `proxy.ts` `config.matcher` coverage with early-bypass detection.                                                                                                        |
| **FastAPI**                 | `FastAPI(dependencies=[...])`, `APIRouter(prefix=..., dependencies=[Depends(...)])`, cross-file `app.include_router(...)`, `@router.<method>` decorators, and function parameter `Depends(...)` / `Security(..., scopes=[...])`.                                                                                                                                         |
| **Flask**                   | `Flask(...)`, `Blueprint(..., url_prefix=...)`, `register_blueprint(...)`, `@bp.before_request`, `@app.route(..., methods=[...])`, `@bp.get/post/...`, and stacked decorators (`@login_required`, `@jwt_required`, `@admin_required`, `@roles_required`).                                                                                                                |
| **Supabase Edge Functions** | `supabase/config.toml` `[functions.<name>]` `verify_jwt = false` paired with `supabase/functions/<name>/index.ts` and actively called 1-level relative helpers (e.g. `../_shared/auth.ts`), checking `auth.getUser`, `jwtVerify`, `timingSafeEqual`, `crypto.subtle.verify`, Stripe `constructEvent`, HMAC verification, or validated `Authorization` / webhook headers. |

### Reverse proxies and edge gateways

| Proxy / Edge   | Configuration files and rules extracted                                                                                                                                                                                                                                                                        |
| -------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Nginx**      | `nginx.conf`, `*.conf`, `sites-available/*`, `sites-enabled/*`, `conf.d/*`: `location` modifiers (`=`, `^~`, `~`, `~*`, prefix), inherited server/location `auth_request`, `auth_basic`, `auth_jwt`, `deny all`, `allow`, `return 401/403/404`, `proxy_pass` trailing-slash semantics, and `alias` directives. |
| **Caddy**      | `Caddyfile`, `*.caddy`, `*.caddyfile`: named matchers (`@admin`), `handle`, `handle_path`, `route`, `reverse_proxy`, `forward_auth`, `basic_auth`, `respond 401/403/404`, and `abort`.                                                                                                                         |
| **Traefik**    | Dynamic YAML/TOML (`http.routers.*`, `http.middlewares.*`): `PathPrefix(...)`, `Path(...)`, `PathRegexp(...)`, `Host(...)`, and auth middlewares (`forwardAuth`, `basicAuth`, `digestAuth`, `ipAllowList`, `ipWhiteList`).                                                                                     |
| **Netlify**    | `netlify.toml` `[[redirects]]` and `_redirects`: `from`, `to`, `status`, `force` / `!` flag, and `Role` conditions.                                                                                                                                                                                            |
| **Cloudflare** | `wrangler.toml`, `wrangler.jsonc`, `wrangler.json` (`routes` / `[[routes]]`), Pages `_routes.json` (`include` / `exclude`), and declarative Access policy JSON configs.                                                                                                                                        |

## Detection rules and CWE mappings

| Rule ID                                  | Severity                                                       | CWE                       | Trigger condition                                                                                                                                                                                                                                                                                                                                                                                                                                       |
| ---------------------------------------- | -------------------------------------------------------------- | ------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `auth-parity-sibling-outlier`            | `critical` (privileged prefix or mutating method) / `high`     | CWE-862, CWE-306          | At least 2 sibling routes and at least 70% of non-public routes in the same prefix enforce authentication, while an outlier route omits auth completely. Emits exact peer evidence (for example: _"5 of 6 routes under `/api/admin/*` enforce `requireAdmin`; `GET /api/admin/export` at `src/routes/admin.ts:13` has no auth middleware or handler check"_).                                                                                           |
| `auth-parity-role-downgrade-outlier`     | `high`                                                         | CWE-863, CWE-862          | At least 2 authenticated sibling routes and at least 70% of eligible authenticated routes in a prefix enforce a role/privilege guard (`requireAdmin`, `requireRole`, `@admin_required`), while a sibling route only checks basic login (`requireAuth`) without a role guard. Self-service endpoints (`/me`, `/profile`, `/self`) are excluded.                                                                                                          |
| `auth-parity-bola-idor-outlier`          | `high`                                                         | CWE-639, CWE-863          | An authenticated route accepts tenant or resource parameters (`:orgId`, `:projectId`, `:tenantId`, `:accountId`, `:userId`, `[orgId]`, `{project_id}`) and performs DB/ORM/storage reads or writes without referencing the authenticated actor/session scope (`session.orgId`, `actor.id`, `assertOrgMember`, `authorizeTenant`, caller-bound RLS), while at least 2 sibling parameterized routes (at least 65% coverage) enforce actor/tenant scoping. |
| `auth-parity-edge-verify-jwt-unverified` | `critical` (service-role/mutation or privileged name) / `high` | CWE-287, CWE-306          | A Supabase Edge Function sets `verify_jwt = false` in `supabase/config.toml` and its handler (plus actively called relative helpers) contains no JWT, session, API-key, or cryptographic webhook verification and no explicit public contract marker.                                                                                                                                                                                                   |
| `auth-parity-proxy-origin-mismatch`      | `high`                                                         | CWE-863, CWE-862, CWE-287 | Cross-layer parity mismatch between reverse-proxy/edge rules and origin routes (see below).                                                                                                                                                                                                                                                                                                                                                             |

## Explicit public opt-out annotations and built-in exclusions

To preserve near-zero false positives on intentionally public endpoints:

- **Inherently public endpoints excluded from sibling outlier rules:** `/health`, `/healthz`, `/readyz`, `/livez`, `/metrics`, `/login`, `/signin`, `/logout`, `/callback`, `/oauth`, `/oidc`, `/webhook`, `/webhooks`, `/public`, `/.well-known`, `/well-known`, plus `OPTIONS` and `HEAD` handlers. (Note: unprotected `/metrics` exposed behind a broad reverse-proxy catch-all is still caught by `auth-parity-proxy-origin-mismatch`.)
- **Explicit route-level opt-out annotations:** Add a comment directly above a route handler (or at the top of a single-handler file such as a Supabase Edge Function `index.ts`):
  - JavaScript / TypeScript: `// @public`, `/** @public */`, or `// panoptes-auth: public`
  - Python: `# @public` or `# panoptes-auth: public`
  - Multi-handler Next.js `route.ts` files: annotate each public method (`GET` vs `POST`) individually, or use `// panoptes-auth: public-file` when every handler in the file is public.
- **Panoptes code review marks:** Because `code.scan` files findings under `panoptes:auth-parity-*`, standard reasoned Panoptes marks (`// nosemgrep: auth-parity-sibling-outlier -- <reason>`) work on the route line with full audit tracking.

## BOLA / IDOR tenant-scoping heuristic

The `auth-parity-bola-idor-outlier` check targets OWASP API1 (Broken Object Level Authorization) without requiring manual route annotations:

1. Extracts tenant/resource identifiers from path parameters (`:orgId`, `:projectId`, `:tenantId`, `:accountId`, `:workspaceId`, `:userId`, resource-qualified `:id`, Next.js `[orgId]`, FastAPI `{org_id}`, Flask `<org_id>`) and explicit request parameter reads.
2. Requires persistent data access (`prisma.*`, `db.*`, `sql`, ORM repositories, storage buckets, SQL statements) and an authenticated route so static metadata endpoints and already-flagged unauthenticated routes do not create noise.
3. Recognizes actor/tenant scoping through session/actor property references (`session.orgId`, `user.tenantId`, `actor.id`), scoping middleware (`authorizeTenant`, `assertOrgMember`, `requireProjectAccess`), caller-bound RLS clients, and query filters bound to actor claims.
4. Exempts global super-admin routes (`requireSuperAdmin`, `requireAdmin`) when comparing tenant-user siblings, preventing false positives on legitimate cross-tenant support endpoints.

## Proxy-to-origin parity checks

`auth-parity-proxy-origin-mismatch` catches four concrete cross-layer authorization bypass classes:

1. **Nginx off-by-slash and alias traversal:** Prefix `location /public` (missing trailing `/`) paired with `proxy_pass http://app/;` (containing a URI path/trailing `/`) enabling path-normalization (`..;/`) traversal into sibling routes, or `location /static` paired with `alias /var/www/static/;`.
2. **Case-sensitivity mismatch:** A case-sensitive proxy block or auth rule (such as Nginx `location /api/admin { deny all; }` or `location ~ ^/api/admin`) fronting an origin router that matches case-insensitively (such as Express without `caseSensitive: true`), where `/API/ADMIN/users` bypasses the proxy matcher. Using `location ~* ^/api/admin` resolves the mismatch cleanly.
3. **Unprotected sensitive origin prefix behind a broad catch-all proxy:** Origin exposes unprotected `/admin/*`, `/internal/*`, `/debug/*`, or `/metrics` routes while a proxy broadly forwards `/` or `/api` without a protective auth or deny block covering that prefix in the same proxy configuration.
4. **Non-forced Netlify access rules and Cloudflare `_routes.json` exclusions:** Netlify `_redirects` or `netlify.toml` Role-gated or deny rules that omit `!` / `force = true` (allowing static-asset shadowing bypasses), and Cloudflare Pages `_routes.json` entries that exclude sensitive paths such as `/api/admin/*` from Worker execution.

## Programmatic usage and SARIF 2.1.0 export

```ts
import { authParityToSarif, scanAuthParity } from './apps/scanner/src/auth-parity/index.js';

const report = await scanAuthParity('/path/to/demo/api-service');
const sarif = authParityToSarif(report);
// `sarif` is a SARIF 2.1.0 document compatible with GitHub Code Scanning and Panoptes report intake.
```

## Security and performance guarantees

- **Zero external runtime dependencies:** Uses Node.js built-ins (`node:crypto`, `node:fs/promises`, `node:path`) only.
- **Symlink-safe and bounded:** Never follows symbolic links (`entry.isSymbolicLink()` and single-fd `O_NOFOLLOW` + `fstat` reads with zero TOCTOU race), skips build/dependency trees (`node_modules`, `.git`, `dist`, `vendor`), and enforces hard limits on file count (`10,000`), per-file bytes (`512 KiB`), and recursion depth (`24`).
- **Linear-time parsing:** Comment/string blanking, delimiter balancing, and config parsers run in bounded O(n) time with zero polynomial ReDoS patterns.
- **Whole-tree accuracy in `code.scan`:** Runs automatically during full branch `code.scan` jobs and is skipped on partial PR diff scans so changed-file slices are never misjudged without their sibling routes.
