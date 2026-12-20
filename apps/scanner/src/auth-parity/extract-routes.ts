// Multi-framework route, middleware, auth-guard, role-guard, tenant-parameter, and Supabase
// Edge Function extractor for the Panoptes auth-parity scanner.
//
// Zero external dependencies. Every scanner uses linear O(n) character scanning or bounded
// delimiter balancing with zero polynomial backtracking regexes.

export type RouteFramework =
  | 'hono'
  | 'express'
  | 'fastify'
  | 'nextjs-app'
  | 'nextjs-pages'
  | 'fastapi'
  | 'flask'
  | 'supabase-edge';

export type HttpMethod =
  'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE' | 'OPTIONS' | 'HEAD' | 'ALL' | 'ANY';

export interface SourceFile {
  /** Repository-relative POSIX path. */
  path: string;
  content: string;
}

export interface ExtractedRoute {
  framework: RouteFramework;
  method: HttpMethod;
  /** Route path as declared (with router mount prefixes applied). */
  path: string;
  /** Canonical path with collapsed slashes and parameters normalized to `:param`. */
  normalizedPath: string;
  /** Repository-relative POSIX path to the file defining the handler. */
  file: string;
  /** 1-based line number of the route registration or handler export. */
  line: number;
  /** Detected authentication guards (middleware, router, handler, or gateway). */
  authGuards: string[];
  /** Detected role / privilege / authorization guards (e.g. requireAdmin, requireRole). */
  roleGuards: string[];
  /** True when explicitly marked public via `@public` or `panoptes-auth: public`. */
  explicitPublic: boolean;
  /** Resource or tenant parameter names accepted by this route. */
  tenantParams: string[];
  /** True when the handler or middleware scopes access to the authenticated actor/tenant. */
  referencesActorScope: boolean;
  /** True when the handler reads or mutates persistent data (DB, ORM, storage, cache). */
  performsDataMutationOrRead: boolean;
  /** Set for Supabase Edge Functions when supabase/config.toml sets `verify_jwt = false`. */
  gatewayJwtDisabled?: boolean;
  /** True when the underlying router matches paths case-insensitively (e.g. Express default). */
  caseInsensitiveRouting?: boolean;
  /** Optional handler symbol name or Edge Function name. */
  handlerName?: string;
  /** Optional supabase/config.toml path when extracted from an Edge Function. */
  configFile?: string;
  /** Optional 1-based line in supabase/config.toml. */
  configLine?: number;
  /** True when an Edge Function uses service-role credentials or mutates persistent data. */
  privilegedDataAccess?: boolean;
}

export interface ExtractRoutesOptions {
  /** Include test/spec files. Default: false. */
  includeTests?: boolean;
  /** Allowlisted Supabase Edge Function names intentionally public. */
  publicEdgeFunctions?: readonly string[];
}

const MAX_ROUTES_PER_FILE = 500;
const MAX_DELIM_SCAN = 200_000;

const HTTP_METHOD_NAMES = new Set<string>([
  'get',
  'post',
  'put',
  'patch',
  'delete',
  'options',
  'head',
  'all',
]);

const NON_ROUTER_RECEIVERS = new Set<string>([
  'axios',
  'http',
  'https',
  'got',
  'ky',
  'supertest',
  'request',
  'client',
  'apiclient',
  'httpclient',
  'fetchclient',
  'redis',
  'cache',
  'store',
  'map',
  'weakmap',
  'set',
  'headers',
  'cookies',
  'searchparams',
  'url',
  'localstorage',
  'sessionstorage',
  'db',
  'prisma',
  'knex',
  'drizzle',
  'sequelize',
  'mongoose',
  'storage',
  'bucket',
  's3',
  'fs',
  'console',
  'process',
  'env',
  'config',
  'flags',
  'metrics',
  'logger',
  'log',
  'window',
  'document',
  'formdata',
  'reflect',
  'object',
  'array',
  'json',
  'math',
  'date',
  'promise',
  'expect',
  'vi',
  'jest',
]);

const ROLE_GUARD_IDENTIFIERS: readonly { re: RegExp; label: string }[] = [
  { re: /\brequireSuperAdmin\b/i, label: 'requireSuperAdmin' },
  { re: /\brequireAdmin\b/i, label: 'requireAdmin' },
  { re: /\brequireOwner\b/i, label: 'requireOwner' },
  { re: /\brequireStaff\b/i, label: 'requireStaff' },
  { re: /\brequireOps\b/i, label: 'requireOps' },
  { re: /\brequireOperator\b/i, label: 'requireOperator' },
  { re: /\brequireModerator\b/i, label: 'requireModerator' },
  { re: /\brequireInternal\b/i, label: 'requireInternal' },
  { re: /\brequireRoles?\b/i, label: 'requireRole' },
  { re: /\brequirePermissions?\b/i, label: 'requirePermission' },
  { re: /\brequireScopes?\b/i, label: 'requireScope' },
  { re: /\brequireCapabilit(?:y|ies)\b/i, label: 'requireCapability' },
  { re: /\b(?:superAdmin|admin|owner|staff|ops|internal)Only\b/i, label: 'roleOnly' },
  {
    re: /\b(?:assert|check|verify|ensure|authorize)(?:Admin|Owner|Staff|Role|Roles|Permission|Permissions|Scope|Scopes|SuperAdmin)\b/i,
    label: 'assertRole',
  },
  {
    re: /\b(?:is|has)(?:Admin|SuperAdmin|Owner|Staff|Role|Roles|Permission|Permissions|Scope|Scopes)\b/i,
    label: 'hasRole',
  },
  { re: /\b(?:role|rbac|admin|permission)Guard\b/i, label: 'roleGuard' },
  { re: /\bwith(?:Admin|Role|Permission|Owner)(?:Auth)?\b/i, label: 'withRole' },
  {
    re: /\b(?:require|assert|check|verify)_?(?:super_?admin|superuser|admin|owner|staff|role|roles|permission|permissions|scope|scopes)\b/i,
    label: 'require_role',
  },
  { re: /\b(?:admin|roles?|permissions?|superuser|staff)_required\b/i, label: 'role_required' },
  { re: /\bget_current_(?:admin|superuser|staff)\b/i, label: 'get_current_admin' },
];

const AUTH_GUARD_IDENTIFIERS: readonly { re: RegExp; label: string }[] = [
  { re: /\brequireAuth(?:entication|enticated|User)?\b/i, label: 'requireAuth' },
  {
    re: /\brequire(?:User|Session|Login|Token|Jwt|Bearer|ApiKey|SignedIn|Account|Actor|Principal)\b/i,
    label: 'requireAuth',
  },
  {
    re: /\bauthenticate(?:Request|User|Token|Jwt|Session|Bearer|ApiKey|Client)?\b/i,
    label: 'authenticate',
  },
  {
    re: /\b(?:auth|session|jwt|bearer|token|oidc|sso|clerk)Middleware\b/i,
    label: 'authMiddleware',
  },
  { re: /\b(?:auth|session|jwt|bearer|token)Guard\b/i, label: 'authGuard' },
  { re: /\bauthRequired\b/i, label: 'authRequired' },
  { re: /\bensure(?:Auth|Authenticated|LoggedIn|SignedIn|User|Session)\b/i, label: 'ensureAuth' },
  {
    re: /\b(?:verify|validate|check)(?:Auth|Session|Token|Jwt|Bearer|ApiKey|Signature|Webhook|Hmac|Access|Credentials?|Caller)\b/i,
    label: 'verifySession',
  },
  { re: /\bjwtVerify\b/i, label: 'jwtVerify' },
  { re: /\bjwt\.verify\b/i, label: 'jwt.verify' },
  { re: /\bjsonwebtoken\.verify\b/i, label: 'jsonwebtoken.verify' },
  { re: /\bgetServerSession\b/, label: 'getServerSession' },
  { re: /\bgetSession\b/, label: 'getSession' },
  { re: /\bgetAuth\b/, label: 'getAuth' },
  { re: /\bcurrentUser\b/, label: 'currentUser' },
  { re: /\bwith(?:Auth|Session|ApiAuth|ServerAuth)\b/i, label: 'withAuth' },
  { re: /\b(?:bearer|basic|cookie|session|jwt)Auth\b/, label: 'bearerAuth' },
  { re: /\bpassport\.authenticate\b/, label: 'passport.authenticate' },
  { re: /\bexpressjwt\b/i, label: 'expressjwt' },
  { re: /\bclerkMiddleware\b/, label: 'clerkMiddleware' },
  { re: /\b(?:protected|authed)Procedure\b/, label: 'protectedProcedure' },
  { re: /\bresolve(?:Api|Agent)?Key\b/i, label: 'resolveApiKey' },
  { re: /\bresolve(?:Session|Actor|Caller|User)\b/i, label: 'resolveSession' },
  { re: /\btimingSafeEqual\b/, label: 'timingSafeEqual' },
  { re: /\bcrypto\.subtle\.verify\b/, label: 'crypto.subtle.verify' },
  { re: /\bconstructEvent(?:Async)?\b/, label: 'constructEvent' },
  { re: /\bget_current_(?:active_)?user\b/i, label: 'get_current_user' },
  { re: /\b(?:login|auth|jwt|token|session)_required\b/i, label: 'login_required' },
  {
    re: /\b(?:require|verify|check|validate)_(?:auth|user|login|session|token|jwt|bearer|api_key|signature|webhook|hmac)\b/i,
    label: 'require_auth',
  },
  {
    re: /\b(?:HTTPBearer|HTTPBasic|APIKeyHeader|APIKeyCookie|OAuth2PasswordBearer)\b/,
    label: 'fastapiSecurity',
  },
];

const BODY_AUTH_PATTERNS: readonly { re: RegExp; label: string }[] = [
  { re: /\.auth\.getUser\s*\(/, label: 'auth.getUser' },
  { re: /\bgetUser\s*\(/, label: 'getUser' },
  { re: /\bgetClaims\s*\(/, label: 'getClaims' },
  { re: /\bauth\s*\(\s*\)/, label: 'auth()' },
  { re: /\baccess\.(?:actor|session|account|user)\b/, label: 'access.actor' },
  { re: /\bctx\.(?:actor|session)\b/, label: 'ctx.actor' },
  { re: /\bgetToken\s*\(/, label: 'getToken' },
  { re: /\bcreateHmac\s*\(/, label: 'hmacVerify' },
  { re: /\bstripe\.webhooks\.constructEvent/, label: 'stripeWebhook' },
];

const BODY_ROLE_PATTERNS: readonly { re: RegExp; label: string }[] = [
  { re: /\.(?:isAdmin|isSuperAdmin|isStaff|isOwner)\b/, label: 'actor.isAdmin' },
  { re: /\.(?:is_admin|is_superuser|is_staff|is_owner)\b/, label: 'actor.is_admin' },
  { re: /\.role\s*[!=]==?\s*(?:'|")/, label: 'actor.role' },
  { re: /\.roles\s*\.\s*(?:includes|has)\s*\(/, label: 'actor.roles' },
  { re: /\.scopes?\s*\.\s*(?:includes|has)\s*\(/, label: 'actor.scopes' },
  { re: /\.permissions?\s*\.\s*(?:includes|has)\s*\(/, label: 'actor.permissions' },
];

const ACTOR_SCOPE_GUARD_PATTERNS: readonly RegExp[] = [
  /\b(?:authorize|assert|check|verify|ensure|require)(?:Tenant|Org|Organization|Project|Workspace|Account|Team|Member|Membership|Owner|Ownership|ResourceAccess|TenantAccess|OrgAccess|ProjectAccess|OrgMember|ProjectMember|CanAccess)\b/i,
  /\b(?:tenant|org|organization|project|workspace|account|ownership)Guard\b/i,
  /\bwith(?:Tenant|Org|Project|Workspace)Scope\b/i,
  /\bcanAccess(?:Tenant|Org|Organization|Project|Workspace|Account|Resource)\b/i,
  /\b(?:authorize|assert|check|verify|ensure|require)_(?:tenant|org|organization|project|workspace|account|member|membership|owner|ownership|org_member|org_access|project_access|tenant_access)\b/i,
];

const ACTOR_SCOPE_BODY_PATTERNS: readonly RegExp[] = [
  /\b(?:session|user|actor|auth|principal|currentUser|current_user|caller|token|claims|jwt|member)\s*(?:\?\.)?\.\s*(?:orgId|org_id|organizationId|organization_id|tenantId|tenant_id|accountId|account_id|workspaceId|workspace_id|projectId|project_id|teamId|team_id|companyId|company_id|customerId|customer_id|userId|user_id|ownerId|owner_id|memberships|orgIds|org_ids|tenantIds|tenant_ids|projectIds|project_ids|id|sub)\b/,
  /\b(?:req|request)\.(?:user|auth|session|actor)\s*(?:\?\.)?\.\s*(?:orgId|org_id|organizationId|organization_id|tenantId|tenant_id|accountId|account_id|workspaceId|workspace_id|projectId|project_id|teamId|team_id|userId|user_id|id|sub)\b/,
  /\b(?:res|ctx)\.locals\.(?:user|actor|session|orgId|tenantId)\b/,
  /\b(?:set_config|rlsClient|scopedDb|supabaseUserClient|createServerClient|forUser|asUser|withUserContext|withTenantContext)\b/,
];

const DATA_ACCESS_PATTERNS: readonly RegExp[] = [
  /\b(?:db|prisma|drizzle|knex|sequelize|mongoose|typeorm|supabase|adminClient|serviceClient|pool|tx|conn|client|repo|repository|store)\s*\.\s*(?:query|execute|from|select|insert|update|upsert|delete|remove|destroy|save|create|findMany|findFirst|findUnique|findById|findOne|find|get|list|fetch|rpc|table|collection|storage)\b/,
  /\b(?:prisma|db|models?)\s*\.\s*[A-Za-z_][A-Za-z0-9_]*\s*\.\s*(?:findMany|findFirst|findUnique|findById|findOne|create|update|upsert|delete|deleteMany|updateMany|count|aggregate|select|insert)\b/,
  /\b[A-Za-z_][A-Za-z0-9_]{0,40}(?:Service|Repo|Repository|Store|Dao|Model|Db|Client)\s*\.\s*(?:get|list|find|fetch|read|load|create|insert|update|patch|delete|remove|export|download|query|search|count)[A-Za-z0-9_]{0,30}\s*\(/i,
  /\b(?:sql|tx)\s*`/,
  /\b(?:s3|bucket|kv|redis)\s*\.\s*(?:get|set|put|del|delete|list|send|download|upload|getObject|putObject)\b/,
  /\b(?:session|db|cursor)\s*\.\s*(?:query|execute|scalars|scalar|get|add|delete|commit|fetchall|fetchone|fetch)\s*\(/,
  /\.objects\s*\.\s*(?:get|filter|all|create|update|delete|values)\s*\(/,
  /\b(?:INSERT\s+INTO|DELETE\s+FROM)\s+[A-Za-z_"`]/i,
  /\bUPDATE\s+[A-Za-z_"`][A-Za-z0-9_."`]{0,60}\s+SET\b/i,
  /\bSELECT\b[^;\n]{1,100}\bFROM\s+[A-Za-z_"`]/i,
];

const TENANT_PARAM_NAME_RE =
  /^(?:org|organization|tenant|project|account|workspace|team|company|customer|user|member|owner|invoice|billing|order|document|doc|secret|key|case|report|record|item|resource)(?:_?id)?$/i;

const GENERIC_ID_RESOURCE_SEGMENTS = new Set<string>([
  'org',
  'orgs',
  'organization',
  'organizations',
  'tenant',
  'tenants',
  'project',
  'projects',
  'account',
  'accounts',
  'workspace',
  'workspaces',
  'team',
  'teams',
  'user',
  'users',
  'member',
  'members',
  'invoice',
  'invoices',
  'billing',
  'order',
  'orders',
  'document',
  'documents',
  'secret',
  'secrets',
  'key',
  'keys',
  'case',
  'cases',
  'customer',
  'customers',
  'report',
  'reports',
  'export',
  'exports',
]);

const PUBLIC_DECORATOR_RE =
  /\b(?:allowAnonymous|publicRoute|publicEndpoint|skipAuth|noAuth|isPublic|allow_anonymous|public_route|skip_auth|AllowAny)\b/i;

/** Returns true if a POSIX repo-relative file path looks like a test or fixture file. */
export function isTestFilePath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const segments = lower.split('/');
  for (let i = 0; i < segments.length - 1; i += 1) {
    const seg = segments[i] ?? '';
    if (
      seg === '__tests__' ||
      seg === 'tests' ||
      seg === 'test' ||
      seg === 'e2e' ||
      seg === 'fixtures' ||
      seg === '__fixtures__' ||
      seg === 'testdata' ||
      seg === '__mocks__'
    ) {
      return true;
    }
  }
  const base = segments[segments.length - 1] ?? '';
  if (
    base.includes('.test.') ||
    base.includes('.spec.') ||
    base.startsWith('test_') ||
    base.endsWith('_test.py') ||
    base.endsWith('.d.ts') ||
    base.endsWith('.min.js')
  ) {
    return true;
  }
  return false;
}

/** Normalizes any framework route path into canonical form with `:param` placeholders. */
export function normalizeRoutePath(rawPath: string): string {
  const trimmed = rawPath.trim();
  const qIdx = trimmed.indexOf('?');
  const hIdx = trimmed.indexOf('#');
  let cut = trimmed.length;
  if (qIdx >= 0 && qIdx < cut) cut = qIdx;
  if (hIdx >= 0 && hIdx < cut) cut = hIdx;
  let cleaned = trimmed.slice(0, cut);
  if (!cleaned.startsWith('/')) cleaned = `/${cleaned}`;
  // Collapse repeated slashes linearly.
  let collapsed = '';
  let prevSlash = false;
  for (let i = 0; i < cleaned.length; i += 1) {
    const ch = cleaned[i] ?? '';
    if (ch === '/') {
      if (!prevSlash) collapsed += '/';
      prevSlash = true;
    } else {
      collapsed += ch;
      prevSlash = false;
    }
  }
  if (collapsed.length > 1 && collapsed.endsWith('/')) {
    collapsed = collapsed.slice(0, -1);
  }
  const segments = collapsed.split('/').map((seg) => {
    if (seg === '') return '';
    // Express/Hono/Fastify :id or :id([0-9]+)
    if (seg.startsWith(':') && seg.length > 1) return ':param';
    // FastAPI {org_id} or {org_id:path}
    if (seg.startsWith('{') && seg.endsWith('}') && seg.length > 2) return ':param';
    // Flask <org_id> or <int:org_id>
    if (seg.startsWith('<') && seg.endsWith('>') && seg.length > 2) return ':param';
    // Next.js [orgId], [...slug], [[...slug]]
    if (seg.startsWith('[') && seg.endsWith(']') && seg.length > 2) return ':param';
    return seg;
  });
  const joined = segments.join('/');
  return joined === '' ? '/' : joined;
}

/** Joins a mount prefix and a sub-path cleanly without duplicate slashes. */
export function joinRoutePaths(prefix: string, subPath: string): string {
  const p = prefix.trim();
  const s = subPath.trim();
  if (p === '' || p === '/') {
    if (s === '' || s === '/') return '/';
    return s.startsWith('/') ? s : `/${s}`;
  }
  const pClean = p.endsWith('/') ? p.slice(0, -1) : p;
  const pNorm = pClean.startsWith('/') ? pClean : `/${pClean}`;
  if (s === '' || s === '/') return pNorm;
  const sClean = s.startsWith('/') ? s : `/${s}`;
  return `${pNorm}${sClean}`;
}

/** Extracts raw parameter names from a route path (plus query/param reads in body). */
function extractTenantParamsFromPathAndBody(rawPath: string, rawBody: string): string[] {
  const found = new Set<string>();
  const segments = rawPath.split('/').filter((s) => s !== '');
  for (let i = 0; i < segments.length; i += 1) {
    const seg = segments[i] ?? '';
    let paramName: string | null = null;
    if (seg.startsWith(':') && seg.length > 1) {
      const paren = seg.indexOf('(');
      paramName = (paren > 1 ? seg.slice(1, paren) : seg.slice(1)).replace(/[?*+]$/, '');
    } else if (seg.startsWith('{') && seg.endsWith('}') && seg.length > 2) {
      const inner = seg.slice(1, -1);
      const colon = inner.indexOf(':');
      paramName = colon > 0 ? inner.slice(0, colon) : inner;
    } else if (seg.startsWith('<') && seg.endsWith('>') && seg.length > 2) {
      const inner = seg.slice(1, -1);
      const colon = inner.indexOf(':');
      paramName = colon >= 0 ? inner.slice(colon + 1) : inner;
    } else if (seg.startsWith('[') && seg.endsWith(']') && seg.length > 2) {
      paramName = seg.replace(/^\[+|\.+|\]+$/g, '');
    }
    if (paramName === null || paramName === '') continue;
    if (TENANT_PARAM_NAME_RE.test(paramName)) {
      found.add(paramName);
    } else if (paramName.toLowerCase() === 'id') {
      const prev = (segments[i - 1] ?? '').toLowerCase();
      if (GENERIC_ID_RESOURCE_SEGMENTS.has(prev)) {
        found.add(`${prev.replace(/s$/, '')}Id`);
      }
    }
  }
  // Check explicit tenant query/param reads in handler body (bounded simple regex).
  const bodyParamRe =
    /\b(?:req\.(?:params|query)|c\.req\.(?:param|query)|searchParams\.get|request\.(?:params|query_params\.get|args\.get))\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]*)|\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\))/g;
  for (const m of rawBody.matchAll(bodyParamRe)) {
    const name = m[1] ?? m[2] ?? '';
    if (name !== '' && TENANT_PARAM_NAME_RE.test(name)) {
      found.add(name);
    }
  }
  return [...found].sort();
}

/** Precomputes line-start offsets for O(log L) offset -> 1-based line lookups. */
function buildLineIndex(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAtOffset(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const val = starts[mid] ?? 0;
    if (val <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, lo);
}

/**
 * Single-pass O(n) JS/TS code blanker: replaces comment interiors and string/template text
 * interiors with spaces while keeping newlines, quotes, and template `${...}` expressions
 * intact so brace/paren matching and code-only token checks never match comments or literals.
 */
export function blankJsCode(text: string): string {
  const n = text.length;
  const out: string[] = new Array<string>(n);
  let i = 0;
  let lastNonWs = '';
  const templateBraceStack: number[] = [];
  let braceDepth = 0;

  while (i < n) {
    const c = text[i] ?? '';
    const next = text[i + 1] ?? '';

    // Line comment
    if (c === '/' && next === '/') {
      while (i < n && text[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }

    // Block comment
    if (c === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < n) {
        if (text[i] === '*' && text[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          break;
        }
        out[i] = text[i] === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    // Single or double quoted string
    if (c === "'" || c === '"') {
      const quote = c;
      out[i] = quote;
      i += 1;
      while (i < n) {
        const ch = text[i] ?? '';
        if (ch === '\\' && i + 1 < n) {
          out[i] = ' ';
          out[i + 1] = text[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (ch === quote) {
          out[i] = quote;
          i += 1;
          break;
        }
        out[i] = ch === '\n' ? '\n' : ' ';
        i += 1;
      }
      lastNonWs = quote;
      continue;
    }

    // Template literal start
    if (c === '`') {
      out[i] = '`';
      i += 1;
      while (i < n) {
        const ch = text[i] ?? '';
        if (ch === '\\' && i + 1 < n) {
          out[i] = ' ';
          out[i + 1] = text[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (ch === '$' && text[i + 1] === '{') {
          out[i] = '$';
          out[i + 1] = '{';
          braceDepth += 1;
          templateBraceStack.push(braceDepth);
          i += 2;
          lastNonWs = '{';
          break;
        }
        if (ch === '`') {
          out[i] = '`';
          i += 1;
          lastNonWs = '`';
          break;
        }
        out[i] = ch === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }

    // Regex literal heuristic: `/` after operator/delimiter/start (not identifier/number/`)`/`]`).
    if (
      c === '/' &&
      next !== '/' &&
      next !== '*' &&
      (lastNonWs === '' || '=(:,[!&|?{};+-*%^~<>'.includes(lastNonWs))
    ) {
      let j = i + 1;
      let inClass = false;
      let closed = false;
      while (j < n && j - i < 256) {
        const ch = text[j] ?? '';
        if (ch === '\n') break;
        if (ch === '\\' && j + 1 < n) {
          j += 2;
          continue;
        }
        if (ch === '[') inClass = true;
        else if (ch === ']') inClass = false;
        else if (ch === '/' && !inClass) {
          closed = true;
          j += 1;
          break;
        }
        j += 1;
      }
      if (closed) {
        out[i] = '/';
        for (let k = i + 1; k < j - 1; k += 1) out[k] = ' ';
        out[j - 1] = '/';
        i = j;
        while (i < n && /[a-z]/i.test(text[i] ?? '')) {
          out[i] = text[i] ?? '';
          i += 1;
        }
        lastNonWs = '/';
        continue;
      }
    }

    if (c === '{') {
      braceDepth += 1;
      out[i] = '{';
      lastNonWs = '{';
      i += 1;
      continue;
    }

    if (c === '}') {
      out[i] = '}';
      const resumeTemplate =
        templateBraceStack.length > 0 &&
        templateBraceStack[templateBraceStack.length - 1] === braceDepth;
      if (braceDepth > 0) braceDepth -= 1;
      i += 1;
      if (resumeTemplate) {
        templateBraceStack.pop();
        while (i < n) {
          const ch = text[i] ?? '';
          if (ch === '\\' && i + 1 < n) {
            out[i] = ' ';
            out[i + 1] = text[i + 1] === '\n' ? '\n' : ' ';
            i += 2;
            continue;
          }
          if (ch === '$' && text[i + 1] === '{') {
            out[i] = '$';
            out[i + 1] = '{';
            braceDepth += 1;
            templateBraceStack.push(braceDepth);
            i += 2;
            lastNonWs = '{';
            break;
          }
          if (ch === '`') {
            out[i] = '`';
            i += 1;
            lastNonWs = '`';
            break;
          }
          out[i] = ch === '\n' ? '\n' : ' ';
          i += 1;
        }
      } else {
        lastNonWs = '}';
      }
      continue;
    }

    out[i] = c;
    if (c !== ' ' && c !== '\t' && c !== '\r' && c !== '\n') {
      lastNonWs = c;
    }
    i += 1;
  }

  return out.join('');
}

function findMatchingDelim(
  blanked: string,
  openIndex: number,
  openChar: string,
  closeChar: string
): number {
  let depth = 0;
  const limit = Math.min(blanked.length, openIndex + MAX_DELIM_SCAN);
  for (let i = openIndex; i < limit; i += 1) {
    const ch = blanked[i];
    if (ch === openChar) depth += 1;
    else if (ch === closeChar) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

interface ArgSpan {
  start: number;
  end: number;
  raw: string;
  blanked: string;
}

function splitTopLevelArgs(raw: string, blanked: string, start: number, end: number): ArgSpan[] {
  const args: ArgSpan[] = [];
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let cur = start;
  for (let i = start; i < end; i += 1) {
    const ch = blanked[i];
    if (ch === '(') paren += 1;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '{') brace += 1;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (ch === '[') bracket += 1;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
      const pieceRaw = raw.slice(cur, i).trim();
      const pieceBlanked = blanked.slice(cur, i).trim();
      if (pieceRaw !== '') {
        args.push({ start: cur, end: i, raw: pieceRaw, blanked: pieceBlanked });
      }
      cur = i + 1;
    }
  }
  const tailRaw = raw.slice(cur, end).trim();
  const tailBlanked = blanked.slice(cur, end).trim();
  if (tailRaw !== '') {
    args.push({ start: cur, end, raw: tailRaw, blanked: tailBlanked });
  }
  return args;
}

function unquoteStringLiteral(expr: string): string | null {
  const t = expr.trim();
  if (t.length < 2) return null;
  const first = t[0];
  const last = t[t.length - 1];
  if ((first === "'" || first === '"' || first === '`') && first === last) {
    const inner = t.slice(1, -1);
    if (first === '`' && inner.includes('${')) return null;
    return inner;
  }
  return null;
}

/** Collects simple `const prefix = '/api/v1'` string literal constants for route path resolution. */
function collectStringConstants(raw: string): Map<string, string> {
  const consts = new Map<string, string>();
  const re = /\bconst\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(['"`][^'"`\n]{1,120}['"`])\s*;/g;
  for (const m of raw.matchAll(re)) {
    const name = m[1];
    const val = m[2] !== undefined ? unquoteStringLiteral(m[2]) : null;
    if (name !== undefined && val !== null) consts.set(name, val);
  }
  return consts;
}

/** Resolves a route path expression: `'...'`, `prefix + '/path'`, or `` `${prefix}/path` ``. */
function resolveRoutePathExpr(
  expr: string,
  stringConsts: ReadonlyMap<string, string>
): string | null {
  const direct = unquoteStringLiteral(expr);
  if (direct !== null) return direct;
  const trimmed = expr.trim();
  // Concatenation: `prefix + '/session'`
  const concatM = /^([A-Za-z_$][A-Za-z0-9_$]*)\s*\+\s*(['"`][^'"`\n]{1,120}['"`])$/.exec(trimmed);
  if (concatM?.[1] !== undefined && concatM[2] !== undefined) {
    const base = stringConsts.get(concatM[1]);
    const tail = unquoteStringLiteral(concatM[2]);
    if (base !== undefined && tail !== null) return joinRoutePaths(base, tail);
  }
  // Template literal: `` `${prefix}/session` ``
  if (trimmed.startsWith('`') && trimmed.endsWith('`')) {
    const inner = trimmed.slice(1, -1);
    const tplM = /^\$\{\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\}([^`$]*)$/.exec(inner);
    if (tplM?.[1] !== undefined && tplM[2] !== undefined) {
      const base = stringConsts.get(tplM[1]);
      if (base !== undefined) return joinRoutePaths(base, tplM[2]);
    }
  }
  return null;
}

const PUBLIC_COMMENT_PATTERNS: readonly RegExp[] = [
  /(?:^|[\s*(])@public(?:\b|$)/i,
  /\bpanoptes-auth\s*:\s*public\b/i,
  /\bauth\s*:\s*public\b/i,
  /\bpublic[-_]endpoint\b/i,
  /\bintentionally[- ]public\b/i,
  /\bpublic\s+contract\b/i,
];

function commentTextHasPublicMarker(comment: string): boolean {
  return PUBLIC_COMMENT_PATTERNS.some((re) => re.test(comment));
}

function extractLineComment(line: string, style: 'js' | 'py'): string {
  if (style === 'py') {
    const idx = line.indexOf('#');
    return idx >= 0 ? line.slice(idx + 1) : '';
  }
  const slashSlash = line.indexOf('//');
  const slashStar = line.indexOf('/*');
  if (slashSlash >= 0 && (slashStar < 0 || slashSlash < slashStar)) {
    return line.slice(slashSlash + 2);
  }
  if (slashStar >= 0) {
    return line.slice(slashStar + 2);
  }
  const trimmed = line.trimStart();
  if (trimmed.startsWith('*')) {
    return trimmed.slice(1);
  }
  return '';
}

function hasPublicAnnotationNearLine(
  lines: readonly string[],
  lineNumber: number,
  style: 'js' | 'py',
  allowFileTop: boolean
): boolean {
  const idx = lineNumber - 1;
  // Inline comment on the route line itself.
  const sameLine = lines[idx] ?? '';
  if (commentTextHasPublicMarker(extractLineComment(sameLine, style))) return true;

  // Walk backwards up to 6 lines across comments, blank lines, and decorators.
  let steps = 0;
  for (let i = idx - 1; i >= 0 && steps < 6; i -= 1) {
    const raw = lines[i] ?? '';
    const trimmed = raw.trim();
    if (trimmed === '') {
      steps += 1;
      continue;
    }
    const isComment =
      style === 'py'
        ? trimmed.startsWith('#')
        : trimmed.startsWith('//') ||
          trimmed.startsWith('/*') ||
          trimmed.startsWith('*') ||
          trimmed.endsWith('*/');
    if (isComment) {
      if (commentTextHasPublicMarker(trimmed)) return true;
      steps += 1;
      continue;
    }
    if (style === 'py' && trimmed.startsWith('@')) {
      if (commentTextHasPublicMarker(extractLineComment(raw, 'py'))) return true;
      if (PUBLIC_DECORATOR_RE.test(trimmed)) return true;
      steps += 1;
      continue;
    }
    break;
  }

  // Optional file-header public marker (for single-endpoint files: Next.js route.ts, Edge Functions).
  if (allowFileTop) {
    const headerLimit = Math.min(lines.length, 15);
    for (let i = 0; i < headerLimit; i += 1) {
      const trimmed = (lines[i] ?? '').trim();
      if (trimmed === '') continue;
      const isComment =
        style === 'py'
          ? trimmed.startsWith('#')
          : trimmed.startsWith('//') || trimmed.startsWith('/*') || trimmed.startsWith('*');
      if (isComment && commentTextHasPublicMarker(trimmed)) return true;
    }
  }
  return false;
}

interface GuardSignals {
  authGuards: string[];
  roleGuards: string[];
  explicitPublic: boolean;
  referencesActorScope: boolean;
  performsDataMutationOrRead: boolean;
}

function addUnique(target: string[], value: string): void {
  if (!target.includes(value)) target.push(value);
}

/** Classifies middleware expressions (e.g. `requireAuth`, `requireRole('admin')`, `assertMember`). */
function analyzeMiddlewareExpr(exprRaw: string, exprBlanked: string): GuardSignals {
  const authGuards: string[] = [];
  const roleGuards: string[] = [];
  let explicitPublic = PUBLIC_DECORATOR_RE.test(exprBlanked);
  let referencesActorScope = ACTOR_SCOPE_GUARD_PATTERNS.some((re) => re.test(exprBlanked));
  const performsDataMutationOrRead = false;

  for (const rule of ROLE_GUARD_IDENTIFIERS) {
    if (rule.re.test(exprBlanked)) {
      const literalMatch = exprBlanked.match(rule.re);
      const exactName = literalMatch?.[0] ?? rule.label;
      addUnique(roleGuards, exactName);
      addUnique(authGuards, exactName);
    }
  }
  for (const rule of AUTH_GUARD_IDENTIFIERS) {
    if (rule.re.test(exprBlanked)) {
      const literalMatch = exprBlanked.match(rule.re);
      const exactName = literalMatch?.[0] ?? rule.label;
      addUnique(authGuards, exactName);
    }
  }
  // Handle inline middleware callbacks: `async (c, next) => { ... }`
  if (exprBlanked.includes('=>') || /\bfunction\b/.test(exprBlanked)) {
    const bodySig = analyzeHandlerBody(exprRaw, exprBlanked);
    for (const g of bodySig.authGuards) addUnique(authGuards, g);
    for (const g of bodySig.roleGuards) addUnique(roleGuards, g);
    if (bodySig.referencesActorScope) referencesActorScope = true;
    if (bodySig.explicitPublic) explicitPublic = true;
  }

  return {
    authGuards,
    roleGuards,
    explicitPublic,
    referencesActorScope,
    performsDataMutationOrRead,
  };
}

/** Classifies handler body code (blanked + raw for string-keyed reads like `c.get('user')`). */
function analyzeHandlerBody(rawBody: string, blankedBody: string): GuardSignals {
  const authGuards: string[] = [];
  const roleGuards: string[] = [];
  let referencesActorScope =
    ACTOR_SCOPE_GUARD_PATTERNS.some((re) => re.test(blankedBody)) ||
    ACTOR_SCOPE_BODY_PATTERNS.some((re) => re.test(blankedBody));
  const explicitPublic = PUBLIC_DECORATOR_RE.test(blankedBody);

  for (const rule of ROLE_GUARD_IDENTIFIERS) {
    if (rule.re.test(blankedBody)) {
      const match = blankedBody.match(rule.re);
      const name = match?.[0] ?? rule.label;
      addUnique(roleGuards, name);
      addUnique(authGuards, name);
    }
  }
  for (const rule of BODY_ROLE_PATTERNS) {
    if (rule.re.test(blankedBody)) {
      addUnique(roleGuards, rule.label);
      addUnique(authGuards, rule.label);
    }
  }
  for (const rule of AUTH_GUARD_IDENTIFIERS) {
    if (rule.re.test(blankedBody)) {
      const match = blankedBody.match(rule.re);
      addUnique(authGuards, match?.[0] ?? rule.label);
    }
  }
  for (const rule of BODY_AUTH_PATTERNS) {
    if (rule.re.test(blankedBody)) {
      addUnique(authGuards, rule.label);
    }
  }

  // Hono / context auth reads like `c.get('user')`, `c.get('session')`, `c.get('actor')`, `c.var.user`
  if (
    /\bc\.get\s*\(\s*['"](?:user|session|actor|auth|principal|currentUser)['"]\s*\)/.test(
      rawBody
    ) ||
    /\bc\.var\.(?:user|session|actor|auth|principal)\b/.test(blankedBody)
  ) {
    addUnique(authGuards, "c.get('user')");
  }
  if (
    /\bc\.get\s*\(\s*['"](?:orgId|organizationId|tenantId|accountId|workspaceId|projectId)['"]\s*\)/.test(
      rawBody
    )
  ) {
    referencesActorScope = true;
  }

  // Verified Authorization header + explicit 401/403 refusal inside handler.
  const readsAuthHeader =
    /headers\.get\s*\(\s*['"]authorization['"]\s*\)/i.test(rawBody) ||
    /headers\s*\[\s*['"]authorization['"]\s*\]/i.test(rawBody) ||
    /headers\.authorization\b/i.test(blankedBody);
  const refusesUnauthorized =
    /\b(?:status\s*:\s*40[13]|status\s*\(\s*40[13]\s*\)|401|403|Unauthorized|Forbidden)\b/.test(
      blankedBody
    );
  const validatesCredential =
    /\b(?:timingSafeEqual|jwtVerify|verifyJwt|verifyJWT|getUser|getClaims|createHmac|crypto\.subtle\.verify|startsWith|split|slice|===|!==)\b/.test(
      blankedBody
    ) && /\b(?:env|secret|token|key|jwt|bearer|signature|hmac)\b/i.test(blankedBody);
  if (readsAuthHeader && refusesUnauthorized && validatesCredential) {
    addUnique(authGuards, 'authorization-header-verify');
  }

  // Custom webhook / API key header compared against env/secret with 401/403 refusal.
  const readsCustomSecretHeader =
    /headers\.get\s*\(\s*['"](?:x-api-key|x-webhook-secret|x-webhook-signature|x-hub-signature(?:-256)?|stripe-signature|x-signature|x-secret|x-auth-token|x-cron-secret|svix-signature)['"]\s*\)/i.test(
      rawBody
    ) ||
    /headers\s*\[\s*['"](?:x-api-key|x-webhook-secret|x-webhook-signature|x-hub-signature(?:-256)?|stripe-signature|x-signature|x-secret|x-auth-token)['"]\s*\]/i.test(
      rawBody
    );
  if (readsCustomSecretHeader && refusesUnauthorized && validatesCredential) {
    addUnique(authGuards, 'header-secret-verify');
  }

  // Inline `if (!req.user)` / `if (!req.session)` / `if (!req.auth)` guard paired with 401/403 refusal.
  if (
    refusesUnauthorized &&
    /\bif\s*\(\s*!\s*(?:req|request)\.(?:user|session|auth|actor)\b/.test(blankedBody)
  ) {
    addUnique(authGuards, 'req.user-guard');
  }

  // Destructured actor tenant/user scoping: `const { orgId } = session` / `req.user`
  if (
    /\b(?:const|let|var)\s*\{[^}\n]{1,120}\b(?:orgId|org_id|organizationId|tenantId|tenant_id|accountId|workspaceId|projectId|userId|user_id|id)\b[^}\n]{0,120}\}\s*=\s*(?:session|user|actor|auth|currentUser|req\.user|req\.auth|req\.session|c\.get\s*\(\s*['"](?:user|session|actor|auth)['"]\s*\))/.test(
      rawBody
    )
  ) {
    referencesActorScope = true;
  }

  // Explicit DB filter referencing actor/session/user variable in where/eq clause.
  if (
    /\.eq\s*\(\s*['"](?:org_id|organization_id|tenant_id|account_id|workspace_id|project_id|user_id|owner_id|member_id)['"]\s*,\s*(?:session|user|actor|auth|currentUser|caller|token|claims|req\.user|req\.session)/.test(
      rawBody
    )
  ) {
    referencesActorScope = true;
  }

  const performsDataMutationOrRead = DATA_ACCESS_PATTERNS.some((re) => re.test(rawBody));

  return {
    authGuards,
    roleGuards,
    explicitPublic,
    referencesActorScope,
    performsDataMutationOrRead,
  };
}

function mergeGuardSignals(target: GuardSignals, incoming: GuardSignals): void {
  for (const g of incoming.authGuards) addUnique(target.authGuards, g);
  for (const g of incoming.roleGuards) addUnique(target.roleGuards, g);
  if (incoming.explicitPublic) target.explicitPublic = true;
  if (incoming.referencesActorScope) target.referencesActorScope = true;
  if (incoming.performsDataMutationOrRead) target.performsDataMutationOrRead = true;
}

interface LocalFnInfo {
  rawBody: string;
  blankedBody: string;
  line: number;
}

/** Extracts top-level / module-level JS/TS functions for handler & helper body resolution. */
function collectJsFunctions(
  raw: string,
  blanked: string,
  lineStarts: readonly number[]
): Map<string, LocalFnInfo> {
  const fns = new Map<string, LocalFnInfo>();

  // 1. function declarations: `[export] [async] function name(...) { ... }`
  const fnDeclRe = /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  for (const m of blanked.matchAll(fnDeclRe)) {
    const name = m[1];
    if (name === undefined || m.index === undefined) continue;
    const openParen = blanked.indexOf('(', m.index);
    if (openParen < 0) continue;
    const closeParen = findMatchingDelim(blanked, openParen, '(', ')');
    if (closeParen < 0) continue;
    let cursor = closeParen + 1;
    // Skip optional TypeScript return type annotation up to `{` (bounded).
    const braceSearchLimit = Math.min(blanked.length, cursor + 300);
    let openBrace = -1;
    while (cursor < braceSearchLimit) {
      const ch = blanked[cursor];
      if (ch === '{') {
        openBrace = cursor;
        break;
      }
      if (ch === ';') break;
      cursor += 1;
    }
    if (openBrace < 0) continue;
    const closeBrace = findMatchingDelim(blanked, openBrace, '{', '}');
    if (closeBrace < 0) continue;
    fns.set(name, {
      rawBody: raw.slice(openParen, closeBrace + 1),
      blankedBody: blanked.slice(openParen, closeBrace + 1),
      line: lineAtOffset(lineStarts, m.index),
    });
  }

  // 2. arrow / function expressions assigned to const/let/var: `const name = [async] (...) => { ... }`
  const varFnRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*(?:async\s+)?(?:\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>|function\b)/g;
  for (const m of blanked.matchAll(varFnRe)) {
    const name = m[1];
    if (name === undefined || m.index === undefined || fns.has(name)) continue;
    const eqIdx = blanked.indexOf('=', m.index);
    if (eqIdx < 0) continue;
    const arrowIdx = blanked.indexOf('=>', eqIdx);
    const fnIdx = blanked.indexOf('function', eqIdx);
    const bodyAnchor =
      arrowIdx >= 0 && arrowIdx - eqIdx < 300
        ? arrowIdx + 2
        : fnIdx >= 0 && fnIdx - eqIdx < 40
          ? blanked.indexOf('{', fnIdx)
          : -1;
    if (bodyAnchor < 0) continue;
    let cursor = bodyAnchor;
    while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
    if (blanked[cursor] === '{') {
      const closeBrace = findMatchingDelim(blanked, cursor, '{', '}');
      if (closeBrace > cursor) {
        fns.set(name, {
          rawBody: raw.slice(eqIdx, closeBrace + 1),
          blankedBody: blanked.slice(eqIdx, closeBrace + 1),
          line: lineAtOffset(lineStarts, m.index),
        });
      }
    } else {
      // Expression arrow body up to `;` or newline.
      const semi = blanked.indexOf(';', cursor);
      const nl = blanked.indexOf('\n', cursor);
      const end =
        semi >= 0 && semi - cursor < 400
          ? semi
          : nl >= 0 && nl - cursor < 400
            ? nl
            : Math.min(blanked.length, cursor + 400);
      fns.set(name, {
        rawBody: raw.slice(eqIdx, end),
        blankedBody: blanked.slice(eqIdx, end),
        line: lineAtOffset(lineStarts, m.index),
      });
    }
  }

  return fns;
}

/** Resolves 1 hop of called local (or relative-imported) helper functions to capture custom auth/role/scope helpers. */
function enrichSignalsWithLocalHelpers(
  rawBody: string,
  blankedBody: string,
  localFns: ReadonlyMap<string, LocalFnInfo>,
  signals: GuardSignals,
  excludeName?: string,
  imports?: ReadonlyMap<string, JsImportBinding>,
  fileMap?: ReadonlyMap<string, SourceFile>
): void {
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  const seen = new Set<string>();
  for (const m of blankedBody.matchAll(callRe)) {
    const callee = m[1];
    if (callee === undefined || callee === excludeName || seen.has(callee)) continue;
    seen.add(callee);
    const helper = localFns.get(callee);
    if (helper !== undefined) {
      const helperSignals = analyzeHandlerBody(helper.rawBody, helper.blankedBody);
      for (const g of helperSignals.authGuards) addUnique(signals.authGuards, g);
      for (const g of helperSignals.roleGuards) addUnique(signals.roleGuards, g);
      if (helperSignals.referencesActorScope) signals.referencesActorScope = true;
      if (helperSignals.performsDataMutationOrRead) signals.performsDataMutationOrRead = true;
      continue;
    }
    if (imports !== undefined && fileMap !== undefined) {
      const binding = imports.get(callee);
      if (binding === undefined || binding.importedName === 'default') continue;
      const target = fileMap.get(binding.targetFile);
      if (target === undefined) continue;
      const targetBlanked = blankJsCode(target.content);
      const targetFns = collectJsFunctions(
        target.content,
        targetBlanked,
        buildLineIndex(target.content)
      );
      const impFn = targetFns.get(binding.importedName);
      if (impFn !== undefined) {
        const helperSignals = analyzeHandlerBody(impFn.rawBody, impFn.blankedBody);
        for (const g of helperSignals.authGuards) addUnique(signals.authGuards, g);
        for (const g of helperSignals.roleGuards) addUnique(signals.roleGuards, g);
        if (helperSignals.referencesActorScope) signals.referencesActorScope = true;
        if (helperSignals.performsDataMutationOrRead) signals.performsDataMutationOrRead = true;
      }
    }
  }
  void rawBody;
}

/** Resolves a relative POSIX path from `fromFile` to an existing file in `fileMap`. */
function resolveRelativeJsModule(
  fromFile: string,
  specifier: string,
  fileMap: ReadonlyMap<string, SourceFile>
): string | undefined {
  if (!specifier.startsWith('./') && !specifier.startsWith('../')) return undefined;
  const parts = fromFile.split('/').slice(0, -1);
  for (const seg of specifier.split('/')) {
    if (seg === '' || seg === '.') continue;
    if (seg === '..') {
      if (parts.length === 0) return undefined;
      parts.pop();
    } else {
      parts.push(seg);
    }
  }
  const base = parts.join('/');
  if (fileMap.has(base)) return base;
  const stripped = base.replace(/\.(?:[cm]?js)$/, '');
  const candidates = [
    `${stripped}.ts`,
    `${stripped}.tsx`,
    `${stripped}.mts`,
    `${stripped}.js`,
    `${stripped}.mjs`,
    `${stripped}/index.ts`,
    `${stripped}/index.tsx`,
    `${stripped}/index.js`,
  ];
  for (const c of candidates) {
    if (fileMap.has(c)) return c;
  }
  return undefined;
}

interface JsImportBinding {
  localName: string;
  importedName: string; // 'default' or named export
  targetFile: string;
}

function parseJsRelativeImports(
  filePath: string,
  raw: string,
  fileMap: ReadonlyMap<string, SourceFile>
): Map<string, JsImportBinding> {
  const bindings = new Map<string, JsImportBinding>();

  // ES imports: `import X from './...'`, `import { a, b as c } from './...'`
  const esImportRe = /^\s*import\s+([^;\n]{1,200}?)\s+from\s+['"](\.{1,2}\/[^'"\n]{1,200})['"]/gm;
  for (const m of raw.matchAll(esImportRe)) {
    const clause = (m[1] ?? '').trim();
    const spec = m[2] ?? '';
    const targetFile = resolveRelativeJsModule(filePath, spec, fileMap);
    if (targetFile === undefined) continue;
    if (clause.startsWith('type ')) continue;
    const braceStart = clause.indexOf('{');
    const braceEnd = clause.indexOf('}');
    if (braceStart > 0) {
      const defPart = clause.slice(0, braceStart).replace(/,\s*$/, '').trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(defPart)) {
        bindings.set(defPart, { localName: defPart, importedName: 'default', targetFile });
      }
    }
    if (braceStart >= 0 && braceEnd > braceStart) {
      const inner = clause.slice(braceStart + 1, braceEnd);
      for (const piece of inner.split(',')) {
        const clean = piece.trim().replace(/^type\s+/, '');
        if (clean === '') continue;
        const asParts = clean.split(/\s+as\s+/);
        const orig = (asParts[0] ?? '').trim();
        const local = (asParts[1] ?? orig).trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local)) {
          bindings.set(local, { localName: local, importedName: orig, targetFile });
        }
      }
    } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(clause)) {
      bindings.set(clause, { localName: clause, importedName: 'default', targetFile });
    }
  }

  // CommonJS require: `const adminRouter = require('./routes/admin')`
  const cjsRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\(\s*['"](\.{1,2}\/[^'"\n]{1,200})['"]\s*\)/g;
  for (const m of raw.matchAll(cjsRe)) {
    const local = m[1] ?? '';
    const spec = m[2] ?? '';
    const targetFile = resolveRelativeJsModule(filePath, spec, fileMap);
    if (local !== '' && targetFile !== undefined) {
      bindings.set(local, { localName: local, importedName: 'default', targetFile });
    }
  }

  return bindings;
}

interface ScopedMiddleware {
  routerVar: string;
  line: number;
  pathPrefix: string | null;
  signals: GuardSignals;
}

interface SubRouterMount {
  parentFile: string;
  parentVar: string;
  prefix: string;
  targetFile: string;
  targetVar: string | null;
  line: number;
  signals: GuardSignals;
}

interface PendingJsRoute {
  routerVar: string;
  route: ExtractedRoute;
}

interface JsFileExtraction {
  file: string;
  framework: 'hono' | 'express' | 'fastify' | null;
  defaultExportVar: string | null;
  exportedVars: Map<string, string>; // exportName -> localVar
  routes: PendingJsRoute[];
  middlewares: ScopedMiddleware[];
  mounts: SubRouterMount[];
}

function detectJsFramework(raw: string, blanked: string): 'hono' | 'express' | 'fastify' | null {
  if (/\bfrom\s+['"]hono(?:\/[^'"]*)?['"]/.test(raw) || /\bnew\s+Hono\b/.test(blanked)) {
    return 'hono';
  }
  if (
    /\bfrom\s+['"]fastify(?:\/[^'"]*)?['"]/.test(raw) ||
    /\brequire\(\s*['"]fastify['"]\s*\)/.test(raw) ||
    /\bFastify(?:Instance|PluginAsync|PluginCallback|Request|Reply)\b/.test(blanked) ||
    /\b(?:fastify|Fastify)\s*\(/.test(blanked) ||
    /\b(?:preHandler|onRequest)\s*:/.test(blanked)
  ) {
    return 'fastify';
  }
  if (
    /\bfrom\s+['"]express['"]/.test(raw) ||
    /\brequire\(\s*['"]express['"]\s*\)/.test(raw) ||
    /\bexpress\s*\(\s*\)/.test(blanked) ||
    /\b(?:express\.)?Router\s*\(/.test(blanked)
  ) {
    return 'express';
  }
  return null;
}

function pathMatchesMiddlewarePrefix(routePath: string, mwPrefix: string): boolean {
  const normRoute = normalizeRoutePath(routePath);
  const cleanedPrefix = mwPrefix.replace(/\/\*+$/, '').replace(/\*+$/, '');
  if (cleanedPrefix === '' || cleanedPrefix === '/') return true;
  const normPrefix = normalizeRoutePath(cleanedPrefix);
  return normRoute === normPrefix || normRoute.startsWith(`${normPrefix}/`);
}

function extractJsFileRaw(
  file: SourceFile,
  fileMap: ReadonlyMap<string, SourceFile>
): JsFileExtraction {
  const raw = file.content;
  const blanked = blankJsCode(raw);
  const lineStarts = buildLineIndex(raw);
  const lines = raw.split('\n');
  const detectedFramework = detectJsFramework(raw, blanked);

  const imports = parseJsRelativeImports(file.path, raw, fileMap);
  const localFns = collectJsFunctions(raw, blanked, lineStarts);
  const stringConsts = collectStringConstants(raw);

  // Track router variables, basePath prefixes, and case-sensitivity flags.
  const routerBasePaths = new Map<string, string>();
  const routerFrameworks = new Map<string, 'hono' | 'express' | 'fastify'>();
  const caseSensitiveExplicitTrue = /\bcaseSensitive\s*:\s*true\b/.test(blanked);
  const caseSensitiveExplicitFalse = /\bcaseSensitive\s*:\s*false\b/.test(blanked);

  // Hono: `const admin = new Hono().basePath('/api/admin')` or `const admin = new Hono()`
  const honoInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*new\s+Hono(?:<[^>\n]{0,80}>)?\s*\([^)\n]{0,80}\)(?:\s*\.\s*basePath\s*\(\s*(['"`][^'"`\n]{1,120}['"`])\s*\))?/g;
  for (const m of raw.matchAll(honoInitRe)) {
    const varName = m[1];
    if (varName === undefined) continue;
    routerFrameworks.set(varName, 'hono');
    const bp = m[2] !== undefined ? unquoteStringLiteral(m[2]) : null;
    if (bp !== null) routerBasePaths.set(varName, bp);
  }

  // Express: `const router = express.Router()` or `const app = express()` or `const router = Router()`
  const expressInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:express\s*\(\s*\)|(?:express\.)?Router\s*\([^)\n]{0,80}\))/g;
  for (const m of blanked.matchAll(expressInitRe)) {
    const varName = m[1];
    if (varName !== undefined) routerFrameworks.set(varName, 'express');
  }

  // Fastify: `const app = fastify(...)` or `const app = Fastify(...)`
  const fastifyInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:fastify|Fastify)\s*\(/g;
  for (const m of blanked.matchAll(fastifyInitRe)) {
    const varName = m[1];
    if (varName !== undefined) routerFrameworks.set(varName, 'fastify');
  }

  // Also detect `const admin = app.basePath('/api/admin')`
  const basePathCallRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\.\s*basePath\s*\(\s*(['"`][^'"`\n]{1,120}['"`])\s*\)/g;
  for (const m of raw.matchAll(basePathCallRe)) {
    const varName = m[1];
    const bp = m[2] !== undefined ? unquoteStringLiteral(m[2]) : null;
    if (varName !== undefined && bp !== null) {
      routerBasePaths.set(varName, bp);
      routerFrameworks.set(varName, 'hono');
    }
  }

  // Track exports for cross-file mount resolution.
  let defaultExportVar: string | null = null;
  const exportedVars = new Map<string, string>();
  const defExportRe = /\bexport\s+default\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/;
  const defMatch = defExportRe.exec(blanked);
  if (defMatch?.[1] !== undefined) defaultExportVar = defMatch[1];
  const cjsExportRe = /\bmodule\.exports\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b/;
  const cjsMatch = cjsExportRe.exec(blanked);
  if (cjsMatch?.[1] !== undefined && defaultExportVar === null) defaultExportVar = cjsMatch[1];
  for (const m of blanked.matchAll(
    /\bexport\s+(?:const|let|var|async\s+function|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/g
  )) {
    if (m[1] !== undefined) exportedVars.set(m[1], m[1]);
  }
  for (const m of blanked.matchAll(/\bexport\s*\{([^}\n]{1,200})\}/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pieces = part.trim().split(/\s+as\s+/);
      const local = (pieces[0] ?? '').trim();
      const exported = (pieces[1] ?? local).trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(exported)) {
        exportedVars.set(exported, local);
      }
    }
  }

  const middlewares: ScopedMiddleware[] = [];
  const mounts: SubRouterMount[] = [];
  const routes: PendingJsRoute[] = [];

  // Fastify plugin function declarations: `export async function adminPlugin(fastify: FastifyInstance)`
  for (const m of blanked.matchAll(
    /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*FastifyInstance)?/g
  )) {
    const param = m[2];
    if (param !== undefined && (detectedFramework === 'fastify' || /fastify/i.test(param))) {
      routerFrameworks.set(param, 'fastify');
    }
  }

  const hasFrameworkSignal = detectedFramework !== null || routerFrameworks.size > 0;
  if (!hasFrameworkSignal) {
    return {
      file: file.path,
      framework: null,
      defaultExportVar,
      exportedVars,
      routes: [],
      middlewares: [],
      mounts: [],
    };
  }

  // Scan method calls: `<receiver>.<method>(...)`
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  for (const m of blanked.matchAll(callRe)) {
    if (routes.length >= MAX_ROUTES_PER_FILE) break;
    const receiver = m[1];
    const methodName = m[2];
    if (receiver === undefined || methodName === undefined || m.index === undefined) continue;
    if (NON_ROUTER_RECEIVERS.has(receiver.toLowerCase())) continue;

    const openParen = blanked.indexOf('(', m.index + receiver.length + methodName.length);
    if (openParen < 0) continue;
    const closeParen = findMatchingDelim(blanked, openParen, '(', ')');
    if (closeParen < 0) continue;

    const line = lineAtOffset(lineStarts, m.index);
    const args = splitTopLevelArgs(raw, blanked, openParen + 1, closeParen);
    const lowerMethod = methodName.toLowerCase();

    // 1. `.use(...)` middleware or Express sub-router mount
    if (lowerMethod === 'use' && args.length >= 1) {
      const firstLiteral = unquoteStringLiteral(args[0]?.raw ?? '');
      const pathPrefix = firstLiteral !== null ? firstLiteral : null;
      const rest = pathPrefix !== null ? args.slice(1) : args;
      const combinedSignals: GuardSignals = {
        authGuards: [],
        roleGuards: [],
        explicitPublic: false,
        referencesActorScope: false,
        performsDataMutationOrRead: false,
      };
      let mountedTarget: { file: string; targetVar: string | null } | null = null;
      for (const arg of rest) {
        const trimmedIdent = arg.blanked.trim();
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmedIdent)) {
          const imp = imports.get(trimmedIdent);
          if (imp !== undefined) {
            // Could be an imported router OR an imported auth middleware!
            const mwSig = analyzeMiddlewareExpr(arg.raw, arg.blanked);
            if (
              mwSig.authGuards.length > 0 ||
              mwSig.roleGuards.length > 0 ||
              mwSig.referencesActorScope
            ) {
              mergeGuardSignals(combinedSignals, mwSig);
            } else if (pathPrefix !== null) {
              mountedTarget = {
                file: imp.targetFile,
                targetVar: imp.importedName === 'default' ? null : imp.importedName,
              };
            }
            continue;
          }
          if (routerFrameworks.has(trimmedIdent) || routerBasePaths.has(trimmedIdent)) {
            mountedTarget = { file: file.path, targetVar: trimmedIdent };
            continue;
          }
        }
        mergeGuardSignals(combinedSignals, analyzeMiddlewareExpr(arg.raw, arg.blanked));
      }
      if (mountedTarget !== null && pathPrefix !== null) {
        mounts.push({
          parentFile: file.path,
          parentVar: receiver,
          prefix: pathPrefix,
          targetFile: mountedTarget.file,
          targetVar: mountedTarget.targetVar,
          line,
          signals: combinedSignals,
        });
      } else if (
        combinedSignals.authGuards.length > 0 ||
        combinedSignals.roleGuards.length > 0 ||
        combinedSignals.referencesActorScope
      ) {
        middlewares.push({
          routerVar: receiver,
          line,
          pathPrefix,
          signals: combinedSignals,
        });
      }
      continue;
    }

    // 2. Hono `.route('/prefix', subApp)` or Express `.route('/path').get(...).post(...)`
    if (lowerMethod === 'route' && args.length >= 1) {
      // Case A: Fastify `.route({ method, url, preHandler, handler })`
      if (args.length === 1 && args[0]?.blanked.startsWith('{')) {
        const objRaw = args[0].raw;
        const objBlanked = args[0].blanked;
        const urlMatch = /\burl\s*:\s*(['"`][^'"`\n]{1,200}['"`])/.exec(objRaw);
        const routePath = urlMatch?.[1] !== undefined ? unquoteStringLiteral(urlMatch[1]) : null;
        if (routePath !== null) {
          const methods: HttpMethod[] = [];
          const methodSingle = /\bmethod\s*:\s*['"]([A-Za-z]+)['"]/.exec(objRaw);
          if (methodSingle?.[1] !== undefined) {
            const up = methodSingle[1].toUpperCase();
            if (HTTP_METHOD_NAMES.has(up.toLowerCase())) methods.push(up as HttpMethod);
          } else {
            const methodArr = /\bmethod\s*:\s*\[([^\]]{1,120})\]/.exec(objRaw);
            if (methodArr?.[1] !== undefined) {
              for (const mm of methodArr[1].matchAll(/['"]([A-Za-z]+)['"]/g)) {
                const up = (mm[1] ?? '').toUpperCase();
                if (HTTP_METHOD_NAMES.has(up.toLowerCase())) methods.push(up as HttpMethod);
              }
            }
          }
          if (methods.length === 0) methods.push('GET');
          const sig = analyzeHandlerBody(objRaw, objBlanked);
          enrichSignalsWithLocalHelpers(objRaw, objBlanked, localFns, sig);
          const explicitPublic =
            sig.explicitPublic || hasPublicAnnotationNearLine(lines, line, 'js', false);
          const basePrefix = routerBasePaths.get(receiver) ?? '';
          const fullPath = joinRoutePaths(basePrefix, routePath);
          const fw = routerFrameworks.get(receiver) ?? detectedFramework ?? 'fastify';
          for (const method of methods) {
            routes.push({
              routerVar: receiver,
              route: {
                framework: fw,
                method,
                path: fullPath,
                normalizedPath: normalizeRoutePath(fullPath),
                file: file.path,
                line,
                authGuards: [...sig.authGuards],
                roleGuards: [...sig.roleGuards],
                explicitPublic,
                tenantParams: extractTenantParamsFromPathAndBody(fullPath, objRaw),
                referencesActorScope: sig.referencesActorScope,
                performsDataMutationOrRead: sig.performsDataMutationOrRead,
                caseInsensitiveRouting:
                  fw === 'express' ? !caseSensitiveExplicitTrue : caseSensitiveExplicitFalse,
              },
            });
          }
        }
        continue;
      }

      // Case B: Hono `app.route('/api/admin', adminApp)`
      if (args.length === 2) {
        const prefix = unquoteStringLiteral(args[0]?.raw ?? '');
        const subIdent = (args[1]?.blanked ?? '').trim();
        if (prefix !== null && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(subIdent)) {
          const imp = imports.get(subIdent);
          if (imp !== undefined) {
            mounts.push({
              parentFile: file.path,
              parentVar: receiver,
              prefix,
              targetFile: imp.targetFile,
              targetVar: imp.importedName === 'default' ? null : imp.importedName,
              line,
              signals: {
                authGuards: [],
                roleGuards: [],
                explicitPublic: false,
                referencesActorScope: false,
                performsDataMutationOrRead: false,
              },
            });
          } else if (routerFrameworks.has(subIdent) || routerBasePaths.has(subIdent)) {
            mounts.push({
              parentFile: file.path,
              parentVar: receiver,
              prefix,
              targetFile: file.path,
              targetVar: subIdent,
              line,
              signals: {
                authGuards: [],
                roleGuards: [],
                explicitPublic: false,
                referencesActorScope: false,
                performsDataMutationOrRead: false,
              },
            });
          }
        }
        continue;
      }

      // Case C: Express `router.route('/users').get(mw, fn).post(mw, fn)`
      if (args.length === 1) {
        const chainPath = unquoteStringLiteral(args[0]?.raw ?? '');
        if (chainPath !== null) {
          let cursor = closeParen + 1;
          while (cursor < blanked.length) {
            while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
            if (blanked[cursor] !== '.') break;
            cursor += 1;
            const mMatch = /^([a-zA-Z]+)\s*\(/.exec(blanked.slice(cursor, cursor + 24));
            if (mMatch?.[1] === undefined) break;
            const chainMethod = mMatch[1].toLowerCase();
            if (!HTTP_METHOD_NAMES.has(chainMethod)) break;
            const cOpen = blanked.indexOf('(', cursor);
            const cClose = findMatchingDelim(blanked, cOpen, '(', ')');
            if (cClose < 0) break;
            const cLine = lineAtOffset(lineStarts, cursor);
            const cArgs = splitTopLevelArgs(raw, blanked, cOpen + 1, cClose);
            if (cArgs.length >= 1) {
              const built = buildJsRouteFromArgs(
                receiver,
                chainMethod.toUpperCase() as HttpMethod,
                chainPath,
                cArgs,
                cLine,
                file.path,
                lines,
                localFns,
                routerBasePaths,
                routerFrameworks,
                detectedFramework,
                caseSensitiveExplicitTrue,
                caseSensitiveExplicitFalse
              );
              if (built !== null) routes.push({ routerVar: receiver, route: built });
            }
            cursor = cClose + 1;
          }
        }
        continue;
      }
    }

    // 3. Fastify `.addHook('onRequest' | 'preHandler', fn)`
    if (lowerMethod === 'addhook' && args.length >= 2) {
      const hookName = unquoteStringLiteral(args[0]?.raw ?? '');
      if (hookName === 'onRequest' || hookName === 'preHandler' || hookName === 'preValidation') {
        const sig: GuardSignals = {
          authGuards: [],
          roleGuards: [],
          explicitPublic: false,
          referencesActorScope: false,
          performsDataMutationOrRead: false,
        };
        for (const arg of args.slice(1)) {
          mergeGuardSignals(sig, analyzeMiddlewareExpr(arg.raw, arg.blanked));
          const ident = arg.blanked.trim();
          const fn = localFns.get(ident);
          if (fn !== undefined) {
            mergeGuardSignals(sig, analyzeHandlerBody(fn.rawBody, fn.blankedBody));
          }
        }
        if (sig.authGuards.length > 0 || sig.roleGuards.length > 0 || sig.referencesActorScope) {
          middlewares.push({
            routerVar: receiver,
            line: 0, // Fastify hooks apply to the entire encapsulated plugin scope.
            pathPrefix: null,
            signals: sig,
          });
        }
      }
      continue;
    }

    // 4. Fastify `.register(plugin, { prefix: '/api/admin' })`
    if (lowerMethod === 'register' && args.length >= 1) {
      const pluginIdent = (args[0]?.blanked ?? '').trim();
      const optsRaw = args[1]?.raw ?? '';
      const prefixMatch = /\bprefix\s*:\s*(['"`][^'"`\n]{1,120}['"`])/.exec(optsRaw);
      const prefix = prefixMatch?.[1] !== undefined ? unquoteStringLiteral(prefixMatch[1]) : '';
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(pluginIdent)) {
        const imp = imports.get(pluginIdent);
        if (imp !== undefined) {
          mounts.push({
            parentFile: file.path,
            parentVar: receiver,
            prefix: prefix ?? '',
            targetFile: imp.targetFile,
            targetVar: null,
            line,
            signals: {
              authGuards: [],
              roleGuards: [],
              explicitPublic: false,
              referencesActorScope: false,
              performsDataMutationOrRead: false,
            },
          });
        }
      }
      continue;
    }

    // 5. Standard HTTP route registration: `router.get('/path', ...mw, handler)`
    if (HTTP_METHOD_NAMES.has(lowerMethod) && args.length >= 2) {
      const routePath = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
      if (routePath === null) continue;
      if (routePath !== '' && !routePath.startsWith('/')) continue;
      // Reject obvious HTTP client calls where 2nd arg is a plain options/body object (not Fastify options+handler).
      const lastArg = args[args.length - 1];
      if (lastArg === undefined) continue;
      if (args.length === 2 && lastArg.blanked.startsWith('{')) continue;

      const built = buildJsRouteFromArgs(
        receiver,
        lowerMethod.toUpperCase() as HttpMethod,
        routePath,
        args.slice(1),
        line,
        file.path,
        lines,
        localFns,
        routerBasePaths,
        routerFrameworks,
        detectedFramework,
        caseSensitiveExplicitTrue,
        caseSensitiveExplicitFalse,
        imports,
        fileMap
      );
      if (built !== null) {
        routes.push({ routerVar: receiver, route: built });
      }
    }
  }

  // Apply intra-file router middlewares to routes defined on the same router variable.
  for (const pending of routes) {
    for (const mw of middlewares) {
      if (mw.routerVar !== pending.routerVar) continue;
      if (mw.line > 0 && mw.line > pending.route.line) continue;
      if (
        mw.pathPrefix !== null &&
        !pathMatchesMiddlewarePrefix(pending.route.path, mw.pathPrefix)
      ) {
        continue;
      }
      for (const g of mw.signals.authGuards) addUnique(pending.route.authGuards, g);
      for (const g of mw.signals.roleGuards) addUnique(pending.route.roleGuards, g);
      if (mw.signals.referencesActorScope) pending.route.referencesActorScope = true;
    }
  }

  return {
    file: file.path,
    framework: detectedFramework,
    defaultExportVar,
    exportedVars,
    routes,
    middlewares,
    mounts,
  };
}

function buildJsRouteFromArgs(
  receiver: string,
  method: HttpMethod,
  routePath: string,
  handlerAndMwArgs: readonly ArgSpan[],
  line: number,
  filePath: string,
  lines: readonly string[],
  localFns: ReadonlyMap<string, LocalFnInfo>,
  routerBasePaths: ReadonlyMap<string, string>,
  routerFrameworks: ReadonlyMap<string, 'hono' | 'express' | 'fastify'>,
  detectedFramework: 'hono' | 'express' | 'fastify' | null,
  caseSensitiveExplicitTrue: boolean,
  caseSensitiveExplicitFalse: boolean,
  imports?: ReadonlyMap<string, JsImportBinding>,
  fileMap?: ReadonlyMap<string, SourceFile>
): ExtractedRoute | null {
  if (handlerAndMwArgs.length === 0) return null;
  const handlerArg = handlerAndMwArgs[handlerAndMwArgs.length - 1];
  if (handlerArg === undefined) return null;
  const mwArgs = handlerAndMwArgs.slice(0, -1);

  const signals: GuardSignals = {
    authGuards: [],
    roleGuards: [],
    explicitPublic: false,
    referencesActorScope: false,
    performsDataMutationOrRead: false,
  };

  for (const mw of mwArgs) {
    // Fastify route options object: `{ preHandler: [...], onRequest: [...] }`
    if (mw.blanked.startsWith('{')) {
      mergeGuardSignals(signals, analyzeMiddlewareExpr(mw.raw, mw.blanked));
      // Also resolve local function names referenced inside preHandler / onRequest
      for (const idMatch of mw.blanked.matchAll(/\b([A-Za-z_$][A-Za-z0-9_$]*)\b/g)) {
        const fn = localFns.get(idMatch[1] ?? '');
        if (fn !== undefined) {
          mergeGuardSignals(signals, analyzeHandlerBody(fn.rawBody, fn.blankedBody));
        }
      }
      continue;
    }
    mergeGuardSignals(signals, analyzeMiddlewareExpr(mw.raw, mw.blanked));
    const mwIdent = mw.blanked.trim();
    const mwFn = localFns.get(mwIdent);
    if (mwFn !== undefined) {
      mergeGuardSignals(signals, analyzeHandlerBody(mwFn.rawBody, mwFn.blankedBody));
    }
  }

  // Analyze final handler argument (inline callback, wrapper call, or named function).
  let handlerRaw = handlerArg.raw;
  let handlerBlanked = handlerArg.blanked;
  let handlerName: string | undefined;

  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(handlerBlanked.trim())) {
    handlerName = handlerBlanked.trim();
    const resolved = localFns.get(handlerName);
    if (resolved !== undefined) {
      handlerRaw = resolved.rawBody;
      handlerBlanked = resolved.blankedBody;
    }
  } else {
    // Check wrapper HOF like `withAuth(async (req, res) => ...)`
    mergeGuardSignals(signals, analyzeMiddlewareExpr(handlerRaw, handlerBlanked));
  }

  mergeGuardSignals(signals, analyzeHandlerBody(handlerRaw, handlerBlanked));
  enrichSignalsWithLocalHelpers(
    handlerRaw,
    handlerBlanked,
    localFns,
    signals,
    handlerName,
    imports,
    fileMap
  );

  const basePrefix = routerBasePaths.get(receiver) ?? '';
  const fullPath = joinRoutePaths(basePrefix, routePath);
  const fw = routerFrameworks.get(receiver) ?? detectedFramework ?? 'express';
  const explicitPublic =
    signals.explicitPublic || hasPublicAnnotationNearLine(lines, line, 'js', false);

  return {
    framework: fw,
    method,
    path: fullPath,
    normalizedPath: normalizeRoutePath(fullPath),
    file: filePath,
    line,
    authGuards: [...signals.authGuards],
    roleGuards: [...signals.roleGuards],
    explicitPublic,
    tenantParams: extractTenantParamsFromPathAndBody(fullPath, handlerRaw),
    referencesActorScope: signals.referencesActorScope,
    performsDataMutationOrRead: signals.performsDataMutationOrRead,
    caseInsensitiveRouting:
      fw === 'express' ? !caseSensitiveExplicitTrue : caseSensitiveExplicitFalse,
    ...(handlerName === undefined ? {} : { handlerName }),
  };
}

/** Propagates cross-file and intra-file router mounts (`app.use`, `app.route`, `fastify.register`). */
function resolveJsMounts(extractions: Map<string, JsFileExtraction>): ExtractedRoute[] {
  const allMounts: SubRouterMount[] = [];
  for (const ext of extractions.values()) {
    allMounts.push(...ext.mounts);
  }

  // Up to 4 hops to support nested mounts (app -> apiRouter -> adminRouter) without cycles.
  const applied = new Set<string>();
  for (let pass = 0; pass < 4; pass += 1) {
    let changed = false;
    for (const mount of allMounts) {
      const mountKey = `${mount.parentFile}:${mount.line}->${mount.targetFile}:${mount.targetVar ?? '*'}`;
      if (applied.has(mountKey)) continue;
      const target = extractions.get(mount.targetFile);
      const parent = extractions.get(mount.parentFile);
      if (target === undefined || parent === undefined) continue;

      const resolvedVar =
        mount.targetVar === null
          ? target.defaultExportVar
          : (target.exportedVars.get(mount.targetVar) ?? mount.targetVar);

      // Collect parent scoped middlewares that cover this mount's prefix.
      const parentMws = parent.middlewares.filter(
        (mw) =>
          mw.routerVar === mount.parentVar &&
          (mw.line === 0 || mw.line <= mount.line) &&
          (mw.pathPrefix === null || pathMatchesMiddlewarePrefix(mount.prefix, mw.pathPrefix))
      );

      for (const pending of target.routes) {
        if (resolvedVar !== null && pending.routerVar !== resolvedVar) continue;
        if (mount.prefix !== '' && mount.prefix !== '/') {
          pending.route.path = joinRoutePaths(mount.prefix, pending.route.path);
          pending.route.normalizedPath = normalizeRoutePath(pending.route.path);
        }
        for (const g of mount.signals.authGuards) addUnique(pending.route.authGuards, g);
        for (const g of mount.signals.roleGuards) addUnique(pending.route.roleGuards, g);
        if (mount.signals.referencesActorScope) pending.route.referencesActorScope = true;

        for (const pmw of parentMws) {
          for (const g of pmw.signals.authGuards) addUnique(pending.route.authGuards, g);
          for (const g of pmw.signals.roleGuards) addUnique(pending.route.roleGuards, g);
          if (pmw.signals.referencesActorScope) pending.route.referencesActorScope = true;
        }
        if (parent.framework !== null && target.framework === null) {
          pending.route.framework = parent.framework;
        }
        changed = true;
      }
      applied.add(mountKey);
    }
    if (!changed) break;
  }

  // Final pass: apply parent path-scoped `.use('/api/admin/*', mw)` middlewares to routes mounted
  // into that path even if mounted via a different file.
  const out: ExtractedRoute[] = [];
  for (const ext of extractions.values()) {
    for (const pending of ext.routes) {
      out.push(pending.route);
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// Next.js App Router, Pages API & middleware.ts
// ---------------------------------------------------------------------------

interface NextMiddlewareInfo {
  rootPrefix: string; // e.g. '' or 'apps/web'
  authGuards: string[];
  roleGuards: string[];
  matchers: string[];
  excludedPrefixes: string[];
}

function nextWorkspaceRoot(filePath: string): string {
  const m = /^(.*?)(?:^|\/)(?:src\/)?(?:app|pages|middleware\.[jt]s|proxy\.[jt]s)/.exec(filePath);
  return (m?.[1] ?? '').replace(/\/$/, '');
}

function parseNextMiddleware(files: readonly SourceFile[]): NextMiddlewareInfo[] {
  const infos: NextMiddlewareInfo[] = [];
  const mwRe = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[jt]s$/;

  for (const file of files) {
    if (!mwRe.test(file.path)) continue;
    const blanked = blankJsCode(file.content);
    const sig = analyzeHandlerBody(file.content, blanked);
    const redirectsToLogin =
      /\bredirect\b/i.test(blanked) && /['"`]\/(?:login|signin|sign-in|auth)\b/i.test(file.content);
    if (redirectsToLogin && sig.authGuards.length === 0) {
      addUnique(sig.authGuards, 'next-middleware-auth');
    }
    if (sig.authGuards.length === 0 && sig.roleGuards.length === 0) continue;

    // Extract `export const config = { matcher: ... }`
    const matchers: string[] = [];
    const matcherKeyIdx = blanked.search(/\bmatcher\s*:/);
    if (matcherKeyIdx >= 0) {
      const colonIdx = blanked.indexOf(':', matcherKeyIdx);
      const after = file.content.slice(colonIdx + 1, colonIdx + 2000);
      const trimmed = after.trimStart();
      if (trimmed.startsWith('[')) {
        const openBracket = blanked.indexOf('[', colonIdx);
        const closeBracket = findMatchingDelim(blanked, openBracket, '[', ']');
        if (closeBracket > openBracket) {
          const inner = file.content.slice(openBracket + 1, closeBracket);
          for (const sm of inner.matchAll(/['"]([^'"\n]{1,200})['"]/g)) {
            if (sm[1] !== undefined && sm[1].startsWith('/')) matchers.push(sm[1]);
          }
        }
      } else {
        const single = /^['"]([^'"\n]{1,200})['"]/.exec(trimmed);
        if (single?.[1] !== undefined) matchers.push(single[1]);
      }
    } else {
      // No matcher => Next.js middleware runs on all paths.
      matchers.push('/:path*');
    }

    // Extract explicit early bypass prefixes (`if (pathname.startsWith('/api/public')) return NextResponse.next()`)
    const excludedPrefixes: string[] = [];
    const bypassRe =
      /pathname\.startsWith\(\s*['"](\/[^'"\n]{1,120})['"]\s*\)[^\n{]{0,80}(?:\{\s*)?return\s+NextResponse\.next\(/g;
    for (const bm of file.content.matchAll(bypassRe)) {
      if (bm[1] !== undefined) excludedPrefixes.push(bm[1]);
    }

    infos.push({
      rootPrefix: nextWorkspaceRoot(file.path),
      authGuards: sig.authGuards.map((g) => `middleware:${g}`),
      roleGuards: sig.roleGuards.map((g) => `middleware:${g}`),
      matchers,
      excludedPrefixes,
    });
  }
  return infos;
}

/** Deterministic, zero-ReDoS matcher evaluator for Next.js `config.matcher` patterns. */
function nextMatcherCoversPath(pattern: string, routePath: string): boolean {
  const normRoute = normalizeRoutePath(routePath);
  // Handle negative lookahead exclusions like `/api/((?!public|health).*)`
  const negIdx = pattern.indexOf('(?!');
  if (negIdx >= 0) {
    const prefix = pattern.slice(0, negIdx).replace(/\($/, '');
    if (prefix !== '' && !normRoute.startsWith(normalizeRoutePath(prefix))) return false;
    const closeParen = pattern.indexOf(')', negIdx + 3);
    if (closeParen > negIdx + 3) {
      const excludedWords = pattern
        .slice(negIdx + 3, closeParen)
        .split('|')
        .map((w) => w.trim().replace(/^\/+/, ''))
        .filter((w) => w !== '');
      const remainder = normRoute.slice(normalizeRoutePath(prefix).length).replace(/^\/+/, '');
      for (const word of excludedWords) {
        if (remainder === word || remainder.startsWith(`${word}/`)) return false;
      }
    }
    return true;
  }

  // Strip wildcard tail `:path*`, `:slug*`, `(.*)`, `*`
  if (pattern === '/:path*' || pattern === '/(.*)' || pattern === '/*' || pattern === '/') {
    return true;
  }
  const wildcardTail = /\/(?::[A-Za-z0-9_]+\*|\(\.\*\)|\*)$/;
  if (wildcardTail.test(pattern)) {
    const base = normalizeRoutePath(pattern.replace(wildcardTail, ''));
    return normRoute === base || normRoute.startsWith(`${base}/`);
  }
  return normalizeRoutePath(pattern) === normRoute;
}

function nextRoutePathFromAppFile(filePath: string): string | null {
  const m = /(?:^|\/)(?:src\/)?app\/(.*)\/route\.[jt]sx?$/.exec(filePath);
  if (m?.[1] === undefined) return null;
  const rawSegments = m[1].split('/').filter((s) => s !== '');
  // Strip Next.js route groups `(group)` and parallel routes `@slot`.
  const urlSegments = rawSegments.filter(
    (seg) => !(seg.startsWith('(') && seg.endsWith(')')) && !seg.startsWith('@')
  );
  const converted = urlSegments.map((seg) => {
    if (seg.startsWith('[[...') && seg.endsWith(']]')) return `:${seg.slice(5, -2)}`;
    if (seg.startsWith('[...') && seg.endsWith(']')) return `:${seg.slice(4, -1)}`;
    if (seg.startsWith('[') && seg.endsWith(']')) return `:${seg.slice(1, -1)}`;
    return seg;
  });
  return `/${converted.join('/')}`;
}

function nextRoutePathFromPagesFile(filePath: string): string | null {
  const m = /(?:^|\/)(?:src\/)?pages\/(api\/.+)\.[jt]sx?$/.exec(filePath);
  if (m?.[1] === undefined) return null;
  const segments = m[1]
    .split('/')
    .filter((s) => s !== '')
    .map((seg) => {
      if (seg.startsWith('[...') && seg.endsWith(']')) return `:${seg.slice(4, -1)}`;
      if (seg.startsWith('[') && seg.endsWith(']')) return `:${seg.slice(1, -1)}`;
      return seg;
    });
  if (segments[segments.length - 1] === 'index') segments.pop();
  return `/${segments.join('/')}`;
}

function extractNextJsRoutes(
  files: readonly SourceFile[],
  middlewares: readonly NextMiddlewareInfo[]
): ExtractedRoute[] {
  const routes: ExtractedRoute[] = [];
  const nextMethods = new Set<HttpMethod>([
    'GET',
    'POST',
    'PUT',
    'PATCH',
    'DELETE',
    'OPTIONS',
    'HEAD',
  ]);

  const applyMiddleware = (route: ExtractedRoute): void => {
    const wsRoot = nextWorkspaceRoot(route.file);
    for (const mw of middlewares) {
      if (mw.rootPrefix !== wsRoot) continue;
      if (mw.excludedPrefixes.some((ex) => pathMatchesMiddlewarePrefix(route.path, ex))) continue;
      if (mw.matchers.some((pat) => nextMatcherCoversPath(pat, route.path))) {
        for (const g of mw.authGuards) addUnique(route.authGuards, g);
        for (const g of mw.roleGuards) addUnique(route.roleGuards, g);
      }
    }
  };

  for (const file of files) {
    const appPath = nextRoutePathFromAppFile(file.path);
    if (appPath !== null) {
      const raw = file.content;
      const blanked = blankJsCode(raw);
      const lineStarts = buildLineIndex(raw);
      const lines = raw.split('\n');
      const localFns = collectJsFunctions(raw, blanked, lineStarts);
      const foundMethods = new Set<HttpMethod>();

      // Count total exported HTTP handlers in this route.ts so a file-top `@public` only
      // applies broadly when there is a single handler or an explicit `public-file` marker.
      const exportedMethodCount = [
        ...blanked.matchAll(
          /\bexport\s+(?:(?:async\s+)?function|(?:const|let))\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\b/g
        ),
      ].length;
      const fileTopPublicAllowed =
        exportedMethodCount <= 1 || /\bpanoptes-auth\s*:\s*public-(?:file|all)\b/i.test(raw);

      // 1. `export [async] function GET(...) { ... }`
      for (const m of blanked.matchAll(
        /\bexport\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s*\(/g
      )) {
        const method = m[1] as HttpMethod | undefined;
        if (method === undefined || m.index === undefined || !nextMethods.has(method)) continue;
        foundMethods.add(method);
        const line = lineAtOffset(lineStarts, m.index);
        const fnInfo = localFns.get(method);
        const bodyRaw = fnInfo?.rawBody ?? '';
        const bodyBlanked = fnInfo?.blankedBody ?? '';
        const sig = analyzeHandlerBody(bodyRaw, bodyBlanked);
        enrichSignalsWithLocalHelpers(bodyRaw, bodyBlanked, localFns, sig, method);
        const explicitPublic =
          sig.explicitPublic ||
          hasPublicAnnotationNearLine(lines, line, 'js', fileTopPublicAllowed);
        const route: ExtractedRoute = {
          framework: 'nextjs-app',
          method,
          path: appPath,
          normalizedPath: normalizeRoutePath(appPath),
          file: file.path,
          line,
          authGuards: [...sig.authGuards],
          roleGuards: [...sig.roleGuards],
          explicitPublic,
          tenantParams: extractTenantParamsFromPathAndBody(appPath, bodyRaw),
          referencesActorScope: sig.referencesActorScope,
          performsDataMutationOrRead: sig.performsDataMutationOrRead,
          caseInsensitiveRouting: false,
          handlerName: method,
        };
        applyMiddleware(route);
        routes.push(route);
      }

      // 2. `export const GET = withAuth(async (req) => ...)` or `export const POST = async ...`
      for (const m of blanked.matchAll(
        /\bexport\s+(?:const|let)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s*(?::[^=\n]{1,80})?=/g
      )) {
        const method = m[1] as HttpMethod | undefined;
        if (method === undefined || m.index === undefined || foundMethods.has(method)) continue;
        foundMethods.add(method);
        const line = lineAtOffset(lineStarts, m.index);
        const eqIdx = blanked.indexOf('=', m.index);
        // Grab up to matching closing paren/brace or 4000 chars for HOF wrappers.
        let endIdx = Math.min(blanked.length, eqIdx + 4000);
        const nextExport = blanked.indexOf('\nexport ', eqIdx + 1);
        if (nextExport > eqIdx && nextExport < endIdx) endIdx = nextExport;
        const exprRaw = raw.slice(eqIdx + 1, endIdx);
        const exprBlanked = blanked.slice(eqIdx + 1, endIdx);
        const sig = analyzeMiddlewareExpr(exprRaw, exprBlanked);
        mergeGuardSignals(sig, analyzeHandlerBody(exprRaw, exprBlanked));
        enrichSignalsWithLocalHelpers(exprRaw, exprBlanked, localFns, sig, method);
        const explicitPublic =
          sig.explicitPublic ||
          hasPublicAnnotationNearLine(lines, line, 'js', fileTopPublicAllowed);
        const route: ExtractedRoute = {
          framework: 'nextjs-app',
          method,
          path: appPath,
          normalizedPath: normalizeRoutePath(appPath),
          file: file.path,
          line,
          authGuards: [...sig.authGuards],
          roleGuards: [...sig.roleGuards],
          explicitPublic,
          tenantParams: extractTenantParamsFromPathAndBody(appPath, exprRaw),
          referencesActorScope: sig.referencesActorScope,
          performsDataMutationOrRead: sig.performsDataMutationOrRead,
          caseInsensitiveRouting: false,
          handlerName: method,
        };
        applyMiddleware(route);
        routes.push(route);
      }

      // 3. `export { myGet as GET, myPost as POST }`
      for (const m of blanked.matchAll(/\bexport\s*\{([^}\n]{1,200})\}/g)) {
        if (m.index === undefined) continue;
        const line = lineAtOffset(lineStarts, m.index);
        for (const piece of (m[1] ?? '').split(',')) {
          const parts = piece.trim().split(/\s+as\s+/);
          const local = (parts[0] ?? '').trim();
          const exported = (parts[1] ?? local).trim() as HttpMethod;
          if (!nextMethods.has(exported) || foundMethods.has(exported)) continue;
          foundMethods.add(exported);
          const fnInfo = localFns.get(local);
          const bodyRaw = fnInfo?.rawBody ?? '';
          const bodyBlanked = fnInfo?.blankedBody ?? '';
          const sig = analyzeHandlerBody(bodyRaw, bodyBlanked);
          enrichSignalsWithLocalHelpers(bodyRaw, bodyBlanked, localFns, sig, local);
          const explicitPublic =
            sig.explicitPublic ||
            hasPublicAnnotationNearLine(lines, fnInfo?.line ?? line, 'js', fileTopPublicAllowed);
          const route: ExtractedRoute = {
            framework: 'nextjs-app',
            method: exported,
            path: appPath,
            normalizedPath: normalizeRoutePath(appPath),
            file: file.path,
            line: fnInfo?.line ?? line,
            authGuards: [...sig.authGuards],
            roleGuards: [...sig.roleGuards],
            explicitPublic,
            tenantParams: extractTenantParamsFromPathAndBody(appPath, bodyRaw),
            referencesActorScope: sig.referencesActorScope,
            performsDataMutationOrRead: sig.performsDataMutationOrRead,
            caseInsensitiveRouting: false,
            handlerName: local,
          };
          applyMiddleware(route);
          routes.push(route);
        }
      }
      continue;
    }

    const pagesPath = nextRoutePathFromPagesFile(file.path);
    if (pagesPath !== null) {
      const raw = file.content;
      const blanked = blankJsCode(raw);
      const lineStarts = buildLineIndex(raw);
      const lines = raw.split('\n');
      const localFns = collectJsFunctions(raw, blanked, lineStarts);
      const defIdx = blanked.search(/\bexport\s+default\b/);
      if (defIdx < 0) continue;
      const line = lineAtOffset(lineStarts, defIdx);
      const sig = analyzeMiddlewareExpr(raw.slice(defIdx), blanked.slice(defIdx));
      mergeGuardSignals(sig, analyzeHandlerBody(raw, blanked));
      enrichSignalsWithLocalHelpers(raw, blanked, localFns, sig);
      const explicitPublic =
        sig.explicitPublic || hasPublicAnnotationNearLine(lines, line, 'js', true);
      const route: ExtractedRoute = {
        framework: 'nextjs-pages',
        method: 'ANY',
        path: pagesPath,
        normalizedPath: normalizeRoutePath(pagesPath),
        file: file.path,
        line,
        authGuards: [...sig.authGuards],
        roleGuards: [...sig.roleGuards],
        explicitPublic,
        tenantParams: extractTenantParamsFromPathAndBody(pagesPath, raw),
        referencesActorScope: sig.referencesActorScope,
        performsDataMutationOrRead: sig.performsDataMutationOrRead,
        caseInsensitiveRouting: false,
      };
      applyMiddleware(route);
      routes.push(route);
    }
  }

  return routes;
}

// ---------------------------------------------------------------------------
// FastAPI & Flask (Python) Extractor
// ---------------------------------------------------------------------------

function stripPythonComment(line: string): string {
  let quote: string | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (quote !== null) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === "'" || ch === '"') {
      quote = ch;
    } else if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function indentOf(line: string): number {
  let count = 0;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === ' ') count += 1;
    else if (ch === '\t') count += 4;
    else break;
  }
  return count;
}

interface PyRouterMeta {
  framework: 'fastapi' | 'flask';
  prefix: string;
  signals: GuardSignals;
}

interface PyMount {
  parentFile: string;
  targetFile: string;
  targetVar: string;
  prefix: string;
  signals: GuardSignals;
}

interface PyFileExtraction {
  file: string;
  routers: Map<string, PyRouterMeta>;
  routes: { routerVar: string; route: ExtractedRoute }[];
  mounts: PyMount[];
}

function resolvePythonImport(
  fromFile: string,
  modulePath: string,
  fileMap: ReadonlyMap<string, SourceFile>
): string | undefined {
  const dirParts = fromFile.split('/').slice(0, -1);
  if (modulePath.startsWith('.')) {
    let dots = 0;
    while (dots < modulePath.length && modulePath[dots] === '.') dots += 1;
    const up = Math.max(0, dots - 1);
    const base = dirParts.slice(0, Math.max(0, dirParts.length - up));
    const tail = modulePath
      .slice(dots)
      .split('.')
      .filter((s) => s !== '');
    const joined = [...base, ...tail].join('/');
    if (fileMap.has(`${joined}.py`)) return `${joined}.py`;
    if (fileMap.has(`${joined}/__init__.py`)) return `${joined}/__init__.py`;
    return undefined;
  }
  const modSlash = modulePath.replaceAll('.', '/');
  for (const candidate of [`${modSlash}.py`, `${modSlash}/__init__.py`]) {
    if (fileMap.has(candidate)) return candidate;
  }
  // Try relative to repo sub-roots like `src/` or `app/`
  for (const existing of fileMap.keys()) {
    if (existing.endsWith(`/${modSlash}.py`) || existing.endsWith(`/${modSlash}/__init__.py`)) {
      return existing;
    }
  }
  return undefined;
}

function analyzePythonDeps(text: string): GuardSignals {
  const sig: GuardSignals = {
    authGuards: [],
    roleGuards: [],
    explicitPublic: PUBLIC_DECORATOR_RE.test(text),
    referencesActorScope: ACTOR_SCOPE_GUARD_PATTERNS.some((re) => re.test(text)),
    performsDataMutationOrRead: false,
  };
  for (const m of text.matchAll(/\b(?:Depends|Security)\s*\(\s*([A-Za-z_][A-Za-z0-9_.]*)/g)) {
    const dep = m[1] ?? '';
    if (dep === '') continue;
    const depSig = analyzeMiddlewareExpr(dep, dep);
    mergeGuardSignals(sig, depSig);
    if (/\bSecurity\s*\(/.test(m[0])) {
      addUnique(sig.authGuards, dep);
      if (/scopes\s*=\s*\[[^\]]+/.test(text)) {
        addUnique(sig.roleGuards, `Security(${dep})`);
      }
    }
  }
  mergeGuardSignals(sig, analyzeMiddlewareExpr(text, text));
  return sig;
}

function extractPythonFileRaw(
  file: SourceFile,
  fileMap: ReadonlyMap<string, SourceFile>
): PyFileExtraction {
  const lines = file.content.split('\n');
  const codeLines = lines.map(stripPythonComment);
  const codeText = codeLines.join('\n');

  const routers = new Map<string, PyRouterMeta>();
  const mounts: PyMount[] = [];
  const routes: { routerVar: string; route: ExtractedRoute }[] = [];

  const hasFastApi = /\b(?:FastAPI|APIRouter)\b/.test(codeText);
  const hasFlask = /\b(?:Flask|Blueprint)\b/.test(codeText);
  if (
    !hasFastApi &&
    !hasFlask &&
    !/@[A-Za-z_][A-Za-z0-9_]*\.(?:get|post|put|patch|delete|route)\s*\(/.test(codeText)
  ) {
    return { file: file.path, routers, routes, mounts };
  }

  // Parse Python imports: `from .routers.admin import router as admin_router`
  const pyImports = new Map<string, { targetFile: string; origName: string }>();
  for (const cl of codeLines) {
    const fromRe = /^\s*from\s+(\.{0,3}[A-Za-z0-9_.]*)\s+import\s+(.+)$/.exec(cl);
    if (fromRe?.[1] !== undefined && fromRe[2] !== undefined) {
      const targetFile = resolvePythonImport(file.path, fromRe[1], fileMap);
      if (targetFile === undefined) continue;
      for (const item of fromRe[2].split(',')) {
        const parts = item.trim().split(/\s+as\s+/);
        const orig = (parts[0] ?? '').trim();
        const local = (parts[1] ?? orig).trim();
        if (/^[A-Za-z_][A-Za-z0-9_]*$/.test(local)) {
          pyImports.set(local, { targetFile, origName: orig });
        }
      }
    }
  }

  // Collect multi-line balanced call helper starting at line index.
  const readBalancedBlock = (startIdx: number): { text: string; endIdx: number } => {
    let acc = '';
    let depth = 0;
    let i = startIdx;
    const limit = Math.min(codeLines.length, startIdx + 30);
    while (i < limit) {
      const cl = codeLines[i] ?? '';
      acc += (i > startIdx ? '\n' : '') + cl;
      for (let k = 0; k < cl.length; k += 1) {
        const ch = cl[k];
        if (ch === '(' || ch === '[' || ch === '{') {
          depth += 1;
        } else if (ch === ')' || ch === ']' || ch === '}') {
          depth = Math.max(0, depth - 1);
        }
      }
      if (depth === 0) break;
      i += 1;
    }
    return { text: acc, endIdx: i };
  };

  // Detect FastAPI(), APIRouter(...), Flask(...), Blueprint(...)
  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = codeLines[i] ?? '';
    const initMatch =
      /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(FastAPI|APIRouter|Flask|Blueprint)\s*\(/.exec(cl);
    if (initMatch?.[1] !== undefined && initMatch[2] !== undefined) {
      const varName = initMatch[1];
      const ctor = initMatch[2];
      const block = readBalancedBlock(i).text;
      const fw: 'fastapi' | 'flask' =
        ctor === 'FastAPI' || ctor === 'APIRouter' ? 'fastapi' : 'flask';
      const prefixMatch = /\b(?:prefix|url_prefix)\s*=\s*['"]([^'"\n]{1,150})['"]/.exec(block);
      const prefix = prefixMatch?.[1] ?? '';
      const sig = analyzePythonDeps(block);
      routers.set(varName, { framework: fw, prefix, signals: sig });
    }

    // Detect `app.include_router(admin_router, prefix=..., dependencies=[...])` or `app.register_blueprint(bp, url_prefix=...)`
    const mountMatch =
      /\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(include_router|register_blueprint)\s*\(/.exec(cl);
    if (mountMatch?.[1] !== undefined) {
      const block = readBalancedBlock(i).text;
      const openIdx = block.indexOf('(');
      const closeIdx = block.lastIndexOf(')');
      if (openIdx >= 0 && closeIdx > openIdx) {
        const inner = block.slice(openIdx + 1, closeIdx);
        const firstArgMatch = /^\s*([A-Za-z_][A-Za-z0-9_.]*)/.exec(inner);
        const targetExpr = firstArgMatch?.[1] ?? '';
        const prefixMatch = /\b(?:prefix|url_prefix)\s*=\s*['"]([^'"\n]{1,150})['"]/.exec(inner);
        const prefix = prefixMatch?.[1] ?? '';
        const sig = analyzePythonDeps(inner);
        const imp = pyImports.get(targetExpr);
        if (imp !== undefined) {
          mounts.push({
            parentFile: file.path,
            targetFile: imp.targetFile,
            targetVar: imp.origName,
            prefix,
            signals: sig,
          });
        } else if (routers.has(targetExpr)) {
          mounts.push({
            parentFile: file.path,
            targetFile: file.path,
            targetVar: targetExpr,
            prefix,
            signals: sig,
          });
        }
      }
    }
  }

  // First pass: collect Flask `@bp.before_request` hooks
  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = (codeLines[i] ?? '').trim();
    const beforeMatch = /^@([A-Za-z_][A-Za-z0-9_]*)\.before_request\b/.exec(cl);
    if (beforeMatch?.[1] !== undefined) {
      const rVar = beforeMatch[1];
      let j = i + 1;
      while (j < codeLines.length && !(codeLines[j] ?? '').trimStart().startsWith('def ')) j += 1;
      if (j < codeLines.length) {
        const defIndent = indentOf(codeLines[j] ?? '');
        const bodyLines: string[] = [];
        for (let k = j + 1; k < codeLines.length; k += 1) {
          const line = codeLines[k] ?? '';
          if (line.trim() === '') continue;
          if (indentOf(line) <= defIndent) break;
          bodyLines.push(line);
        }
        const body = bodyLines.join('\n');
        const sig = analyzeHandlerBody(body, body);
        const existing = routers.get(rVar) ?? {
          framework: 'flask' as const,
          prefix: '',
          signals: {
            authGuards: [],
            roleGuards: [],
            explicitPublic: false,
            referencesActorScope: false,
            performsDataMutationOrRead: false,
          },
        };
        mergeGuardSignals(existing.signals, sig);
        routers.set(rVar, existing);
      }
    }
  }

  // Second pass: extract decorated route functions
  let i = 0;
  while (i < codeLines.length && routes.length < MAX_ROUTES_PER_FILE) {
    const trimmed = (codeLines[i] ?? '').trim();
    if (!trimmed.startsWith('@')) {
      i += 1;
      continue;
    }

    // Gather contiguous decorator stack
    const decorators: { text: string; line: number }[] = [];
    let cursor = i;
    while (cursor < codeLines.length) {
      const curTrim = (codeLines[cursor] ?? '').trim();
      if (curTrim === '') {
        cursor += 1;
        continue;
      }
      if (!curTrim.startsWith('@')) break;
      const block = readBalancedBlock(cursor);
      decorators.push({ text: block.text.trim(), line: cursor + 1 });
      cursor = block.endIdx + 1;
    }

    // Expect `def` or `async def`
    const defLine = codeLines[cursor] ?? '';
    const defMatch = /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(defLine);
    if (defMatch?.[1] === undefined) {
      i = Math.max(i + 1, cursor);
      continue;
    }

    const fnName = defMatch[1];
    const defIndent = indentOf(defLine);
    const sigBlock = readBalancedBlock(cursor);
    const bodyStart = sigBlock.endIdx + 1;
    const rawBodyLines: string[] = [];
    const codeBodyLines: string[] = [];
    let endBody = bodyStart;
    while (endBody < codeLines.length) {
      const rawLine = lines[endBody] ?? '';
      const cLine = codeLines[endBody] ?? '';
      if (rawLine.trim() !== '' && indentOf(rawLine) <= defIndent) break;
      rawBodyLines.push(rawLine);
      codeBodyLines.push(cLine);
      endBody += 1;
    }

    // Collect non-route auth/role decorators on the same stack
    const decSignals: GuardSignals = {
      authGuards: [],
      roleGuards: [],
      explicitPublic: false,
      referencesActorScope: false,
      performsDataMutationOrRead: false,
    };
    const routeDecs: {
      routerVar: string;
      methods: HttpMethod[];
      path: string;
      line: number;
      decText: string;
    }[] = [];

    for (const dec of decorators) {
      const rMatch =
        /^@([A-Za-z_][A-Za-z0-9_]*)\.(get|post|put|patch|delete|options|head|route|api_route)\s*\(/.exec(
          dec.text
        );
      if (rMatch?.[1] !== undefined && rMatch[2] !== undefined) {
        const routerVar = rMatch[1];
        const verb = rMatch[2].toLowerCase();
        const pathMatch = /\(\s*['"]([^'"\n]{0,200})['"]/.exec(dec.text);
        const rawPath = pathMatch?.[1] ?? '';
        const methods: HttpMethod[] = [];
        if (verb === 'route' || verb === 'api_route') {
          const methodsMatch = /\bmethods\s*=\s*\[([^\]]{1,120})\]/.exec(dec.text);
          if (methodsMatch?.[1] !== undefined) {
            for (const mm of methodsMatch[1].matchAll(/['"]([A-Za-z]+)['"]/g)) {
              const up = (mm[1] ?? '').toUpperCase();
              if (HTTP_METHOD_NAMES.has(up.toLowerCase())) methods.push(up as HttpMethod);
            }
          }
          if (methods.length === 0) methods.push('GET');
        } else {
          methods.push(verb.toUpperCase() as HttpMethod);
        }
        routeDecs.push({ routerVar, methods, path: rawPath, line: dec.line, decText: dec.text });
      } else {
        mergeGuardSignals(decSignals, analyzePythonDeps(dec.text));
      }
    }

    if (routeDecs.length > 0) {
      const rawBody = rawBodyLines.join('\n');
      const codeBody = codeBodyLines.join('\n');
      const bodySignals = analyzeHandlerBody(rawBody, codeBody);
      const sigDeps = analyzePythonDeps(sigBlock.text);

      for (const rd of routeDecs) {
        const routerMeta = routers.get(rd.routerVar);
        const decDeps = analyzePythonDeps(rd.decText);
        const combined: GuardSignals = {
          authGuards: [],
          roleGuards: [],
          explicitPublic: false,
          referencesActorScope: false,
          performsDataMutationOrRead: false,
        };
        if (routerMeta !== undefined) mergeGuardSignals(combined, routerMeta.signals);
        mergeGuardSignals(combined, decSignals);
        mergeGuardSignals(combined, decDeps);
        mergeGuardSignals(combined, sigDeps);
        mergeGuardSignals(combined, bodySignals);

        const fullPath = joinRoutePaths(routerMeta?.prefix ?? '', rd.path);
        const fw: 'fastapi' | 'flask' = routerMeta?.framework ?? (hasFastApi ? 'fastapi' : 'flask');
        const explicitPublic =
          combined.explicitPublic ||
          hasPublicAnnotationNearLine(lines, rd.line, 'py', false) ||
          commentTextHasPublicMarker(rawBodyLines.slice(0, 3).join('\n'));

        for (const method of rd.methods) {
          routes.push({
            routerVar: rd.routerVar,
            route: {
              framework: fw,
              method,
              path: fullPath,
              normalizedPath: normalizeRoutePath(fullPath),
              file: file.path,
              line: rd.line,
              authGuards: [...combined.authGuards],
              roleGuards: [...combined.roleGuards],
              explicitPublic,
              tenantParams: extractTenantParamsFromPathAndBody(
                fullPath,
                `${sigBlock.text}\n${rawBody}`
              ),
              referencesActorScope: combined.referencesActorScope,
              performsDataMutationOrRead: combined.performsDataMutationOrRead,
              caseInsensitiveRouting: false,
              handlerName: fnName,
            },
          });
        }
      }
    }

    i = Math.max(i + 1, endBody);
  }

  return { file: file.path, routers, routes, mounts };
}

function resolvePythonMounts(extractions: Map<string, PyFileExtraction>): ExtractedRoute[] {
  const allMounts: PyMount[] = [];
  for (const ext of extractions.values()) allMounts.push(...ext.mounts);

  const applied = new Set<string>();
  for (const mount of allMounts) {
    const key = `${mount.parentFile}->${mount.targetFile}:${mount.targetVar}:${mount.prefix}`;
    if (applied.has(key)) continue;
    const target = extractions.get(mount.targetFile);
    if (target === undefined) continue;
    for (const pending of target.routes) {
      if (pending.routerVar !== mount.targetVar) continue;
      if (mount.prefix !== '' && mount.prefix !== '/') {
        pending.route.path = joinRoutePaths(mount.prefix, pending.route.path);
        pending.route.normalizedPath = normalizeRoutePath(pending.route.path);
      }
      for (const g of mount.signals.authGuards) addUnique(pending.route.authGuards, g);
      for (const g of mount.signals.roleGuards) addUnique(pending.route.roleGuards, g);
      if (mount.signals.referencesActorScope) pending.route.referencesActorScope = true;
    }
    applied.add(key);
  }

  const out: ExtractedRoute[] = [];
  for (const ext of extractions.values()) {
    for (const pending of ext.routes) out.push(pending.route);
  }
  return out;
}

// ---------------------------------------------------------------------------
// Supabase Edge Functions (`supabase/config.toml` + `supabase/functions/<name>/index.ts`)
// ---------------------------------------------------------------------------

interface SupabaseFunctionConfig {
  name: string;
  verifyJwt: boolean;
  entrypoint?: string;
  configLine: number;
}

/** Zero-dependency TOML parser focused on `[functions.<name>]` sections in supabase/config.toml. */
function parseSupabaseFunctionsToml(text: string): SupabaseFunctionConfig[] {
  const configs = new Map<string, SupabaseFunctionConfig>();
  const lines = text.split('\n');
  let currentFn: string | null = null;

  for (let i = 0; i < lines.length; i += 1) {
    const raw = (lines[i] ?? '').replace(/\r$/, '');
    const stripped = stripPythonComment(raw).trim();
    if (stripped === '') continue;

    if (stripped.startsWith('[') && stripped.endsWith(']')) {
      const header = stripped.slice(1, -1).trim();
      const fnMatch = /^functions\.(?:"([^"]+)"|'([^']+)'|([A-Za-z0-9_-]+))$/.exec(header);
      if (fnMatch !== null) {
        const name = fnMatch[1] ?? fnMatch[2] ?? fnMatch[3] ?? '';
        if (name !== '') {
          currentFn = name;
          if (!configs.has(name)) {
            configs.set(name, { name, verifyJwt: true, configLine: i + 1 });
          }
          continue;
        }
      }
      currentFn = null;
      continue;
    }

    if (currentFn === null) continue;
    const eqIdx = stripped.indexOf('=');
    if (eqIdx <= 0) continue;
    const key = stripped.slice(0, eqIdx).trim();
    const val = stripped.slice(eqIdx + 1).trim();
    const entry = configs.get(currentFn);
    if (entry === undefined) continue;

    if (key === 'verify_jwt') {
      if (val === 'false') entry.verifyJwt = false;
      else if (val === 'true') entry.verifyJwt = true;
    } else if (key === 'entrypoint') {
      const unquoted = unquoteStringLiteral(val);
      if (unquoted !== null) entry.entrypoint = unquoted;
    }
  }

  return [...configs.values()].sort((a, b) => a.name.localeCompare(b.name));
}

function extractSupabaseEdgeRoutes(
  files: readonly SourceFile[],
  fileMap: ReadonlyMap<string, SourceFile>,
  publicEdgeFunctions: ReadonlySet<string>
): ExtractedRoute[] {
  const routes: ExtractedRoute[] = [];

  // Identify every supabase root directory (`supabase` or `apps/foo/supabase`).
  const roots = new Set<string>();
  for (const file of files) {
    const cfgMatch = /^(.*(?:^|\/)supabase)\/config\.toml$/.exec(file.path);
    if (cfgMatch?.[1] !== undefined) roots.add(cfgMatch[1]);
    const fnMatch = /^(.*(?:^|\/)supabase)\/functions\/([^/_.][^/]*)\/index\.[jt]s$/.exec(
      file.path
    );
    if (fnMatch?.[1] !== undefined) roots.add(fnMatch[1]);
  }

  for (const root of [...roots].sort()) {
    const configFile = `${root}/config.toml`;
    const cfgSource = fileMap.get(configFile);
    const parsedConfigs =
      cfgSource !== undefined ? parseSupabaseFunctionsToml(cfgSource.content) : [];
    const cfgByName = new Map(parsedConfigs.map((c) => [c.name, c]));

    // Discover all function names from config.toml and functions/<name>/index.ts
    const names = new Set<string>(cfgByName.keys());
    const fnPrefix = `${root}/functions/`;
    for (const file of files) {
      if (!file.path.startsWith(fnPrefix)) continue;
      const rest = file.path.slice(fnPrefix.length);
      const slash = rest.indexOf('/');
      if (slash <= 0) continue;
      const name = rest.slice(0, slash);
      const tail = rest.slice(slash + 1);
      if (
        !name.startsWith('_') &&
        !name.startsWith('.') &&
        (tail === 'index.ts' || tail === 'index.js')
      ) {
        names.add(name);
      }
    }

    for (const name of [...names].sort()) {
      const cfg = cfgByName.get(name);
      const verifyJwt = cfg?.verifyJwt ?? true;
      let entryPath = `${root}/functions/${name}/index.ts`;
      if (cfg?.entrypoint !== undefined) {
        const resolved = resolveRelativeJsModule(
          configFile,
          cfg.entrypoint.startsWith('.') ? cfg.entrypoint : `./${cfg.entrypoint}`,
          fileMap
        );
        if (resolved !== undefined) entryPath = resolved;
      } else if (!fileMap.has(entryPath) && fileMap.has(`${root}/functions/${name}/index.js`)) {
        entryPath = `${root}/functions/${name}/index.js`;
      }

      const entryFile = fileMap.get(entryPath);
      if (entryFile === undefined) continue;

      const raw = entryFile.content;
      const blanked = blankJsCode(raw);
      const lines = raw.split('\n');
      const lineStarts = buildLineIndex(raw);
      const localFns = collectJsFunctions(raw, blanked, lineStarts);

      const signals = analyzeHandlerBody(raw, blanked);
      enrichSignalsWithLocalHelpers(raw, blanked, localFns, signals);

      // Follow 1-level relative imports (e.g. `../_shared/auth.ts`) ONLY for symbols actually called in `index.ts`.
      const imports = parseJsRelativeImports(entryPath, raw, fileMap);
      for (const [localSym, binding] of imports) {
        // Must be referenced/called in blanked code (not merely imported).
        const refRe = new RegExp(`\\b${localSym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (!refRe.test(blanked)) continue;
        // Skip the import line itself by searching after the last import.
        const lastImport = blanked.lastIndexOf('import ');
        const afterImports =
          lastImport >= 0 ? blanked.slice(blanked.indexOf('\n', lastImport) + 1) : blanked;
        if (!refRe.test(afterImports)) continue;

        const sharedFile = fileMap.get(binding.targetFile);
        if (sharedFile === undefined) continue;
        const sharedBlanked = blankJsCode(sharedFile.content);
        const sharedLineStarts = buildLineIndex(sharedFile.content);
        const sharedFns = collectJsFunctions(sharedFile.content, sharedBlanked, sharedLineStarts);
        const sharedFn =
          binding.importedName === 'default' ? undefined : sharedFns.get(binding.importedName);
        if (sharedFn !== undefined) {
          mergeGuardSignals(signals, analyzeHandlerBody(sharedFn.rawBody, sharedFn.blankedBody));
        } else {
          // Fallback: check if the imported symbol name itself is a known auth/role guard.
          mergeGuardSignals(
            signals,
            analyzeMiddlewareExpr(binding.importedName, binding.importedName)
          );
        }
      }

      if (verifyJwt) {
        addUnique(signals.authGuards, 'supabase:gateway-jwt');
      }

      const explicitPublic =
        signals.explicitPublic ||
        publicEdgeFunctions.has(name) ||
        hasPublicAnnotationNearLine(lines, 1, 'js', true);

      const usesServiceRole = /\bSUPABASE_SERVICE_ROLE_KEY\b|\bservice_role\b/i.test(raw);
      const mutatesData = /\.(?:insert|update|upsert|delete|remove|rpc)\s*\(/i.test(raw);
      const serveIdx = blanked.search(/\b(?:Deno\.)?serve\s*\(/);
      const line = serveIdx >= 0 ? lineAtOffset(lineStarts, serveIdx) : 1;

      const edgePath = `/functions/v1/${name}`;
      routes.push({
        framework: 'supabase-edge',
        method: 'ANY',
        path: edgePath,
        normalizedPath: normalizeRoutePath(edgePath),
        file: entryPath,
        line,
        authGuards: [...signals.authGuards],
        roleGuards: [...signals.roleGuards],
        explicitPublic,
        tenantParams: extractTenantParamsFromPathAndBody(edgePath, raw),
        referencesActorScope: signals.referencesActorScope,
        performsDataMutationOrRead: signals.performsDataMutationOrRead || mutatesData,
        gatewayJwtDisabled: !verifyJwt,
        caseInsensitiveRouting: false,
        handlerName: name,
        ...(cfgSource !== undefined ? { configFile } : {}),
        ...(cfg !== undefined ? { configLine: cfg.configLine } : {}),
        privilegedDataAccess: usesServiceRole || mutatesData,
      });
    }
  }

  return routes;
}

// ---------------------------------------------------------------------------
// Unified Multi-Framework Entrypoint
// ---------------------------------------------------------------------------

const JS_EXT_RE = /\.(?:[cm]?[jt]sx?)$/;

export function extractRoutes(
  files: readonly SourceFile[],
  options: ExtractRoutesOptions = {}
): ExtractedRoute[] {
  const includeTests = options.includeTests ?? false;
  const publicEdgeFunctions = new Set(options.publicEdgeFunctions ?? []);

  const filtered = files.filter((f) => includeTests || !isTestFilePath(f.path));
  const fileMap = new Map<string, SourceFile>(filtered.map((f) => [f.path, f]));

  const jsExtractions = new Map<string, JsFileExtraction>();
  const pyExtractions = new Map<string, PyFileExtraction>();

  for (const file of filtered) {
    // Skip Next.js route/pages API files and Supabase edge function files from generic JS router pass
    // (they are handled by their dedicated extractors with middleware & config.toml awareness).
    const isNextAppRoute = /(?:^|\/)(?:src\/)?app\/.*\/route\.[jt]sx?$/.test(file.path);
    const isNextPagesApi = /(?:^|\/)(?:src\/)?pages\/api\/.+\.[jt]sx?$/.test(file.path);
    const isSupabaseFn = /(?:^|\/)supabase\/functions\//.test(file.path);

    if (JS_EXT_RE.test(file.path) && !isNextAppRoute && !isNextPagesApi && !isSupabaseFn) {
      const ext = extractJsFileRaw(file, fileMap);
      if (ext.routes.length > 0 || ext.mounts.length > 0 || ext.middlewares.length > 0) {
        jsExtractions.set(file.path, ext);
      }
    } else if (file.path.endsWith('.py')) {
      const ext = extractPythonFileRaw(file, fileMap);
      if (ext.routes.length > 0 || ext.mounts.length > 0 || ext.routers.size > 0) {
        pyExtractions.set(file.path, ext);
      }
    }
  }

  const nextMiddlewares = parseNextMiddleware(filtered);
  const allRoutes: ExtractedRoute[] = [
    ...resolveJsMounts(jsExtractions),
    ...extractNextJsRoutes(filtered, nextMiddlewares),
    ...resolvePythonMounts(pyExtractions),
    ...extractSupabaseEdgeRoutes(filtered, fileMap, publicEdgeFunctions),
  ];

  // Deterministic ordering by file, line, method, path.
  allRoutes.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.method.localeCompare(b.method) ||
      a.path.localeCompare(b.path)
  );

  return allRoutes;
}
