// Multi-framework route, middleware, auth-guard, role-guard, tenant-parameter, and Supabase
// Edge Function extractor for the Panoptes auth-parity scanner.
//
// Zero external dependencies. Every scanner uses linear O(n) character scanning or bounded
// delimiter balancing with zero polynomial backtracking regexes.

import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';
import { extractPolyglotRoutes } from './extract-polyglot.js';

export type RouteFramework =
  | 'hono'
  | 'express'
  | 'fastify'
  | 'nextjs-app'
  | 'nextjs-pages'
  | 'fastapi'
  | 'flask'
  | 'django'
  | 'go-chi'
  | 'go-gin'
  | 'go-nethttp'
  | 'rust-axum'
  | 'rust-actix'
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
    re: /\b(?:auth|session|jwt|bearer|token|oidc|sso)Middleware\b/i,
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
  { re: /\bauth\s*(?:\(\s*\))?\s*\.\s*protect\s*\(/, label: 'auth.protect' },
  { re: /\bauth\s*\(\s*\)/, label: 'auth()' },
  { re: /\baccess\.(?:actor|session|account|user)\b/, label: 'access.actor' },
  { re: /\bctx\.(?:actor|session)\b/, label: 'ctx.actor' },
  { re: /\bgetToken\s*\(/, label: 'getToken' },
  { re: /\bcreateHmac\s*\(/, label: 'hmacVerify' },
  { re: /\bbcrypt\.compare(?:Sync)?\s*\(/, label: 'bcrypt.compare' },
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

const ACTOR_SCOPE_RLS_HELPER_RE =
  /\b(?:set_config|rlsClient|scopedDb|supabaseUserClient|createServerClient|forUser|asUser|withUserContext|withTenantContext)\b/;

const ACTOR_SCOPE_EXPR_RE =
  /\b(?:(?:req|request)\.(?:user|auth|session|actor)\s*(?:\?\.)?\.\s*(?:orgId|org_id|organizationId|organization_id|tenantId|tenant_id|accountId|account_id|workspaceId|workspace_id|projectId|project_id|teamId|team_id|companyId|company_id|customerId|customer_id|userId|user_id|ownerId|owner_id|memberships|orgIds|org_ids|tenantIds|tenant_ids|projectIds|project_ids|id|sub)|(?:session|user|actor|auth|principal|currentUser|current_user|caller|token|claims|jwt|member)\s*(?:\?\.)?\.\s*(?:orgId|org_id|organizationId|organization_id|tenantId|tenant_id|accountId|account_id|workspaceId|workspace_id|projectId|project_id|teamId|team_id|companyId|company_id|customerId|customer_id|userId|user_id|ownerId|owner_id|memberships|orgIds|org_ids|tenantIds|tenant_ids|projectIds|project_ids|id|sub)|(?:res|ctx)\.locals\.(?:user|actor|session|orgId|tenantId))\b/g;

const ACTOR_SCOPE_PROP_NAME_RE =
  /^(?:orgId|org_id|organizationId|organization_id|tenantId|tenant_id|accountId|account_id|workspaceId|workspace_id|projectId|project_id|teamId|team_id|companyId|company_id|customerId|customer_id|userId|user_id|ownerId|owner_id|memberships|orgIds|org_ids|tenantIds|tenant_ids|projectIds|project_ids|id|sub)$/;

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
  'subscription',
  'subscriptions',
  'file',
  'files',
  'asset',
  'assets',
  'note',
  'notes',
  'message',
  'messages',
  'ticket',
  'tickets',
  'task',
  'tasks',
  'patient',
  'patients',
  'record',
  'records',
  'payment',
  'payments',
  'transaction',
  'transactions',
  'finding',
  'findings',
  'scan',
  'scans',
  'repo',
  'repos',
  'repository',
  'repositories',
  'item',
  'items',
  'resource',
  'resources',
]);

const PUBLIC_DECORATOR_RE =
  /\b(?:allowAnonymous|publicRoute|publicEndpoint|skipAuth|noAuth|isPublic|allow_anonymous|public_route|skip_auth|AllowAny)\b/i;

/** Returns true if a POSIX repo-relative file path looks like a test, fixture, or rule file. */
export function isTestFilePath(filePath: string): boolean {
  if (isTestOrFixturePath(filePath) || isStaticAnalysisRulePath(filePath)) return true;
  const lower = filePath.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  return base.endsWith('.d.ts') || base.endsWith('.min.js');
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

    // Regex literal heuristic: `/` after operator/delimiter/start (not identifier/number/`)`/`]`/`<`).
    // Excluding `<` prevents JSX closing tags (`</div>...</span>`, `<>...</>`) from being blanked.
    if (
      c === '/' &&
      next !== '/' &&
      next !== '*' &&
      (lastNonWs === '' || '=(:,[!&|?{};+-*%^~>'.includes(lastNonWs))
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

/**
 * Extracts role guards and retains string role literals when parameterized
 * (e.g. `requireRole('admin')` -> `requireRole:admin`, `requireRoles(['superadmin'])` -> `requireRoles:superadmin`).
 */
function collectRoleGuards(
  rawText: string,
  blankedText: string,
  authGuards: string[],
  roleGuards: string[]
): void {
  for (const rule of ROLE_GUARD_IDENTIFIERS) {
    const flags = rule.re.flags.includes('g') ? rule.re.flags : `${rule.re.flags}g`;
    const globalRe = new RegExp(rule.re.source, flags);
    for (const m of blankedText.matchAll(globalRe)) {
      const exactName = m[0] ?? rule.label;
      const idx = m.index ?? -1;
      let matchedLiterals = false;
      if (idx >= 0) {
        let cursor = idx + exactName.length;
        while (cursor < blankedText.length && /\s/.test(blankedText[cursor] ?? '')) cursor += 1;
        if (blankedText[cursor] === '(') {
          const closeParen = findMatchingDelim(blankedText, cursor, '(', ')');
          if (closeParen > cursor) {
            const callArgsRaw = rawText.slice(cursor + 1, closeParen);
            const literals: string[] = [];
            for (const lm of callArgsRaw.matchAll(/['"]([A-Za-z0-9_.:-]{1,40})['"]/g)) {
              const lit = lm[1];
              if (lit !== undefined && literals.length < 4) literals.push(lit);
            }
            if (literals.length > 0) {
              matchedLiterals = true;
              for (const lit of literals) {
                const tagged = `${exactName}:${lit}`;
                addUnique(roleGuards, tagged);
                addUnique(authGuards, tagged);
              }
            }
          }
        }
      }
      if (!matchedLiterals) {
        addUnique(roleGuards, exactName);
        addUnique(authGuards, exactName);
      }
    }
  }
}

const LOGGING_SINK_RE =
  /\b(?:console|logger|log|pino|winston|bunyan|telemetry|metrics|analytics|Sentry|sentry)\s*\.\s*[A-Za-z_$][A-Za-z0-9_$]*\s*\(/g;

/** Replaces logging/telemetry sink call arguments with spaces so log reads cannot satisfy BOLA scoping. */
function stripLoggingSinkCalls(text: string, blanked: string): { raw: string; blanked: string } {
  const rawChars = text.split('');
  const blankChars = blanked.split('');
  for (const m of blanked.matchAll(LOGGING_SINK_RE)) {
    const idx = m.index;
    if (idx === undefined) continue;
    const openParen = blanked.indexOf('(', idx);
    if (openParen < 0) continue;
    const closeParen = findMatchingDelim(blanked, openParen, '(', ')');
    if (closeParen < openParen) continue;
    for (let k = openParen + 1; k < closeParen; k += 1) {
      if (rawChars[k] !== '\n') rawChars[k] = ' ';
      if (blankChars[k] !== '\n') blankChars[k] = ' ';
    }
  }
  return { raw: rawChars.join(''), blanked: blankChars.join('') };
}

/**
 * Checks whether a handler body genuinely enforces actor/tenant scoping in a comparison,
 * guard condition, or DB/query/service filter context (NOT a bare logging read like `console.log(req.user.id)`).
 */
function detectActorScopeInBody(rawBody: string, blankedBody: string): boolean {
  if (ACTOR_SCOPE_GUARD_PATTERNS.some((re) => re.test(blankedBody))) return true;
  if (ACTOR_SCOPE_RLS_HELPER_RE.test(blankedBody)) return true;

  // Strip logging/telemetry calls before inspecting actor-scope expressions.
  const stripped = stripLoggingSinkCalls(rawBody, blankedBody);
  const sRaw = stripped.raw;
  const sBlank = stripped.blanked;

  // Direct `.eq('org_id', session.orgId)` / `.eq('user_id', actor.id)` DB filter
  if (
    /\.eq\s*\(\s*['"](?:org_id|organization_id|tenant_id|account_id|workspace_id|project_id|user_id|owner_id|member_id)['"]\s*,\s*(?:session|user|actor|auth|currentUser|current_user|caller|token|claims|req\.user|req\.session|c\.get\s*\()/i.test(
      sRaw
    )
  ) {
    return true;
  }

  // Collect local variable aliases assigned from actor/session properties or `c.get('orgId')`.
  const aliases = new Set<string>();
  const destructRe =
    /\b(?:const|let|var)\s*\{([^}\n]{1,160})\}\s*=\s*(?:session|user|actor|auth|currentUser|req\.user|req\.auth|req\.session|c\.get\s*\(\s*['"](?:user|session|actor|auth)['"]\s*\))/g;
  for (const dm of sRaw.matchAll(destructRe)) {
    const inner = dm[1] ?? '';
    for (const part of inner.split(',')) {
      const cleaned = part.trim().replace(/\s*=\s*.*$/, '');
      if (cleaned === '') continue;
      const colon = cleaned.indexOf(':');
      const prop = (colon >= 0 ? cleaned.slice(0, colon) : cleaned).trim();
      const local = (colon >= 0 ? cleaned.slice(colon + 1) : cleaned).trim();
      if (ACTOR_SCOPE_PROP_NAME_RE.test(prop) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local)) {
        aliases.add(local);
      }
    }
  }
  const directAssignRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*(?:(?:req|request)\.(?:user|auth|session|actor)|session|user|actor|auth|principal|currentUser|current_user|caller|token|claims|jwt|member)\s*(?:\?\.)?\.\s*([A-Za-z_$][A-Za-z0-9_$]*)/g;
  for (const am of sBlank.matchAll(directAssignRe)) {
    const local = am[1] ?? '';
    const prop = am[2] ?? '';
    if (local !== '' && ACTOR_SCOPE_PROP_NAME_RE.test(prop)) aliases.add(local);
  }
  const ctxGetAssignRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*c\.get\s*\(\s*['"](?:orgId|organizationId|tenantId|accountId|workspaceId|projectId)['"]\s*\)/g;
  for (const cm of sRaw.matchAll(ctxGetAssignRe)) {
    if (cm[1] !== undefined) aliases.add(cm[1]);
  }

  // Build candidate actor-scope spans: direct expressions, `c.get('orgId')`, or collected aliases.
  const queryContextRe =
    /\b(?:where|filter|filter_by|findMany|findFirst|findUnique|findById|findOne|find|select|update|updateMany|delete|deleteMany|insert|upsert|query|execute|rpc|match|eq|in|sql)\b|[A-Za-z_][A-Za-z0-9_]{0,30}(?:Service|Repo|Repository|Store|Dao|Model|Db)\s*\./i;

  const isInComparisonOrGuardOrQuery = (text: string, start: number, end: number): boolean => {
    const before = text.slice(Math.max(0, start - 90), start);
    const after = text.slice(end, Math.min(text.length, end + 90));
    // Comparison / membership operator adjacent on either side (excluding simple assignment `=`)
    if (/(?:===|!==|==|!=)\s*$/.test(before) || /^\s*(?:===|!==|==|!=)/.test(after)) return true;
    if (/^\s*\.\s*(?:includes|has|some|every|equals)\s*\(/.test(after)) return true;
    if (/\.(?:includes|has)\s*\(\s*$/.test(before)) return true;
    if (/\b(?:not\s+)?in\s+$/.test(before) || /^\s+(?:not\s+)?in\b/.test(after)) return true;
    // Conditional guard (`if (... actor.orgId ...)`) or assert
    if (/\b(?:if|assert|expect)\s*\([^;\n{]*$/.test(before)) return true;
    // DB query / filter / service call enclosing this expression (same statement / call)
    const stmtStart = Math.max(
      text.lastIndexOf(';', start),
      text.lastIndexOf('\n', Math.max(0, start - 180))
    );
    const stmtBefore = text.slice(stmtStart + 1, start);
    if (queryContextRe.test(stmtBefore)) return true;
    return false;
  };

  // Check direct `ACTOR_SCOPE_EXPR_RE` occurrences in comparison/guard/query context
  for (const m of sBlank.matchAll(ACTOR_SCOPE_EXPR_RE)) {
    if (m.index === undefined) continue;
    if (isInComparisonOrGuardOrQuery(sBlank, m.index, m.index + m[0].length)) {
      return true;
    }
  }

  // Check direct `c.get('orgId')` in comparison/guard/query context
  const directCtxGetRe =
    /\bc\.get\s*\(\s*['"](?:orgId|organizationId|tenantId|accountId|workspaceId|projectId)['"]\s*\)/g;
  for (const m of sRaw.matchAll(directCtxGetRe)) {
    if (m.index === undefined) continue;
    if (isInComparisonOrGuardOrQuery(sRaw, m.index, m.index + m[0].length)) {
      return true;
    }
  }

  // Check collected alias variables in comparison/guard/query context (never as a property key `{ orgId: req.params.orgId }` or `.orgId`)
  for (const alias of aliases) {
    const escaped = alias.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const aliasRe = new RegExp(`\\b${escaped}\\b`, 'g');
    for (const m of sBlank.matchAll(aliasRe)) {
      const idx = m.index;
      if (idx === undefined) continue;
      // Skip declaration itself (`const { orgId } = ...` or `const orgId = ...`)
      const prevChar = sBlank.slice(Math.max(0, idx - 2), idx).trimEnd();
      if (prevChar.endsWith('.')) continue;
      const beforeDecl = sBlank.slice(Math.max(0, idx - 80), idx);
      if (/\b(?:const|let|var)\s+(?:\{[^}\n]*|)$/.test(beforeDecl)) continue;
      const afterSlice = sBlank.slice(idx + alias.length, idx + alias.length + 12);
      // Skip object property key (`{ orgId: req.params.orgId }`), but ALLOW shorthand (`{ orgId }` / `{ orgId, ... }`)!
      if (/^\s*:(?!:)/.test(afterSlice)) continue;
      if (isInComparisonOrGuardOrQuery(sBlank, idx, idx + alias.length)) {
        return true;
      }
    }
  }

  return false;
}

const VERIFICATION_CALL_RE =
  /\b(?:timingSafeEqual|jwtVerify|verifyJwt|verifyJWT|verifyToken|verifyApiKey|verifySignature|verifyHmac|verifySession|verifyBearer|getUser|getClaims|createHmac|crypto\.subtle\.verify|bcrypt\.compare(?:Sync)?|argon2\.verify|scryptSync|pbkdf2Sync|constructEvent(?:Async)?)\s*\(|\b(?:jwt|jsonwebtoken|jose)\s*\.\s*verify\s*\(/i;

const SECRET_EXPR_RE =
  /\b(?:process\.env(?:\.[A-Za-z0-9_]+|\[)|Deno\.env\.get\s*\(|import\.meta\.env(?:\.[A-Za-z0-9_]+)?|(?:c\.)?env\.[A-Za-z0-9_]+|[A-Za-z_$][A-Za-z0-9_$]*(?:Secret|SECRET|ApiKey|API_KEY|ServiceRoleKey|SERVICE_ROLE_KEY|SigningKey|WebhookKey|CronSecret|AdminKey|MasterKey|SharedKey|ExpectedToken|ExpectedKey|ValidToken|ValidKey|AuthSecret|BearerSecret)|secret|expectedSecret|apiSecret|webhookSecret|cronSecret)\b/;

const TRIVIAL_LITERAL_RE =
  /^(?:null|undefined|true|false|0|1|-1|'[^']*'|"[^"]*"|`[^`${}]*`|\d+|![A-Za-z_$][A-Za-z0-9_$.]*)$/;

/**
 * Returns true only when `blankedBody` performs a real direct equality/inequality comparison
 * between a non-trivial credential expression and an env/secret reference (NOT `=== ''`,
 * `=== null`, `startsWith('Bearer ')`, or `slice(7)`).
 */
function hasSecretEqualityComparison(blankedBody: string): boolean {
  // Collect local variables initialized from env/secret sources.
  const secretVars = new Set<string>();
  const assignRe = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=([^;\n]{1,200})/g;
  for (const m of blankedBody.matchAll(assignRe)) {
    const name = m[1];
    const rhs = m[2] ?? '';
    if (name !== undefined && SECRET_EXPR_RE.test(rhs)) {
      secretVars.add(name);
    }
  }

  const isSecretSide = (side: string): boolean => {
    if (SECRET_EXPR_RE.test(side)) return true;
    for (const sv of secretVars) {
      const re = new RegExp(`\\b${sv.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
      if (re.test(side)) return true;
    }
    return false;
  };

  const isCredentialSide = (side: string): boolean => {
    const t = side.trim();
    if (t === '' || TRIVIAL_LITERAL_RE.test(t)) return false;
    // Must contain at least one identifier (not purely a blanked string literal like `'       '`).
    return /[A-Za-z_$]/.test(t);
  };

  // Scan equality/inequality comparisons (`===`, `!==`, `==`, `!=`) with balanced `()` / `{}` operands
  // so template literals (`` `Bearer ${process.env.SECRET}` ``) and calls (`Deno.env.get(...)`) work.
  const opRe = /===|!==|==|!=/g;
  for (const m of blankedBody.matchAll(opRe)) {
    const opStart = m.index;
    if (opStart === undefined) continue;
    const opEnd = opStart + m[0].length;

    let l = opStart - 1;
    let lDepth = 0;
    const lMin = Math.max(0, opStart - 120);
    while (l >= lMin) {
      const ch = blankedBody[l] ?? '';
      if (ch === ')' || ch === '}' || ch === ']') lDepth += 1;
      else if (ch === '(' || ch === '{' || ch === '[') {
        if (lDepth === 0) break;
        lDepth -= 1;
      } else if (
        lDepth === 0 &&
        (ch === ';' ||
          ch === '\n' ||
          ch === '&' ||
          ch === '|' ||
          ch === '?' ||
          ch === ',' ||
          ch === '=')
      ) {
        break;
      }
      l -= 1;
    }
    const lhs = blankedBody
      .slice(l + 1, opStart)
      .replace(/^\s*(?:return|if|while)\b/, '')
      .trim();

    let r = opEnd;
    let rDepth = 0;
    const rMax = Math.min(blankedBody.length, opEnd + 120);
    while (r < rMax) {
      const ch = blankedBody[r] ?? '';
      if (ch === '(' || ch === '{' || ch === '[') rDepth += 1;
      else if (ch === ')' || ch === '}' || ch === ']') {
        if (rDepth === 0) break;
        rDepth -= 1;
      } else if (
        rDepth === 0 &&
        (ch === ';' || ch === '\n' || ch === '&' || ch === '|' || ch === '?' || ch === ',')
      ) {
        break;
      }
      r += 1;
    }
    const rhs = blankedBody.slice(opEnd, r).trim();

    if (lhs === '' || rhs === '') continue;
    if (
      (isSecretSide(lhs) && isCredentialSide(rhs)) ||
      (isSecretSide(rhs) && isCredentialSide(lhs))
    ) {
      return true;
    }
  }
  return false;
}

/** Classifies middleware expressions (e.g. `requireAuth`, `requireRole('admin')`, `assertMember`). */
function analyzeMiddlewareExpr(exprRaw: string, exprBlanked: string): GuardSignals {
  const authGuards: string[] = [];
  const roleGuards: string[] = [];
  let explicitPublic = PUBLIC_DECORATOR_RE.test(exprBlanked);
  let referencesActorScope = ACTOR_SCOPE_GUARD_PATTERNS.some((re) => re.test(exprBlanked));
  const performsDataMutationOrRead = false;

  collectRoleGuards(exprRaw, exprBlanked, authGuards, roleGuards);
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
  const referencesActorScope = detectActorScopeInBody(rawBody, blankedBody);
  const explicitPublic = PUBLIC_DECORATOR_RE.test(blankedBody);

  collectRoleGuards(rawBody, blankedBody, authGuards, roleGuards);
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

  // Verified Authorization header + explicit 401/403 refusal inside handler.
  // Bare header-presence / prefix slicing (`startsWith('Bearer ')` + `slice(7)` + `401`) does NOT count.
  const readsAuthHeader =
    /headers\.get\s*\(\s*['"]authorization['"]\s*\)/i.test(rawBody) ||
    /headers\s*\[\s*['"]authorization['"]\s*\]/i.test(rawBody) ||
    /headers\.authorization\b/i.test(blankedBody);
  const refusesUnauthorized =
    /\b(?:status\s*:\s*40[13]|status\s*\(\s*40[13]\s*\)|401|403|Unauthorized|Forbidden)\b/.test(
      blankedBody
    );
  const validatesCredential =
    VERIFICATION_CALL_RE.test(blankedBody) || hasSecretEqualityComparison(blankedBody);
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

const JS_EXPORT_KEYWORDS = new Set<string>([
  'async',
  'function',
  'new',
  'class',
  'await',
  'void',
  'typeof',
  'true',
  'false',
  'null',
]);

/** Resolves a default-exported JS/TS function or arrow expression in a module. */
function resolveDefaultExportFn(
  raw: string,
  blanked: string,
  lineStarts: readonly number[],
  localFns: ReadonlyMap<string, LocalFnInfo>
): LocalFnInfo | undefined {
  const m = /\bexport\s+default\b/.exec(blanked);
  if (m === null || m.index === undefined) return undefined;
  const after = m.index + m[0].length;
  let cursor = after;
  while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;

  // `export default [async] function [name](...) { ... }`
  const fnM = /^(?:async\s+)?function(?:\s+([A-Za-z_$][A-Za-z0-9_$]*))?\s*\(/.exec(
    blanked.slice(cursor, cursor + 120)
  );
  if (fnM !== null) {
    if (fnM[1] !== undefined) {
      const existing = localFns.get(fnM[1]);
      if (existing !== undefined) return existing;
    }
    const openParen = blanked.indexOf('(', cursor);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen > openParen) {
      const openBrace = blanked.indexOf('{', closeParen);
      if (openBrace > closeParen && openBrace - closeParen < 300) {
        const closeBrace = findMatchingDelim(blanked, openBrace, '{', '}');
        if (closeBrace > openBrace) {
          return {
            rawBody: raw.slice(openParen, closeBrace + 1),
            blankedBody: blanked.slice(openParen, closeBrace + 1),
            line: lineAtOffset(lineStarts, m.index),
          };
        }
      }
    }
    return undefined;
  }

  // `export default [async] (...) => { ... }`
  const arrowCheck = blanked.slice(cursor, cursor + 300);
  const arrowIdx = arrowCheck.indexOf('=>');
  if (arrowIdx >= 0 && /^(?:async\s+)?(?:\(|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)/.test(arrowCheck)) {
    let bodyCursor = cursor + arrowIdx + 2;
    while (bodyCursor < blanked.length && /\s/.test(blanked[bodyCursor] ?? '')) bodyCursor += 1;
    if (blanked[bodyCursor] === '{') {
      const closeBrace = findMatchingDelim(blanked, bodyCursor, '{', '}');
      if (closeBrace > bodyCursor) {
        return {
          rawBody: raw.slice(cursor, closeBrace + 1),
          blankedBody: blanked.slice(cursor, closeBrace + 1),
          line: lineAtOffset(lineStarts, m.index),
        };
      }
    }
  }

  // `export default ident`
  const identM = /^([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(blanked.slice(cursor, cursor + 80));
  if (identM?.[1] !== undefined && !JS_EXPORT_KEYWORDS.has(identM[1])) {
    return localFns.get(identM[1]);
  }
  return undefined;
}

interface ParsedJsModuleCacheEntry {
  blanked: string;
  localFns: Map<string, LocalFnInfo>;
  defaultFn: LocalFnInfo | undefined;
}

type JsModuleCache = Map<string, ParsedJsModuleCacheEntry>;

function getCachedJsModule(
  targetFile: string,
  fileMap: ReadonlyMap<string, SourceFile>,
  cache?: JsModuleCache
): ParsedJsModuleCacheEntry | undefined {
  const hit = cache?.get(targetFile);
  if (hit !== undefined) return hit;
  const target = fileMap.get(targetFile);
  if (target === undefined) return undefined;
  const blanked = blankJsCode(target.content);
  const lineStarts = buildLineIndex(target.content);
  const localFns = collectJsFunctions(target.content, blanked, lineStarts);
  const defaultFn = resolveDefaultExportFn(target.content, blanked, lineStarts, localFns);
  const entry: ParsedJsModuleCacheEntry = { blanked, localFns, defaultFn };
  cache?.set(targetFile, entry);
  return entry;
}

function resolveImportedJsFn(
  binding: JsImportBinding,
  fileMap: ReadonlyMap<string, SourceFile>,
  cache?: JsModuleCache
): { fn: LocalFnInfo; mod: ParsedJsModuleCacheEntry } | undefined {
  const mod = getCachedJsModule(binding.targetFile, fileMap, cache);
  if (mod === undefined) return undefined;
  const fn =
    binding.importedName === 'default'
      ? mod.defaultFn
      : binding.importedName === '*'
        ? undefined
        : mod.localFns.get(binding.importedName);
  return fn !== undefined ? { fn, mod } : undefined;
}

/** Resolves 1 hop of called local (or relative-imported) helper functions to capture custom auth/role/scope helpers. */
function enrichSignalsWithLocalHelpers(
  rawBody: string,
  blankedBody: string,
  localFns: ReadonlyMap<string, LocalFnInfo>,
  signals: GuardSignals,
  excludeName?: string,
  imports?: ReadonlyMap<string, JsImportBinding>,
  fileMap?: ReadonlyMap<string, SourceFile>,
  moduleCache?: JsModuleCache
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
      if (binding === undefined) continue;
      const resolved = resolveImportedJsFn(binding, fileMap, moduleCache);
      if (resolved !== undefined) {
        const helperSignals = analyzeHandlerBody(resolved.fn.rawBody, resolved.fn.blankedBody);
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
  importedName: string; // 'default', '*', or named export
  targetFile: string;
}

interface JsImportSpan {
  start: number;
  end: number;
  clauseBlanked: string;
  specQuoteStart: number;
  specQuoteEnd: number;
}

/**
 * Bounded O(n) scanner for complete ES `import` statements (single-line and multi-line,
 * with or without semicolons, excluding dynamic `import(...)`, `import.meta`, and property reads).
 */
function findJsImportStatementSpans(blanked: string): JsImportSpan[] {
  const spans: JsImportSpan[] = [];
  const importKwRe = /\bimport\b/g;

  for (const m of blanked.matchAll(importKwRe)) {
    const start = m.index;
    if (start === undefined) continue;

    // Must not be a member access like `obj.import`
    let prev = start - 1;
    while (prev >= 0 && (blanked[prev] === ' ' || blanked[prev] === '\t')) prev -= 1;
    if (prev >= 0 && (blanked[prev] === '.' || blanked[prev] === ':')) continue;

    let cursor = start + 6;
    while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
    const firstCh = blanked[cursor] ?? '';
    // Skip `import(...)`, `import.meta`, `{ import: ... }`, `import = ...`
    if (
      firstCh === '(' ||
      firstCh === '.' ||
      firstCh === ':' ||
      firstCh === '=' ||
      firstCh === ''
    ) {
      continue;
    }

    // Side-effect import: `import './polyfill';`
    if (firstCh === "'" || firstCh === '"') {
      const qEnd = blanked.indexOf(firstCh, cursor + 1);
      if (qEnd > cursor) {
        let end = qEnd + 1;
        while (end < blanked.length && (blanked[end] === ' ' || blanked[end] === '\t')) end += 1;
        if (blanked[end] === ';') end += 1;
        spans.push({
          start,
          end,
          clauseBlanked: '',
          specQuoteStart: cursor,
          specQuoteEnd: qEnd,
        });
      }
      continue;
    }

    // Standard / multi-line ES import: scan bounded window for `from '...'` up to `;` or nested `\bimport\b`.
    const maxEnd = Math.min(blanked.length, cursor + 2500);
    let braceDepth = 0;
    let foundFrom = -1;
    for (let k = cursor; k < maxEnd; k += 1) {
      const ch = blanked[k] ?? '';
      if (ch === '{') {
        braceDepth += 1;
        continue;
      }
      if (ch === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        continue;
      }
      if (braceDepth === 0) {
        if (ch === ';') break;
        // Stop before a nested `import` statement (prevents runaway on malformed code).
        if (
          ch === 'i' &&
          blanked.slice(k, k + 6) === 'import' &&
          (k === cursor || !/[A-Za-z0-9_$]/.test(blanked[k - 1] ?? '')) &&
          !/[A-Za-z0-9_$]/.test(blanked[k + 6] ?? '')
        ) {
          break;
        }
        if (
          ch === 'f' &&
          blanked.slice(k, k + 4) === 'from' &&
          (k === cursor || !/[A-Za-z0-9_$]/.test(blanked[k - 1] ?? '')) &&
          !/[A-Za-z0-9_$]/.test(blanked[k + 4] ?? '')
        ) {
          foundFrom = k;
          break;
        }
      }
    }

    if (foundFrom < 0) continue;
    let specCursor = foundFrom + 4;
    while (specCursor < blanked.length && /\s/.test(blanked[specCursor] ?? '')) specCursor += 1;
    const quote = blanked[specCursor];
    if (quote !== "'" && quote !== '"') continue;
    const specEnd = blanked.indexOf(quote, specCursor + 1);
    if (specEnd < 0 || specEnd - specCursor > 220) continue;

    let stmtEnd = specEnd + 1;
    // Skip optional import attributes `with { ... }` / `assert { ... }`
    let attrCheck = stmtEnd;
    while (attrCheck < blanked.length && /\s/.test(blanked[attrCheck] ?? '')) attrCheck += 1;
    const attrM = /^(?:with|assert)\s*\{/.exec(blanked.slice(attrCheck, attrCheck + 20));
    if (attrM !== null) {
      const openB = blanked.indexOf('{', attrCheck);
      const closeB = openB >= 0 ? findMatchingDelim(blanked, openB, '{', '}') : -1;
      if (closeB > openB) stmtEnd = closeB + 1;
    }
    while (stmtEnd < blanked.length && (blanked[stmtEnd] === ' ' || blanked[stmtEnd] === '\t')) {
      stmtEnd += 1;
    }
    if (blanked[stmtEnd] === ';') stmtEnd += 1;

    spans.push({
      start,
      end: stmtEnd,
      clauseBlanked: blanked.slice(cursor, foundFrom).trim(),
      specQuoteStart: specCursor,
      specQuoteEnd: specEnd,
    });
  }

  return spans;
}

/** Replaces complete ES import statements with spaces (preserving `\n` and character offsets). */
function blankJsImportStatements(text: string, blanked: string): string {
  const spans = findJsImportStatementSpans(blanked);
  if (spans.length === 0) return text;
  const chars = text.split('');
  for (const sp of spans) {
    for (let k = sp.start; k < sp.end && k < chars.length; k += 1) {
      if (chars[k] !== '\n') chars[k] = ' ';
    }
  }
  return chars.join('');
}

function parseJsRelativeImports(
  filePath: string,
  raw: string,
  fileMap: ReadonlyMap<string, SourceFile>,
  blankedInput?: string
): Map<string, JsImportBinding> {
  const bindings = new Map<string, JsImportBinding>();
  const blanked = blankedInput ?? blankJsCode(raw);

  // ES imports (single-line and multi-line): `import X from './...'`, `import {\n  a,\n  b as c,\n} from './...'`
  for (const sp of findJsImportStatementSpans(blanked)) {
    const clause = sp.clauseBlanked;
    if (clause === '' || /^type(?:\s|\{)/.test(clause)) continue;
    const spec = raw.slice(sp.specQuoteStart + 1, sp.specQuoteEnd);
    if (spec.includes('\n')) continue;
    const targetFile = resolveRelativeJsModule(filePath, spec, fileMap);
    if (targetFile === undefined) continue;

    const nsMatch = /^\*\s+as\s+([A-Za-z_$][A-Za-z0-9_$]*)$/.exec(clause);
    if (nsMatch?.[1] !== undefined) {
      bindings.set(nsMatch[1], { localName: nsMatch[1], importedName: '*', targetFile });
      continue;
    }

    const braceStart = clause.indexOf('{');
    const braceEnd = clause.lastIndexOf('}');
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
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(orig)) {
          bindings.set(local, { localName: local, importedName: orig, targetFile });
        }
      }
    } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(clause)) {
      bindings.set(clause, { localName: clause, importedName: 'default', targetFile });
    }
  }

  // CommonJS require: `const adminRouter = require('./routes/admin')`
  const cjsRe = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*require\s*\(\s*(['"])/g;
  for (const m of blanked.matchAll(cjsRe)) {
    const local = m[1] ?? '';
    const idx = m.index;
    if (local === '' || idx === undefined) continue;
    const qStart = blanked.indexOf(m[2] ?? "'", idx + m[0].length - 1);
    const qEnd = qStart >= 0 ? blanked.indexOf(m[2] ?? "'", qStart + 1) : -1;
    if (qStart < 0 || qEnd <= qStart) continue;
    const spec = raw.slice(qStart + 1, qEnd);
    const targetFile = resolveRelativeJsModule(filePath, spec, fileMap);
    if (targetFile !== undefined) {
      bindings.set(local, { localName: local, importedName: 'default', targetFile });
    }
  }

  // CommonJS destructured require (single or multi-line): `const { a, b: c } = require('./...')`
  const cjsDestructRe = /\b(?:const|let|var)\s*\{([\s\S]{1,1000}?)\}\s*=\s*require\s*\(\s*(['"])/g;
  for (const m of blanked.matchAll(cjsDestructRe)) {
    const inner = m[1] ?? '';
    const idx = m.index;
    if (idx === undefined) continue;
    const qStart = blanked.indexOf(m[2] ?? "'", idx + m[0].length - 1);
    const qEnd = qStart >= 0 ? blanked.indexOf(m[2] ?? "'", qStart + 1) : -1;
    if (qStart < 0 || qEnd <= qStart) continue;
    const spec = raw.slice(qStart + 1, qEnd);
    const targetFile = resolveRelativeJsModule(filePath, spec, fileMap);
    if (targetFile === undefined) continue;
    for (const piece of inner.split(',')) {
      const clean = piece.trim();
      if (clean === '') continue;
      const parts = clean.split(':');
      const orig = (parts[0] ?? '').trim();
      const local = (parts[1] ?? orig).trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(orig)) {
        bindings.set(local, { localName: local, importedName: orig, targetFile });
      }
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

interface PendingUseCall {
  parentFile: string;
  parentVar: string;
  line: number;
  pathPrefix: string | null;
  basePrefix: string;
  signals: GuardSignals;
  sameFileTargets: { file: string; targetVar: string }[];
  importedTargets: { file: string; targetVar: string | null }[];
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
  routerVars: Set<string>;
  routes: PendingJsRoute[];
  middlewares: ScopedMiddleware[];
  mounts: SubRouterMount[];
  pendingUses: PendingUseCall[];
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

function emptyGuardSignals(): GuardSignals {
  return {
    authGuards: [],
    roleGuards: [],
    explicitPublic: false,
    referencesActorScope: false,
    performsDataMutationOrRead: false,
  };
}

/** Collects module-level middleware array constants: `const chain = [requireAuth, requireAdmin]`. */
function collectMiddlewareArrays(raw: string, blanked: string): Map<string, ArgSpan[]> {
  const arrays = new Map<string, ArgSpan[]>();
  const re = /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*\[/g;
  for (const m of blanked.matchAll(re)) {
    const name = m[1];
    if (name === undefined || m.index === undefined) continue;
    const openBracket = blanked.indexOf('[', m.index + m[0].length - 1);
    if (openBracket < 0) continue;
    const closeBracket = findMatchingDelim(blanked, openBracket, '[', ']');
    if (closeBracket <= openBracket) continue;
    const items = splitTopLevelArgs(raw, blanked, openBracket + 1, closeBracket);
    if (items.length > 0) arrays.set(name, items);
  }
  return arrays;
}

function expandMiddlewareArg(
  arg: ArgSpan,
  mwArrays: ReadonlyMap<string, ArgSpan[]>,
  seen: Set<string> = new Set()
): ArgSpan[] {
  const trimmed = arg.blanked.trim();
  if (trimmed.startsWith('[') && trimmed.endsWith(']')) {
    const inner = splitTopLevelArgs(arg.raw, arg.blanked, 1, arg.blanked.length - 1);
    const out: ArgSpan[] = [];
    for (const el of inner) out.push(...expandMiddlewareArg(el, mwArrays, seen));
    return out;
  }
  if (trimmed.startsWith('...')) {
    const ident = trimmed.slice(3).trim();
    if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(ident) && !seen.has(ident)) {
      const items = mwArrays.get(ident);
      if (items !== undefined) {
        const nextSeen = new Set(seen);
        nextSeen.add(ident);
        const out: ArgSpan[] = [];
        for (const el of items) out.push(...expandMiddlewareArg(el, mwArrays, nextSeen));
        return out;
      }
    }
    return [arg];
  }
  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmed) && !seen.has(trimmed)) {
    const items = mwArrays.get(trimmed);
    if (items !== undefined) {
      const nextSeen = new Set(seen);
      nextSeen.add(trimmed);
      const out: ArgSpan[] = [];
      for (const el of items) out.push(...expandMiddlewareArg(el, mwArrays, nextSeen));
      return out;
    }
  }
  return [arg];
}

function resolveIdentifierSignals(
  ident: string,
  localFns: ReadonlyMap<string, LocalFnInfo>,
  imports: ReadonlyMap<string, JsImportBinding> | undefined,
  fileMap: ReadonlyMap<string, SourceFile> | undefined,
  moduleCache: JsModuleCache | undefined,
  signals: GuardSignals
): void {
  const fn = localFns.get(ident);
  if (fn !== undefined) {
    mergeGuardSignals(signals, analyzeHandlerBody(fn.rawBody, fn.blankedBody));
    enrichSignalsWithLocalHelpers(
      fn.rawBody,
      fn.blankedBody,
      localFns,
      signals,
      ident,
      imports,
      fileMap,
      moduleCache
    );
    return;
  }
  if (imports !== undefined && fileMap !== undefined) {
    const binding = imports.get(ident);
    if (binding !== undefined) {
      const resolved = resolveImportedJsFn(binding, fileMap, moduleCache);
      if (resolved !== undefined) {
        mergeGuardSignals(
          signals,
          analyzeHandlerBody(resolved.fn.rawBody, resolved.fn.blankedBody)
        );
        enrichSignalsWithLocalHelpers(
          resolved.fn.rawBody,
          resolved.fn.blankedBody,
          resolved.mod.localFns,
          signals,
          binding.importedName
        );
      }
    }
  }
}

function analyzeMiddlewareArg(
  arg: ArgSpan,
  localFns: ReadonlyMap<string, LocalFnInfo>,
  imports: ReadonlyMap<string, JsImportBinding> | undefined,
  fileMap: ReadonlyMap<string, SourceFile> | undefined,
  mwArrays: ReadonlyMap<string, ArgSpan[]>,
  moduleCache: JsModuleCache | undefined
): GuardSignals {
  const signals = emptyGuardSignals();
  const expanded = expandMiddlewareArg(arg, mwArrays);

  for (const el of expanded) {
    const trimmed = el.blanked.trim();
    // Fastify route options object: `{ preHandler: [...], onRequest: [...] }`
    if (trimmed.startsWith('{')) {
      mergeGuardSignals(signals, analyzeMiddlewareExpr(el.raw, el.blanked));
      for (const idMatch of el.blanked.matchAll(/\b([A-Za-z_$][A-Za-z0-9_$]*)\b/g)) {
        const id = idMatch[1] ?? '';
        if (id === '') continue;
        const arrItems = mwArrays.get(id);
        if (arrItems !== undefined) {
          for (const item of arrItems) {
            mergeGuardSignals(
              signals,
              analyzeMiddlewareArg(item, localFns, imports, fileMap, mwArrays, moduleCache)
            );
          }
          continue;
        }
        resolveIdentifierSignals(id, localFns, imports, fileMap, moduleCache, signals);
      }
      continue;
    }

    mergeGuardSignals(signals, analyzeMiddlewareExpr(el.raw, el.blanked));
    if (el.blanked.includes('=>') || /\bfunction\b/.test(el.blanked)) {
      enrichSignalsWithLocalHelpers(
        el.raw,
        el.blanked,
        localFns,
        signals,
        undefined,
        imports,
        fileMap,
        moduleCache
      );
      continue;
    }

    if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmed)) {
      resolveIdentifierSignals(trimmed, localFns, imports, fileMap, moduleCache, signals);
      continue;
    }

    // Middleware factory call: `customGate('admin')` or `makeAuthMiddleware()`
    const callM = /^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(trimmed);
    if (callM?.[1] !== undefined) {
      resolveIdentifierSignals(callM[1], localFns, imports, fileMap, moduleCache, signals);
    }
  }

  return signals;
}

interface LexicalPluginScope {
  start: number;
  end: number;
  paramName: string;
  scopeVar: string;
}

/** Extracts the first parameter name and body bounds of an inline/named JS function expression. */
function extractFnParamAndBodySpan(
  blanked: string,
  exprStart: number,
  exprEnd: number
): { paramName: string; bodyStart: number; bodyEnd: number } | null {
  const slice = blanked.slice(exprStart, exprEnd);
  // `[async] function [name](param...) { ... }` or `[async] (param...) => { ... }` or `[async] param => { ... }`
  const fnM =
    /^(?:async\s+)?function(?:\s+[A-Za-z_$][A-Za-z0-9_$]*)?\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)/.exec(
      slice
    );
  if (fnM?.[1] !== undefined) {
    const openParen = blanked.indexOf('(', exprStart);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen < 0 || closeParen >= exprEnd) return null;
    const openBrace = blanked.indexOf('{', closeParen);
    if (openBrace < 0 || openBrace >= exprEnd) return null;
    const closeBrace = findMatchingDelim(blanked, openBrace, '{', '}');
    if (closeBrace <= openBrace || closeBrace > exprEnd) return null;
    return { paramName: fnM[1], bodyStart: openBrace, bodyEnd: closeBrace };
  }

  const arrowParenM = /^(?:async\s+)?\(\s*([A-Za-z_$][A-Za-z0-9_$]*)/.exec(slice);
  if (arrowParenM?.[1] !== undefined) {
    const openParen = blanked.indexOf('(', exprStart);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen < 0 || closeParen >= exprEnd) return null;
    const arrowIdx = blanked.indexOf('=>', closeParen);
    if (arrowIdx < 0 || arrowIdx >= exprEnd) return null;
    let cur = arrowIdx + 2;
    while (cur < exprEnd && /\s/.test(blanked[cur] ?? '')) cur += 1;
    if (blanked[cur] !== '{') return null;
    const closeBrace = findMatchingDelim(blanked, cur, '{', '}');
    if (closeBrace <= cur || closeBrace > exprEnd) return null;
    return { paramName: arrowParenM[1], bodyStart: cur, bodyEnd: closeBrace };
  }

  const arrowBareM = /^(?:async\s+)?([A-Za-z_$][A-Za-z0-9_$]*)\s*=>\s*\{/.exec(slice);
  if (arrowBareM?.[1] !== undefined) {
    const openBrace = blanked.indexOf('{', exprStart);
    if (openBrace < 0 || openBrace >= exprEnd) return null;
    const closeBrace = findMatchingDelim(blanked, openBrace, '{', '}');
    if (closeBrace <= openBrace || closeBrace > exprEnd) return null;
    return { paramName: arrowBareM[1], bodyStart: openBrace, bodyEnd: closeBrace };
  }

  return null;
}

function isMiddlewareStyleAllCall(
  routePath: string,
  restArgs: readonly ArgSpan[],
  localFns: ReadonlyMap<string, LocalFnInfo>,
  imports: ReadonlyMap<string, JsImportBinding>,
  fileMap: ReadonlyMap<string, SourceFile>,
  mwArrays: ReadonlyMap<string, ArgSpan[]>,
  moduleCache: JsModuleCache | undefined
): boolean {
  const lastArg = restArgs[restArgs.length - 1];
  if (lastArg === undefined) return false;
  const lastTrim = lastArg.blanked.trim();

  // Inline callback calling `next()` (e.g. `(req, res, next) => { ... next(); }` or `(c, next) => { await next(); }`)
  if (lastTrim.includes('=>') || /\bfunction\b/.test(lastTrim)) {
    if (/\bnext\s*\(\s*\)/.test(lastTrim)) return true;
    return false;
  }

  // Named/imported guard or array middleware as the final argument (e.g. `app.all('/api/*', requireAuth)`):
  const lastSig = analyzeMiddlewareArg(lastArg, localFns, imports, fileMap, mwArrays, moduleCache);
  const lastIsGuard =
    lastSig.authGuards.length > 0 || lastSig.roleGuards.length > 0 || lastSig.referencesActorScope;
  if (lastIsGuard) {
    // Make sure it's not a terminal route handler function that sends a response without calling next()
    const fn = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(lastTrim) ? localFns.get(lastTrim) : undefined;
    if (fn === undefined) return true;
    if (/\bnext\s*\(\s*\)/.test(fn.blankedBody)) return true;
    const sendsResponse =
      /\b(?:res|reply)\.(?:json|send|end|render)\s*\(|\bc\.(?:json|text|html)\s*\(|\bnew\s+Response\s*\(/.test(
        fn.blankedBody
      );
    return !sendsResponse;
  }

  // Wildcard `.all('/api/*', ...)` where earlier args carry guards and last arg calls `next()`
  if (routePath.includes('*')) {
    const fn = /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(lastTrim) ? localFns.get(lastTrim) : undefined;
    if (fn !== undefined && /\bnext\s*\(\s*\)/.test(fn.blankedBody)) return true;
  }
  return false;
}

function extractJsFileRaw(
  file: SourceFile,
  fileMap: ReadonlyMap<string, SourceFile>,
  moduleCache?: JsModuleCache
): JsFileExtraction {
  const raw = file.content;
  const blanked = blankJsCode(raw);
  const lineStarts = buildLineIndex(raw);
  const lines = raw.split('\n');
  const detectedFramework = detectJsFramework(raw, blanked);

  const imports = parseJsRelativeImports(file.path, raw, fileMap, blanked);
  const localFns = collectJsFunctions(raw, blanked, lineStarts);
  const stringConsts = collectStringConstants(raw);
  const mwArrays = collectMiddlewareArrays(raw, blanked);

  // Track router variables, basePath prefixes, frameworks, and per-router case-sensitivity.
  const routerBasePaths = new Map<string, string>();
  const routerFrameworks = new Map<string, 'hono' | 'express' | 'fastify'>();
  const routerCaseSensitive = new Map<string, boolean>();

  // Hono: `const admin = new Hono()...`
  const honoInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*new\s+Hono(?:<[^>\n]{0,80}>)?\s*\(/g;
  for (const m of blanked.matchAll(honoInitRe)) {
    const varName = m[1];
    if (varName === undefined || m.index === undefined) continue;
    routerFrameworks.set(varName, 'hono');
  }

  // Express: `const router = express.Router({ ... })` or `const app = express()` or `const router = Router({ ... })`
  const expressInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*(?:express\s*\(|(?:express\.)?Router\s*\()/g;
  for (const m of blanked.matchAll(expressInitRe)) {
    const varName = m[1];
    if (varName === undefined || m.index === undefined) continue;
    routerFrameworks.set(varName, 'express');
    const openParen = blanked.indexOf('(', m.index + m[0].length - 1);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen > openParen) {
      const ctorArgs = blanked.slice(openParen + 1, closeParen);
      if (/\bcaseSensitive\s*:\s*true\b/.test(ctorArgs)) {
        routerCaseSensitive.set(varName, true);
      } else if (/\bcaseSensitive\s*:\s*false\b/.test(ctorArgs)) {
        routerCaseSensitive.set(varName, false);
      }
    }
  }

  // Fastify: `const app = fastify({ ... })` or `const app = Fastify({ ... })`
  const fastifyInitRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*(?:fastify|Fastify)\s*\(/g;
  for (const m of blanked.matchAll(fastifyInitRe)) {
    const varName = m[1];
    if (varName === undefined || m.index === undefined) continue;
    routerFrameworks.set(varName, 'fastify');
    const openParen = blanked.indexOf('(', m.index + m[0].length - 1);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen > openParen) {
      const ctorArgs = blanked.slice(openParen + 1, closeParen);
      if (/\bcaseSensitive\s*:\s*true\b/.test(ctorArgs)) {
        routerCaseSensitive.set(varName, true);
      } else if (/\bcaseSensitive\s*:\s*false\b/.test(ctorArgs)) {
        routerCaseSensitive.set(varName, false);
      }
    }
  }

  // Also detect `const admin = app.basePath('/api/admin')`
  const basePathCallRe =
    /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*basePath\s*\(/g;
  const basePathAssigns: { varName: string; parentVar: string; openParen: number }[] = [];
  for (const m of blanked.matchAll(basePathCallRe)) {
    const varName = m[1];
    const parentVar = m[2];
    if (varName === undefined || parentVar === undefined || m.index === undefined) continue;
    const openParen = blanked.indexOf('(', m.index + m[0].length - 1);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen > openParen) {
      const bp = resolveRoutePathExpr(raw.slice(openParen + 1, closeParen), stringConsts);
      if (bp !== null) {
        const parentBp = routerBasePaths.get(parentVar) ?? '';
        routerBasePaths.set(varName, joinRoutePaths(parentBp, bp));
        routerFrameworks.set(varName, 'hono');
        basePathAssigns.push({ varName, parentVar, openParen });
      }
    }
  }

  // Lexical scopes for Fastify plugin functions (named, anonymous default, and inline `.register(...)`).
  const pluginScopes: LexicalPluginScope[] = [];
  const localPluginScopeByName = new Map<string, string>();
  const inlinePluginScopeByOpenParen = new Map<number, string>();

  // Track exports for cross-file mount resolution (ignoring JS keywords like `async`/`function`/`new`/`class`).
  let defaultExportVar: string | null = null;
  const exportedVars = new Map<string, string>();

  // Named plugin functions: `[export] [async] function adminPlugin(fastify[: FastifyInstance]) { ... }`
  const fnPluginRe =
    /\bfunction\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::\s*FastifyInstance)?/g;
  for (const m of blanked.matchAll(fnPluginRe)) {
    const fnName = m[1];
    const param = m[2];
    if (fnName === undefined || param === undefined || m.index === undefined) continue;
    if (detectedFramework === 'fastify' || /fastify/i.test(param)) {
      const span = extractFnParamAndBodySpan(blanked, m.index, blanked.length);
      if (span !== null) {
        const scopeVar = `__fn_plugin_${fnName}`;
        pluginScopes.push({
          start: span.bodyStart,
          end: span.bodyEnd,
          paramName: span.paramName,
          scopeVar,
        });
        localPluginScopeByName.set(fnName, scopeVar);
        routerFrameworks.set(scopeVar, 'fastify');
      } else {
        routerFrameworks.set(param, 'fastify');
      }
    }
  }

  // Variable-assigned Fastify plugins: `const adminPlugin[: FastifyPluginAsync] = async (fastify) => { ... }`
  if (detectedFramework === 'fastify') {
    const varPluginRe =
      /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*(?:async\s+)?(?:\(|function\b|[A-Za-z_$][A-Za-z0-9_$]*\s*=>)/g;
    for (const m of blanked.matchAll(varPluginRe)) {
      const fnName = m[1];
      if (fnName === undefined || m.index === undefined || localPluginScopeByName.has(fnName)) {
        continue;
      }
      const eqIdx = blanked.indexOf('=', m.index);
      if (eqIdx < 0) continue;
      let exprStart = eqIdx + 1;
      while (exprStart < blanked.length && /\s/.test(blanked[exprStart] ?? '')) exprStart += 1;
      const span = extractFnParamAndBodySpan(blanked, exprStart, blanked.length);
      if (span !== null) {
        const bodySlice = blanked.slice(span.bodyStart, span.bodyEnd);
        const paramEsc = span.paramName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const callsFastifyMethod = new RegExp(
          `\\b${paramEsc}\\s*\\.\\s*(?:get|post|put|patch|delete|options|head|all|route|addHook|register)\\s*\\(`,
          'i'
        ).test(bodySlice);
        if (callsFastifyMethod) {
          const scopeVar = `__fn_plugin_${fnName}`;
          pluginScopes.push({
            start: span.bodyStart,
            end: span.bodyEnd,
            paramName: span.paramName,
            scopeVar,
          });
          localPluginScopeByName.set(fnName, scopeVar);
          routerFrameworks.set(scopeVar, 'fastify');
        }
      }
    }
  }

  // Default exports:
  // 1. `export default [async] function [name](fastify) { ... }` or `export default [async] (fastify) => { ... }`
  const defExportIdx = blanked.search(/\bexport\s+default\b/);
  if (defExportIdx >= 0) {
    let cur = defExportIdx + 'export'.length;
    while (cur < blanked.length && /\s/.test(blanked[cur] ?? '')) cur += 1;
    cur += 'default'.length;
    while (cur < blanked.length && /\s/.test(blanked[cur] ?? '')) cur += 1;

    const namedDefFn = /^(?:async\s+)?function\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(
      blanked.slice(cur, cur + 120)
    );
    if (namedDefFn?.[1] !== undefined) {
      const mapped = localPluginScopeByName.get(namedDefFn[1]);
      if (mapped !== undefined) {
        defaultExportVar = mapped;
      } else {
        const span = extractFnParamAndBodySpan(blanked, cur, blanked.length);
        if (span !== null && (detectedFramework === 'fastify' || /fastify/i.test(span.paramName))) {
          const scopeVar = `__fn_plugin_${namedDefFn[1]}`;
          pluginScopes.push({
            start: span.bodyStart,
            end: span.bodyEnd,
            paramName: span.paramName,
            scopeVar,
          });
          localPluginScopeByName.set(namedDefFn[1], scopeVar);
          routerFrameworks.set(scopeVar, 'fastify');
          defaultExportVar = scopeVar;
        }
      }
    } else {
      // Anonymous default function/arrow plugin: `export default async function (fastify) { ... }`
      const anonSpan = extractFnParamAndBodySpan(blanked, cur, blanked.length);
      if (anonSpan !== null) {
        const bodySlice = blanked.slice(anonSpan.bodyStart, anonSpan.bodyEnd);
        const paramEsc = anonSpan.paramName.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const usesRouterMethods = new RegExp(
          `\\b${paramEsc}\\s*\\.\\s*(?:get|post|put|patch|delete|options|head|all|route|addHook|register)\\s*\\(`,
          'i'
        ).test(bodySlice);
        if (
          detectedFramework === 'fastify' ||
          /fastify/i.test(anonSpan.paramName) ||
          usesRouterMethods
        ) {
          const scopeVar = '__default_plugin';
          pluginScopes.push({
            start: anonSpan.bodyStart,
            end: anonSpan.bodyEnd,
            paramName: anonSpan.paramName,
            scopeVar,
          });
          routerFrameworks.set(scopeVar, 'fastify');
          defaultExportVar = scopeVar;
        }
      } else {
        // Wrapper like `export default fp(adminPlugin)` or `export default fp(async (fastify) => { ... })`
        const wrapM = /^(?:fp|fastifyPlugin)\s*\(/.exec(blanked.slice(cur, cur + 40));
        if (wrapM !== null) {
          const wOpen = blanked.indexOf('(', cur);
          const wClose = wOpen >= 0 ? findMatchingDelim(blanked, wOpen, '(', ')') : -1;
          if (wClose > wOpen) {
            const wArgs = splitTopLevelArgs(raw, blanked, wOpen + 1, wClose);
            const firstArg = wArgs[0];
            if (firstArg !== undefined) {
              const trimFirst = firstArg.blanked.trim();
              if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimFirst)) {
                defaultExportVar = localPluginScopeByName.get(trimFirst) ?? trimFirst;
              } else {
                const innerStart = blanked.indexOf(firstArg.blanked.trimStart(), wOpen + 1);
                if (innerStart >= 0) {
                  const innerSpan = extractFnParamAndBodySpan(blanked, innerStart, wClose);
                  if (innerSpan !== null) {
                    const scopeVar = '__default_plugin';
                    pluginScopes.push({
                      start: innerSpan.bodyStart,
                      end: innerSpan.bodyEnd,
                      paramName: innerSpan.paramName,
                      scopeVar,
                    });
                    routerFrameworks.set(scopeVar, 'fastify');
                    defaultExportVar = scopeVar;
                  }
                }
              }
            }
          }
        } else {
          // Simple identifier: `export default adminRouter` (ignoring JS keywords!)
          const idM = /^([A-Za-z_$][A-Za-z0-9_$]*)\b/.exec(blanked.slice(cur, cur + 80));
          if (idM?.[1] !== undefined && !JS_EXPORT_KEYWORDS.has(idM[1])) {
            defaultExportVar = localPluginScopeByName.get(idM[1]) ?? idM[1];
          }
        }
      }
    }
  }

  const cjsExportRe = /\bmodule\.exports\s*=\s*([A-Za-z_$][A-Za-z0-9_$]*)\b/;
  const cjsMatch = cjsExportRe.exec(blanked);
  if (
    cjsMatch?.[1] !== undefined &&
    defaultExportVar === null &&
    !JS_EXPORT_KEYWORDS.has(cjsMatch[1])
  ) {
    defaultExportVar = localPluginScopeByName.get(cjsMatch[1]) ?? cjsMatch[1];
  }

  for (const m of blanked.matchAll(
    /\bexport\s+(?:const|let|var|async\s+function|function)\s+([A-Za-z_$][A-Za-z0-9_$]*)\b/g
  )) {
    if (m[1] !== undefined) {
      exportedVars.set(m[1], localPluginScopeByName.get(m[1]) ?? m[1]);
    }
  }
  for (const m of blanked.matchAll(/\bexport\s*\{([^}\n]{1,200})\}/g)) {
    for (const part of (m[1] ?? '').split(',')) {
      const pieces = part.trim().split(/\s+as\s+/);
      const local = (pieces[0] ?? '').trim();
      const exported = (pieces[1] ?? local).trim();
      if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(local) && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(exported)) {
        exportedVars.set(exported, localPluginScopeByName.get(local) ?? local);
      }
    }
  }

  // Pre-pass: discover inline `*.register(async (app) => { ... }, { prefix })` plugin scopes.
  const regPreRe = /\.\s*register\s*\(/g;
  for (const rm of blanked.matchAll(regPreRe)) {
    if (rm.index === undefined) continue;
    const openParen = blanked.indexOf('(', rm.index);
    const closeParen = openParen >= 0 ? findMatchingDelim(blanked, openParen, '(', ')') : -1;
    if (closeParen <= openParen) continue;
    const regArgs = splitTopLevelArgs(raw, blanked, openParen + 1, closeParen);
    const firstArg = regArgs[0];
    if (firstArg === undefined) continue;
    const trimmed = firstArg.blanked.trim();
    if (trimmed.includes('=>') || /\bfunction\b/.test(trimmed)) {
      const leadingWs = firstArg.raw.length - firstArg.raw.trimStart().length;
      const argStart = firstArg.start + leadingWs;
      const span = extractFnParamAndBodySpan(blanked, argStart, firstArg.end);
      if (span !== null) {
        const scopeVar = `__inline_plugin_${openParen}`;
        pluginScopes.push({
          start: span.bodyStart,
          end: span.bodyEnd,
          paramName: span.paramName,
          scopeVar,
        });
        inlinePluginScopeByOpenParen.set(openParen, scopeVar);
        routerFrameworks.set(scopeVar, 'fastify');
      }
    }
  }

  // Sort plugin scopes smallest-first so innermost lexical scope always wins.
  pluginScopes.sort((a, b) => a.end - a.start - (b.end - b.start));

  const resolveScopedReceiver = (ident: string, offset: number): string => {
    for (const sc of pluginScopes) {
      if (sc.paramName === ident && offset >= sc.start && offset <= sc.end) {
        return sc.scopeVar;
      }
    }
    return ident;
  };

  // Pre-pass: Express `app.set('case sensitive routing', true/false)` / `.enable(...)` / `.disable(...)`
  const setCsRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*(set|enable|disable)\s*\(/g;
  for (const sm of blanked.matchAll(setCsRe)) {
    const rec = sm[1];
    const fn = sm[2];
    if (rec === undefined || fn === undefined || sm.index === undefined) continue;
    const openP = blanked.indexOf('(', sm.index + rec.length + fn.length);
    const closeP = openP >= 0 ? findMatchingDelim(blanked, openP, '(', ')') : -1;
    if (closeP <= openP) continue;
    const sArgs = splitTopLevelArgs(raw, blanked, openP + 1, closeP);
    const key = unquoteStringLiteral(sArgs[0]?.raw ?? '')?.toLowerCase();
    if (key !== 'case sensitive routing') continue;
    const scopedRec = resolveScopedReceiver(rec, sm.index);
    if (fn === 'enable') {
      routerCaseSensitive.set(scopedRec, true);
    } else if (fn === 'disable') {
      routerCaseSensitive.set(scopedRec, false);
    } else if (fn === 'set' && sArgs[1] !== undefined) {
      const val = sArgs[1].blanked.trim();
      if (val === 'true') routerCaseSensitive.set(scopedRec, true);
      else if (val === 'false') routerCaseSensitive.set(scopedRec, false);
    }
  }

  const hasFrameworkSignal = detectedFramework !== null || routerFrameworks.size > 0;
  if (!hasFrameworkSignal) {
    return {
      file: file.path,
      framework: null,
      defaultExportVar,
      exportedVars,
      routerVars: new Set(routerFrameworks.keys()),
      routes: [],
      middlewares: [],
      mounts: [],
      pendingUses: [],
    };
  }

  const middlewares: ScopedMiddleware[] = [];
  const mounts: SubRouterMount[] = [];
  const pendingUses: PendingUseCall[] = [];
  const routes: PendingJsRoute[] = [];
  const consumedCallOffsets = new Set<number>();

  const isCaseInsensitiveFor = (receiver: string, fw: 'hono' | 'express' | 'fastify'): boolean => {
    const explicit = routerCaseSensitive.get(receiver);
    if (explicit !== undefined) return !explicit;
    return fw === 'express';
  };

  const processRouterCall = (
    receiver: string,
    methodName: string,
    openParen: number,
    closeParen: number,
    callOffset: number
  ): { continueChainReceiver: string | null; nextCursor: number } => {
    if (routes.length >= MAX_ROUTES_PER_FILE) {
      return { continueChainReceiver: null, nextCursor: closeParen + 1 };
    }
    const line = lineAtOffset(lineStarts, callOffset);
    const args = splitTopLevelArgs(raw, blanked, openParen + 1, closeParen);
    const lowerMethod = methodName.toLowerCase();

    // 0. Hono `.basePath('/prefix')`
    if (lowerMethod === 'basepath' && args.length === 1) {
      const bp = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
      if (bp !== null) {
        const prev = routerBasePaths.get(receiver) ?? '';
        routerBasePaths.set(receiver, joinRoutePaths(prev, bp));
        routerFrameworks.set(receiver, 'hono');
      }
      return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
    }

    // 1. `.use(...)` middleware or Express sub-router mount (deferred router-vs-middleware classification!)
    if (lowerMethod === 'use' && args.length >= 1) {
      const firstLiteral = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
      const pathPrefix = firstLiteral !== null ? firstLiteral : null;
      const rest = pathPrefix !== null ? args.slice(1) : args;
      const combinedSignals = emptyGuardSignals();
      const sameFileTargets: { file: string; targetVar: string }[] = [];
      const importedTargets: { file: string; targetVar: string | null }[] = [];

      for (const rawArg of rest) {
        const expanded = expandMiddlewareArg(rawArg, mwArrays);
        for (const arg of expanded) {
          const trimmedIdent = arg.blanked.trim();
          if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmedIdent)) {
            const imp = imports.get(trimmedIdent);
            if (imp !== undefined) {
              // Analyze as middleware (name + imported body) AND record as potential router target.
              mergeGuardSignals(
                combinedSignals,
                analyzeMiddlewareArg(arg, localFns, imports, fileMap, mwArrays, moduleCache)
              );
              importedTargets.push({
                file: imp.targetFile,
                targetVar: imp.importedName === 'default' ? null : imp.importedName,
              });
              continue;
            }
            if (
              trimmedIdent !== receiver &&
              (routerFrameworks.has(trimmedIdent) || routerBasePaths.has(trimmedIdent))
            ) {
              sameFileTargets.push({ file: file.path, targetVar: trimmedIdent });
              continue;
            }
          }
          mergeGuardSignals(
            combinedSignals,
            analyzeMiddlewareArg(arg, localFns, imports, fileMap, mwArrays, moduleCache)
          );
        }
      }

      pendingUses.push({
        parentFile: file.path,
        parentVar: receiver,
        line,
        pathPrefix,
        basePrefix: routerBasePaths.get(receiver) ?? '',
        signals: combinedSignals,
        sameFileTargets,
        importedTargets,
      });
      return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
    }

    // 2. Hono `.route('/prefix', subApp)`, Fastify `.route({ ... })`, or Express `.route('/path').get(...).post(...)`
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
          mergeGuardSignals(
            sig,
            analyzeMiddlewareArg(args[0], localFns, imports, fileMap, mwArrays, moduleCache)
          );
          enrichSignalsWithLocalHelpers(
            objRaw,
            objBlanked,
            localFns,
            sig,
            undefined,
            imports,
            fileMap,
            moduleCache
          );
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
                caseInsensitiveRouting: isCaseInsensitiveFor(receiver, fw),
              },
            });
          }
        }
        return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
      }

      // Case B: Hono `app.route('/api/admin', adminApp)`
      if (args.length === 2) {
        const prefix = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
        const subIdent = (args[1]?.blanked ?? '').trim();
        if (prefix !== null && /^[A-Za-z_$][A-Za-z0-9_$]*$/.test(subIdent)) {
          const basePrefix = routerBasePaths.get(receiver) ?? '';
          const fullMountPrefix = joinRoutePaths(basePrefix, prefix);
          const imp = imports.get(subIdent);
          if (imp !== undefined) {
            mounts.push({
              parentFile: file.path,
              parentVar: receiver,
              prefix: fullMountPrefix,
              targetFile: imp.targetFile,
              targetVar: imp.importedName === 'default' ? null : imp.importedName,
              line,
              signals: emptyGuardSignals(),
            });
          } else if (routerFrameworks.has(subIdent) || routerBasePaths.has(subIdent)) {
            mounts.push({
              parentFile: file.path,
              parentVar: receiver,
              prefix: fullMountPrefix,
              targetFile: file.path,
              targetVar: subIdent,
              line,
              signals: emptyGuardSignals(),
            });
          }
        }
        return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
      }

      // Case C: Express `router.route('/users').get(mw, fn).post(mw, fn)`
      if (args.length === 1) {
        const chainPath = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
        if (chainPath !== null) {
          let cursor = closeParen + 1;
          while (cursor < blanked.length) {
            while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
            if (blanked[cursor] !== '.') break;
            cursor += 1;
            while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
            const mMatch = /^([a-zA-Z]+)\s*\(/.exec(blanked.slice(cursor, cursor + 24));
            if (mMatch?.[1] === undefined) break;
            const chainMethod = mMatch[1].toLowerCase();
            if (!HTTP_METHOD_NAMES.has(chainMethod)) break;
            const cOpen = blanked.indexOf('(', cursor);
            const cClose = findMatchingDelim(blanked, cOpen, '(', ')');
            if (cClose < 0) break;
            consumedCallOffsets.add(cOpen);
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
                routerCaseSensitive,
                mwArrays,
                imports,
                fileMap,
                moduleCache
              );
              if (built !== null) routes.push({ routerVar: receiver, route: built });
            }
            cursor = cClose + 1;
          }
        }
        return { continueChainReceiver: null, nextCursor: closeParen + 1 };
      }
    }

    // 3. Fastify `.addHook('onRequest' | 'preHandler', fn)`
    if (lowerMethod === 'addhook' && args.length >= 2) {
      const hookName = unquoteStringLiteral(args[0]?.raw ?? '');
      if (hookName === 'onRequest' || hookName === 'preHandler' || hookName === 'preValidation') {
        const sig = emptyGuardSignals();
        for (const arg of args.slice(1)) {
          mergeGuardSignals(
            sig,
            analyzeMiddlewareArg(arg, localFns, imports, fileMap, mwArrays, moduleCache)
          );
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
      return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
    }

    // 4. Fastify `.register(plugin, { prefix: '/api/admin' })` (imported, same-file named, or inline!)
    if (lowerMethod === 'register' && args.length >= 1) {
      const pluginIdent = (args[0]?.blanked ?? '').trim();
      const optsRaw = args[1]?.raw ?? '';
      const prefixMatch = /\bprefix\s*:\s*(['"`][^'"`\n]{1,120}['"`])/.exec(optsRaw);
      const prefix =
        prefixMatch?.[1] !== undefined ? (unquoteStringLiteral(prefixMatch[1]) ?? '') : '';

      const inlineScopeVar = inlinePluginScopeByOpenParen.get(openParen);
      if (inlineScopeVar !== undefined) {
        mounts.push({
          parentFile: file.path,
          parentVar: receiver,
          prefix,
          targetFile: file.path,
          targetVar: inlineScopeVar,
          line,
          signals: emptyGuardSignals(),
        });
      } else if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(pluginIdent)) {
        const imp = imports.get(pluginIdent);
        if (imp !== undefined) {
          mounts.push({
            parentFile: file.path,
            parentVar: receiver,
            prefix,
            targetFile: imp.targetFile,
            targetVar: imp.importedName === 'default' ? null : imp.importedName,
            line,
            signals: emptyGuardSignals(),
          });
        } else {
          const localScope = localPluginScopeByName.get(pluginIdent);
          if (localScope !== undefined) {
            mounts.push({
              parentFile: file.path,
              parentVar: receiver,
              prefix,
              targetFile: file.path,
              targetVar: localScope,
              line,
              signals: emptyGuardSignals(),
            });
          }
        }
      }
      return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
    }

    // 5. Standard HTTP route registration: `router.get('/path', ...mw, handler)`
    if (HTTP_METHOD_NAMES.has(lowerMethod) && args.length >= 2) {
      const routePath = resolveRoutePathExpr(args[0]?.raw ?? '', stringConsts);
      if (routePath === null) {
        return { continueChainReceiver: null, nextCursor: closeParen + 1 };
      }
      if (routePath !== '' && !routePath.startsWith('/') && !routePath.startsWith('*')) {
        return { continueChainReceiver: null, nextCursor: closeParen + 1 };
      }
      // Reject obvious HTTP client calls where 2nd arg is a plain options/body object (not Fastify options+handler).
      const lastArg = args[args.length - 1];
      if (lastArg === undefined) {
        return { continueChainReceiver: null, nextCursor: closeParen + 1 };
      }
      if (args.length === 2 && lastArg.blanked.startsWith('{')) {
        return { continueChainReceiver: null, nextCursor: closeParen + 1 };
      }

      // Middleware-style `app.all('/api/*', requireAuth)` -> treat as scoped middleware instead of a route.
      if (
        lowerMethod === 'all' &&
        isMiddlewareStyleAllCall(
          routePath,
          args.slice(1),
          localFns,
          imports,
          fileMap,
          mwArrays,
          moduleCache
        )
      ) {
        const sig = emptyGuardSignals();
        for (const arg of args.slice(1)) {
          mergeGuardSignals(
            sig,
            analyzeMiddlewareArg(arg, localFns, imports, fileMap, mwArrays, moduleCache)
          );
        }
        if (sig.authGuards.length > 0 || sig.roleGuards.length > 0 || sig.referencesActorScope) {
          const basePrefix = routerBasePaths.get(receiver) ?? '';
          const effectivePrefix =
            basePrefix !== '' && !routePath.startsWith(basePrefix)
              ? joinRoutePaths(basePrefix, routePath)
              : routePath;
          middlewares.push({
            routerVar: receiver,
            line,
            pathPrefix: effectivePrefix,
            signals: sig,
          });
        }
        return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
      }

      if (routePath.startsWith('*')) {
        return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
      }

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
        routerCaseSensitive,
        mwArrays,
        imports,
        fileMap,
        moduleCache
      );
      if (built !== null) {
        routes.push({ routerVar: receiver, route: built });
      }
      return { continueChainReceiver: receiver, nextCursor: closeParen + 1 };
    }

    return { continueChainReceiver: null, nextCursor: closeParen + 1 };
  };

  const walkTrailingChain = (initialReceiver: string, startCursor: number): void => {
    let chainReceiver = initialReceiver;
    let cursor = startCursor;
    while (cursor < blanked.length) {
      while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
      if (blanked[cursor] !== '.') break;
      cursor += 1;
      while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;
      const mMatch = /^([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/.exec(blanked.slice(cursor, cursor + 40));
      if (mMatch?.[1] === undefined) break;
      const chainMethod = mMatch[1];
      const cOpen = blanked.indexOf('(', cursor);
      const cClose = cOpen >= 0 ? findMatchingDelim(blanked, cOpen, '(', ')') : -1;
      if (cClose < 0) break;
      if (consumedCallOffsets.has(cOpen)) break;
      consumedCallOffsets.add(cOpen);
      const res = processRouterCall(chainReceiver, chainMethod, cOpen, cClose, cursor);
      if (res.continueChainReceiver === null) break;
      chainReceiver = res.continueChainReceiver;
      cursor = res.nextCursor;
    }
  };

  // Pass A: Walk chained calls directly off `new Hono()...` (e.g. `new Hono().use(...).get(...).post(...)`)
  const newHonoRe = /\bnew\s+Hono(?:<[^>\n]{0,80}>)?\s*\(/g;
  for (const hm of blanked.matchAll(newHonoRe)) {
    if (hm.index === undefined) continue;
    const hOpen = blanked.indexOf('(', hm.index);
    const hClose = hOpen >= 0 ? findMatchingDelim(blanked, hOpen, '(', ')') : -1;
    if (hClose < 0) continue;

    // Identify receiver variable if assigned (`const app = new Hono()...`) or `export default new Hono()...`
    const beforeSlice = blanked.slice(Math.max(0, hm.index - 160), hm.index);
    const assignM =
      /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*(?::[^=\n]{1,120})?=\s*$/.exec(
        beforeSlice
      );
    let receiver: string;
    if (assignM?.[1] !== undefined) {
      receiver = assignM[1];
    } else if (/\bexport\s+default\s*$/.test(beforeSlice)) {
      receiver = `__default_hono_${lineAtOffset(lineStarts, hm.index)}`;
      defaultExportVar = receiver;
    } else {
      receiver = `__anon_hono_${lineAtOffset(lineStarts, hm.index)}`;
    }
    routerFrameworks.set(receiver, 'hono');
    walkTrailingChain(receiver, hClose + 1);
  }

  // Pass B: Walk chained calls off `const sub = app.basePath('/api')...`
  for (const bpa of basePathAssigns) {
    const closeP = findMatchingDelim(blanked, bpa.openParen, '(', ')');
    if (closeP > bpa.openParen) {
      consumedCallOffsets.add(bpa.openParen);
      walkTrailingChain(bpa.varName, closeP + 1);
    }
  }

  // Pass C: Scan method calls `<receiver>.<method>(...)` and walk any trailing chains!
  const callRe = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\.\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;
  for (const m of blanked.matchAll(callRe)) {
    if (routes.length >= MAX_ROUTES_PER_FILE) break;
    const rawReceiver = m[1];
    const methodName = m[2];
    if (rawReceiver === undefined || methodName === undefined || m.index === undefined) continue;
    if (NON_ROUTER_RECEIVERS.has(rawReceiver.toLowerCase())) continue;

    const openParen = blanked.indexOf('(', m.index + rawReceiver.length + methodName.length);
    if (openParen < 0 || consumedCallOffsets.has(openParen)) continue;
    const closeParen = findMatchingDelim(blanked, openParen, '(', ')');
    if (closeParen < 0) continue;

    consumedCallOffsets.add(openParen);
    const receiver = resolveScopedReceiver(rawReceiver, m.index);
    const res = processRouterCall(receiver, methodName, openParen, closeParen, m.index);
    if (res.continueChainReceiver !== null) {
      walkTrailingChain(res.continueChainReceiver, res.nextCursor);
    }
  }

  const routerVars = new Set<string>([
    ...routerFrameworks.keys(),
    ...routerBasePaths.keys(),
    ...routes.map((r) => r.routerVar),
    ...mounts.map((m) => m.parentVar),
  ]);

  return {
    file: file.path,
    framework: detectedFramework,
    defaultExportVar,
    exportedVars,
    routerVars,
    routes,
    middlewares,
    mounts,
    pendingUses,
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
  routerCaseSensitive: ReadonlyMap<string, boolean>,
  mwArrays: ReadonlyMap<string, ArgSpan[]>,
  imports?: ReadonlyMap<string, JsImportBinding>,
  fileMap?: ReadonlyMap<string, SourceFile>,
  moduleCache?: JsModuleCache
): ExtractedRoute | null {
  if (handlerAndMwArgs.length === 0) return null;
  const handlerArg = handlerAndMwArgs[handlerAndMwArgs.length - 1];
  if (handlerArg === undefined) return null;
  const mwArgs = handlerAndMwArgs.slice(0, -1);

  const signals = emptyGuardSignals();

  for (const mw of mwArgs) {
    mergeGuardSignals(
      signals,
      analyzeMiddlewareArg(mw, localFns, imports, fileMap, mwArrays, moduleCache)
    );
  }

  // Analyze final handler argument (inline callback, wrapper call, or named/imported function).
  let handlerRaw = handlerArg.raw;
  let handlerBlanked = handlerArg.blanked;
  let handlerName: string | undefined;

  if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(handlerBlanked.trim())) {
    handlerName = handlerBlanked.trim();
    const resolved = localFns.get(handlerName);
    if (resolved !== undefined) {
      handlerRaw = resolved.rawBody;
      handlerBlanked = resolved.blankedBody;
    } else if (imports !== undefined && fileMap !== undefined) {
      const imp = imports.get(handlerName);
      const impResolved =
        imp !== undefined ? resolveImportedJsFn(imp, fileMap, moduleCache) : undefined;
      if (impResolved !== undefined) {
        handlerRaw = impResolved.fn.rawBody;
        handlerBlanked = impResolved.fn.blankedBody;
      }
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
    fileMap,
    moduleCache
  );

  const basePrefix = routerBasePaths.get(receiver) ?? '';
  const fullPath = joinRoutePaths(basePrefix, routePath);
  const fw = routerFrameworks.get(receiver) ?? detectedFramework ?? 'express';
  const explicitCs = routerCaseSensitive.get(receiver);
  const caseInsensitiveRouting = explicitCs !== undefined ? !explicitCs : fw === 'express';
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
    caseInsensitiveRouting,
    ...(handlerName === undefined ? {} : { handlerName }),
  };
}

/**
 * Resolves deferred `.use()` router-vs-middleware classification, intra-file middlewares,
 * and multi-hop cross-file / intra-file router mounts (`app.use`, `app.route`, `fastify.register`)
 * recursively top-down with cycle detection.
 */
function resolveJsMounts(extractions: Map<string, JsFileExtraction>): ExtractedRoute[] {
  const resolveTargetVar = (ext: JsFileExtraction, targetVar: string | null): string | null =>
    targetVar === null ? ext.defaultExportVar : (ext.exportedVars.get(targetVar) ?? targetVar);

  // Determine whether `(file, targetVar)` actually defines routes or mounts (transitively, cycle-safe).
  const isRouterTarget = (
    targetFile: string,
    targetVar: string | null,
    seen: Set<string> = new Set()
  ): boolean => {
    const ext = extractions.get(targetFile);
    if (ext === undefined) return false;
    const resolvedVar = resolveTargetVar(ext, targetVar);
    const key = `${targetFile}\0${resolvedVar ?? '*'}`;
    if (seen.has(key)) return false;
    seen.add(key);

    if (ext.routes.some((r) => resolvedVar === null || r.routerVar === resolvedVar)) return true;
    if (ext.mounts.some((m) => resolvedVar === null || m.parentVar === resolvedVar)) return true;
    for (const u of ext.pendingUses) {
      if (resolvedVar !== null && u.parentVar !== resolvedVar) continue;
      if (u.sameFileTargets.length > 0) return true;
      for (const it of u.importedTargets) {
        if (isRouterTarget(it.file, it.targetVar, seen)) return true;
      }
    }
    return false;
  };

  // Step 1: Classify deferred `.use()` calls now that all files are extracted.
  for (const ext of extractions.values()) {
    for (const u of ext.pendingUses) {
      const confirmedTargets: { file: string; targetVar: string | null }[] = [
        ...u.sameFileTargets,
        ...u.importedTargets.filter((it) => isRouterTarget(it.file, it.targetVar)),
      ];

      if (confirmedTargets.length > 0) {
        const mountPrefix =
          u.pathPrefix !== null
            ? u.basePrefix !== '' && !u.pathPrefix.startsWith(u.basePrefix)
              ? joinRoutePaths(u.basePrefix, u.pathPrefix)
              : u.pathPrefix
            : u.basePrefix;
        for (const t of confirmedTargets) {
          ext.mounts.push({
            parentFile: u.parentFile,
            parentVar: u.parentVar,
            prefix: mountPrefix,
            targetFile: t.file,
            targetVar: t.targetVar,
            line: u.line,
            signals: u.signals,
          });
        }
      } else if (
        u.signals.authGuards.length > 0 ||
        u.signals.roleGuards.length > 0 ||
        u.signals.referencesActorScope
      ) {
        const effectivePathPrefix =
          u.pathPrefix !== null &&
          u.basePrefix !== '' &&
          u.pathPrefix !== '*' &&
          u.pathPrefix !== '/*' &&
          !u.pathPrefix.startsWith(u.basePrefix)
            ? joinRoutePaths(u.basePrefix, u.pathPrefix)
            : u.pathPrefix;
        ext.middlewares.push({
          routerVar: u.parentVar,
          line: u.line,
          pathPrefix: effectivePathPrefix,
          signals: u.signals,
        });
      }
    }
  }

  // Step 2: Apply intra-file router middlewares to routes defined on the same router variable.
  for (const ext of extractions.values()) {
    for (const pending of ext.routes) {
      for (const mw of ext.middlewares) {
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
  }

  // Step 3: Index outgoing mounts by `(parentFile, parentVar)` and identify mounted targets.
  const mountsByParent = new Map<string, SubRouterMount[]>();
  const mountedTargets = new Set<string>();
  const mountedFilesWildcard = new Set<string>();

  for (const ext of extractions.values()) {
    for (const m of ext.mounts) {
      const pKey = `${m.parentFile}\0${m.parentVar}`;
      const list = mountsByParent.get(pKey) ?? [];
      list.push(m);
      mountsByParent.set(pKey, list);

      const targetExt = extractions.get(m.targetFile);
      if (targetExt !== undefined) {
        const resolvedVar = resolveTargetVar(targetExt, m.targetVar);
        if (resolvedVar === null) {
          mountedFilesWildcard.add(m.targetFile);
        } else {
          mountedTargets.add(`${m.targetFile}\0${resolvedVar}`);
        }
      }
    }
  }

  interface MountFrame {
    parentExt: JsFileExtraction;
    parentVar: string;
    mountLine: number;
    prefix: string;
    mountSignals: GuardSignals;
  }

  const out: ExtractedRoute[] = [];
  const emittedMountedRoutes = new Set<PendingJsRoute>();

  const traverse = (
    curFile: string,
    curVar: string | null,
    frames: readonly MountFrame[],
    visiting: Set<string>
  ): void => {
    const ext = extractions.get(curFile);
    if (ext === undefined) return;
    const nodeKey = `${curFile}\0${curVar ?? '*'}`;
    if (visiting.has(nodeKey)) return;
    visiting.add(nodeKey);

    // Emit routes on this router when reached via at least one mount frame.
    if (frames.length > 0) {
      for (const pending of ext.routes) {
        if (curVar !== null && pending.routerVar !== curVar) continue;
        emittedMountedRoutes.add(pending);

        const cloned: ExtractedRoute = {
          ...pending.route,
          authGuards: [...pending.route.authGuards],
          roleGuards: [...pending.route.roleGuards],
          tenantParams: [...pending.route.tenantParams],
        };

        let curPath = cloned.path;
        let childFramework = ext.framework;
        // Walk ancestor frames bottom-up so each parent's path-scoped middleware is checked
        // against the FULL joined route path as seen by that parent!
        for (let fi = frames.length - 1; fi >= 0; fi -= 1) {
          const frame = frames[fi];
          if (frame === undefined) continue;
          if (frame.prefix !== '' && frame.prefix !== '/') {
            curPath = joinRoutePaths(frame.prefix, curPath);
          }
          for (const g of frame.mountSignals.authGuards) addUnique(cloned.authGuards, g);
          for (const g of frame.mountSignals.roleGuards) addUnique(cloned.roleGuards, g);
          if (frame.mountSignals.referencesActorScope) cloned.referencesActorScope = true;

          for (const mw of frame.parentExt.middlewares) {
            if (mw.routerVar !== frame.parentVar) continue;
            if (mw.line > 0 && mw.line > frame.mountLine) continue;
            if (mw.pathPrefix !== null && !pathMatchesMiddlewarePrefix(curPath, mw.pathPrefix)) {
              continue;
            }
            for (const g of mw.signals.authGuards) addUnique(cloned.authGuards, g);
            for (const g of mw.signals.roleGuards) addUnique(cloned.roleGuards, g);
            if (mw.signals.referencesActorScope) cloned.referencesActorScope = true;
          }

          if (frame.parentExt.framework !== null && childFramework === null) {
            cloned.framework = frame.parentExt.framework;
            childFramework = frame.parentExt.framework;
          }
        }

        cloned.path = curPath;
        cloned.normalizedPath = normalizeRoutePath(curPath);
        const pathParams = extractTenantParamsFromPathAndBody(curPath, '');
        for (const tp of pathParams) addUnique(cloned.tenantParams, tp);
        cloned.tenantParams.sort();
        out.push(cloned);
      }
    }

    // Descend into outgoing mounts from `(curFile, curVar)` (or any var in `ext` if `curVar === null`).
    const outgoing: SubRouterMount[] =
      curVar !== null ? (mountsByParent.get(`${curFile}\0${curVar}`) ?? []) : ext.mounts;

    for (const m of outgoing) {
      const targetExt = extractions.get(m.targetFile);
      if (targetExt === undefined) continue;
      const resolvedChildVar = resolveTargetVar(targetExt, m.targetVar);
      const nextFrame: MountFrame = {
        parentExt: ext,
        parentVar: m.parentVar,
        mountLine: m.line,
        prefix: m.prefix,
        mountSignals: m.signals,
      };
      traverse(m.targetFile, resolvedChildVar, [...frames, nextFrame], visiting);
    }

    visiting.delete(nodeKey);
  };

  // Start top-down DFS from every unmounted root router that owns mounts.
  for (const [pKey] of mountsByParent) {
    const sep = pKey.indexOf('\0');
    const pFile = pKey.slice(0, sep);
    const pVar = pKey.slice(sep + 1);
    if (mountedTargets.has(pKey) || mountedFilesWildcard.has(pFile)) continue;
    traverse(pFile, pVar, [], new Set<string>());
  }

  // Emit all routes not reached through a mount (top-level app routes, standalone files, or cycles).
  for (const ext of extractions.values()) {
    for (const pending of ext.routes) {
      if (!emittedMountedRoutes.has(pending)) {
        out.push(pending.route);
      }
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
  /** Optional positive path patterns when enforcement only runs inside a conditional guard. */
  scopedMatchers?: string[];
  excludedPrefixes: string[];
}

function nextWorkspaceRoot(filePath: string): string {
  const m = /^(.*?)(?:^|\/)(?:src\/)?(?:app|pages|middleware\.[jt]s|proxy\.[jt]s)/.exec(filePath);
  return (m?.[1] ?? '').replace(/\/$/, '');
}

const NEXT_MW_EXPLICIT_ENFORCEMENT_RE =
  /\b(?:auth(?:\s*\(\s*\))?\s*\.\s*protect|protect|withAuth|requireAuth(?:entication|enticated|User)?|requireAdmin|requireSuperAdmin|requireRoles?|requirePermissions?|ensureAuth(?:enticated)?|redirect)\s*\(|\b(?:status\s*:\s*40[13]|status\s*\(\s*40[13]\s*\)|401|403|Unauthorized|Forbidden)\b/i;

function extractNextMiddlewareEnforcementGuards(
  rawSlice: string,
  blankedSlice: string
): { authGuards: string[]; roleGuards: string[] } | null {
  if (!NEXT_MW_EXPLICIT_ENFORCEMENT_RE.test(blankedSlice)) return null;
  const sig = analyzeHandlerBody(rawSlice, blankedSlice);
  const redirectsToLogin =
    /\bredirect\s*\(/i.test(blankedSlice) &&
    /['"`][^'"`\n]*\/(?:login|signin|sign-in|auth|unauthorized)\b/i.test(rawSlice);
  const refusesStatus =
    /\b(?:status\s*:\s*40[13]|status\s*\(\s*40[13]\s*\)|401|403|Unauthorized|Forbidden)\b/.test(
      blankedSlice
    );
  const hasProtect = /\b(?:auth(?:\s*\(\s*\))?\s*\.\s*protect|protect)\s*\(/.test(blankedSlice);
  const hasWithAuth = /\bwithAuth\s*\(/.test(blankedSlice);

  if (hasProtect && !sig.authGuards.includes('auth.protect')) {
    addUnique(sig.authGuards, 'auth.protect');
  }
  if (hasWithAuth && !sig.authGuards.includes('withAuth')) {
    addUnique(sig.authGuards, 'withAuth');
  }
  if (
    (redirectsToLogin || refusesStatus) &&
    sig.authGuards.length === 0 &&
    sig.roleGuards.length === 0
  ) {
    addUnique(sig.authGuards, 'next-middleware-auth');
  }
  if (sig.authGuards.length === 0 && sig.roleGuards.length === 0) return null;
  return {
    authGuards: sig.authGuards.map((g) => `middleware:${g}`),
    roleGuards: sig.roleGuards.map((g) => `middleware:${g}`),
  };
}

function parseNextMiddleware(files: readonly SourceFile[]): NextMiddlewareInfo[] {
  const infos: NextMiddlewareInfo[] = [];
  const mwRe = /(?:^|\/)(?:src\/)?(?:middleware|proxy)\.[jt]s$/;

  for (const file of files) {
    if (!mwRe.test(file.path)) continue;
    const raw = file.content;
    const blanked = blankJsCode(raw);
    const codeRaw = blankJsImportStatements(raw, blanked);
    const codeBlanked = blankJsImportStatements(blanked, blanked);

    // Extract `export const config = { matcher: ... }`
    const matchers: string[] = [];
    const matcherKeyIdx = codeBlanked.search(/\bmatcher\s*:/);
    if (matcherKeyIdx >= 0) {
      const colonIdx = codeBlanked.indexOf(':', matcherKeyIdx);
      const after = raw.slice(colonIdx + 1, colonIdx + 2000);
      const trimmed = after.trimStart();
      if (trimmed.startsWith('[')) {
        const openBracket = codeBlanked.indexOf('[', colonIdx);
        const closeBracket = findMatchingDelim(codeBlanked, openBracket, '[', ']');
        if (closeBracket > openBracket) {
          const inner = raw.slice(openBracket + 1, closeBracket);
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

    // Collect Clerk `const isProtected = createRouteMatcher(['/dashboard(.*)', ...])` definitions
    const routeMatchers = new Map<string, string[]>();
    const crmRe =
      /\b(?:const|let|var)\s+([A-Za-z_$][A-Za-z0-9_$]*)\s*=\s*createRouteMatcher\s*\(\s*\[/g;
    for (const cm of codeBlanked.matchAll(crmRe)) {
      const varName = cm[1];
      if (varName === undefined || cm.index === undefined) continue;
      const openB = codeBlanked.indexOf('[', cm.index + cm[0].length - 1);
      const closeB = openB >= 0 ? findMatchingDelim(codeBlanked, openB, '[', ']') : -1;
      if (closeB > openB) {
        const pats: string[] = [];
        for (const pm of raw.slice(openB + 1, closeB).matchAll(/['"]([^'"\n]{1,200})['"]/g)) {
          if (pm[1] !== undefined && pm[1].startsWith('/')) pats.push(pm[1]);
        }
        if (pats.length > 0) routeMatchers.set(varName, pats);
      }
    }

    // Scan `if (...)` path-conditional blocks to separate early bypasses vs scoped enforcement guards.
    const excludedPrefixes: string[] = [];
    const scopedGuards: { patterns: string[]; authGuards: string[]; roleGuards: string[] }[] = [];
    const topRawChars = codeRaw.split('');
    const topBlankChars = codeBlanked.split('');

    const ifRe = /\bif\s*\(/g;
    for (const im of codeBlanked.matchAll(ifRe)) {
      if (im.index === undefined) continue;
      const condOpen = codeBlanked.indexOf('(', im.index);
      const condClose = condOpen >= 0 ? findMatchingDelim(codeBlanked, condOpen, '(', ')') : -1;
      if (condClose <= condOpen) continue;

      const condRaw = codeRaw.slice(condOpen + 1, condClose).trim();
      const condBlank = codeBlanked.slice(condOpen + 1, condClose).trim();

      // Determine if condition tests a path prefix/exact match or a `createRouteMatcher` helper.
      const matchedPatterns: string[] = [];
      let isNegated = false;

      // Positive or negated `pathname.startsWith('/foo')` / `pathname === '/foo'`
      const pathPredRe =
        /(!\s*)?(?:[A-Za-z0-9_$.]*\bpathname)\s*(?:\.\s*startsWith\s*\(\s*['"](\/[^'"\n]{0,120})['"]\s*\)|===?\s*['"](\/[^'"\n]{0,120})['"])/g;
      for (const pm of condRaw.matchAll(pathPredRe)) {
        const neg = (pm[1] ?? '').includes('!');
        const prefixPat = pm[2];
        const exactPat = pm[3];
        if (neg) isNegated = true;
        if (prefixPat !== undefined) {
          const cleanP =
            prefixPat.endsWith('/') && prefixPat.length > 1 ? prefixPat.slice(0, -1) : prefixPat;
          matchedPatterns.push(cleanP === '/' ? '/:path*' : `${cleanP}/:path*`);
        } else if (exactPat !== undefined) {
          matchedPatterns.push(exactPat);
        }
      }

      // `isProtectedRoute(req)` or `!isPublicRoute(req)`
      for (const [mVar, pats] of routeMatchers) {
        const esc = mVar.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
        const rm = new RegExp(`(!\\s*)?\\b${esc}\\s*\\(`).exec(condBlank);
        if (rm !== null) {
          if ((rm[1] ?? '').includes('!')) isNegated = true;
          matchedPatterns.push(...pats);
        }
      }

      if (matchedPatterns.length === 0) continue;

      // Locate the `if` statement body (either `{ ... }` or single statement up to `;` / `\n`).
      let bodyStart = condClose + 1;
      while (bodyStart < codeBlanked.length && /\s/.test(codeBlanked[bodyStart] ?? ''))
        bodyStart += 1;
      let bodyEnd: number;
      if (codeBlanked[bodyStart] === '{') {
        const closeBrace = findMatchingDelim(codeBlanked, bodyStart, '{', '}');
        if (closeBrace <= bodyStart) continue;
        bodyEnd = closeBrace + 1;
      } else {
        const semi = codeBlanked.indexOf(';', bodyStart);
        const nl = codeBlanked.indexOf('\n', bodyStart);
        bodyEnd =
          semi >= 0 && (nl < 0 || semi < nl)
            ? semi + 1
            : nl >= 0
              ? nl
              : Math.min(codeBlanked.length, bodyStart + 300);
      }

      const bodyRaw = codeRaw.slice(bodyStart, bodyEnd);
      const bodyBlank = codeBlanked.slice(bodyStart, bodyEnd);
      const enforcement = extractNextMiddlewareEnforcementGuards(bodyRaw, bodyBlank);

      if (!isNegated) {
        if (enforcement === null && /\breturn\s+NextResponse\.next\s*\(/.test(bodyBlank)) {
          // Early bypass: `if (pathname.startsWith('/api/public')) return NextResponse.next();`
          for (const p of matchedPatterns) {
            excludedPrefixes.push(p.replace(/\/:path\*$/, '').replace(/\(\.\*\)$/, ''));
          }
        } else if (enforcement !== null) {
          // Positive conditional enforcement: scope ONLY to `matchedPatterns` and blank from top-level!
          scopedGuards.push({
            patterns: matchedPatterns,
            authGuards: enforcement.authGuards,
            roleGuards: enforcement.roleGuards,
          });
          for (let k = im.index; k < bodyEnd; k += 1) {
            if (topRawChars[k] !== '\n') topRawChars[k] = ' ';
            if (topBlankChars[k] !== '\n') topBlankChars[k] = ' ';
          }
        }
      } else if (enforcement !== null) {
        // Negated guard: `if (!isPublicRoute(req)) await auth.protect()` -> exclude matched paths, keep global enforcement.
        for (const p of matchedPatterns) {
          excludedPrefixes.push(p.replace(/\/:path\*$/, '').replace(/\(\.\*\)$/, ''));
        }
      }
    }

    const rootPrefix = nextWorkspaceRoot(file.path);

    // Emit matcher-wide middleware info ONLY if unconditional top-level enforcement remains!
    const topEnforcement = extractNextMiddlewareEnforcementGuards(
      topRawChars.join(''),
      topBlankChars.join('')
    );
    if (topEnforcement !== null) {
      infos.push({
        rootPrefix,
        authGuards: topEnforcement.authGuards,
        roleGuards: topEnforcement.roleGuards,
        matchers,
        excludedPrefixes,
      });
    }

    // Emit scoped middleware info for each positive conditional guard block.
    for (const sg of scopedGuards) {
      infos.push({
        rootPrefix,
        authGuards: sg.authGuards,
        roleGuards: sg.roleGuards,
        matchers,
        scopedMatchers: sg.patterns,
        excludedPrefixes,
      });
    }
  }
  return infos;
}

/** Deterministic, zero-ReDoS matcher evaluator for Next.js `config.matcher` patterns. */
function nextMatcherCoversPath(pattern: string, routePath: string): boolean {
  const normRoute = normalizeRoutePath(routePath);

  // Handle negative lookahead exclusions like `/api/((?!public|health).*)` or `/((?!_next).*)`
  const negIdx = pattern.indexOf('(?!');
  if (negIdx >= 0) {
    const rawPrefix = pattern.slice(0, negIdx).replace(/\($/, '');
    let remainder = normRoute.replace(/^\/+/, '');
    if (rawPrefix !== '' && rawPrefix !== '/') {
      const normPrefix = normalizeRoutePath(rawPrefix);
      if (rawPrefix.endsWith('/')) {
        // Enforce strict `/` segment boundary: `/api/((?!public).*)` MUST NOT match `/api-internal/x` or `/api`!
        if (!normRoute.startsWith(`${normPrefix}/`)) return false;
        remainder = normRoute.slice(normPrefix.length + 1);
      } else {
        if (normRoute !== normPrefix && !normRoute.startsWith(`${normPrefix}/`)) return false;
        remainder = normRoute.slice(normPrefix.length).replace(/^\/+/, '');
      }
    }
    const closeParen = pattern.indexOf(')', negIdx + 3);
    if (closeParen > negIdx + 3) {
      const excludedWords = pattern
        .slice(negIdx + 3, closeParen)
        .split('|')
        .map((w) => w.trim().replace(/^\/+/, ''))
        .filter((w) => w !== '');
      for (const word of excludedWords) {
        if (remainder === word || remainder.startsWith(`${word}/`)) return false;
      }
    }
    return true;
  }

  // Catch-all root matchers
  if (pattern === '/:path*' || pattern === '/(.*)' || pattern === '/*' || pattern === '/') {
    return true;
  }
  if (/^\/:[A-Za-z0-9_]+\+$/.test(pattern)) {
    return normRoute !== '/';
  }

  // One-or-more wildcard tail `:path+` requires at least one segment under `base/`
  const plusTail = /\/:[A-Za-z0-9_]+\+$/;
  if (plusTail.test(pattern)) {
    const base = normalizeRoutePath(pattern.replace(plusTail, ''));
    return base === '/' ? normRoute !== '/' : normRoute.startsWith(`${base}/`);
  }

  // Zero-or-more wildcard tail `:path*`, `:slug*`, `(.*)`, `*` (with or without preceding `/` for Clerk `/dashboard(.*)`)
  const wildcardTail = /\/(?::[A-Za-z0-9_]+\*|\(\.\*\)|\*)$/;
  if (wildcardTail.test(pattern)) {
    const base = normalizeRoutePath(pattern.replace(wildcardTail, ''));
    return normRoute === base || normRoute.startsWith(`${base}/`);
  }
  if (pattern.endsWith('(.*)')) {
    const base = normalizeRoutePath(pattern.slice(0, -4));
    return base === '/' ? true : normRoute === base || normRoute.startsWith(`${base}/`);
  }

  return normalizeRoutePath(pattern) === normRoute;
}

/** Finds the exact end offset of a JS/TS expression assigned to `export const GET = ...` using delimiter balancing. */
function findJsExpressionStatementEnd(blanked: string, startIdx: number): number {
  let cursor = startIdx;
  while (cursor < blanked.length && /\s/.test(blanked[cursor] ?? '')) cursor += 1;

  let paren = 0;
  let brace = 0;
  let bracket = 0;
  const limit = Math.min(blanked.length, cursor + MAX_DELIM_SCAN);

  for (let i = cursor; i < limit; i += 1) {
    const ch = blanked[i] ?? '';
    if (ch === '(') {
      paren += 1;
      continue;
    }
    if (ch === ')') {
      paren = Math.max(0, paren - 1);
      continue;
    }
    if (ch === '{') {
      brace += 1;
      continue;
    }
    if (ch === '}') {
      brace = Math.max(0, brace - 1);
      if (paren === 0 && brace === 0 && bracket === 0) {
        let peek = i + 1;
        while (peek < limit && (blanked[peek] === ' ' || blanked[peek] === '\t')) peek += 1;
        const nextCh = blanked[peek] ?? '';
        // If not chained (`.`, `(`, `?`, `:`, `,`), stop right at the closing brace of the function/object!
        if (
          nextCh !== '.' &&
          nextCh !== '(' &&
          nextCh !== '?' &&
          nextCh !== ':' &&
          nextCh !== ','
        ) {
          return nextCh === ';' ? peek : i + 1;
        }
      }
      continue;
    }
    if (ch === '[') {
      bracket += 1;
      continue;
    }
    if (ch === ']') {
      bracket = Math.max(0, bracket - 1);
      continue;
    }

    if (paren === 0 && brace === 0 && bracket === 0) {
      if (ch === ';') return i;
      if (ch === '\n') {
        const rest = blanked.slice(i + 1, Math.min(limit, i + 80)).trimStart();
        if (
          /^(?:export\b|async\s+function\b|function\b|const\b|let\b|var\b|class\b|type\b|interface\b)/.test(
            rest
          )
        ) {
          return i;
        }
      }
    }
  }
  return limit;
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
  middlewares: readonly NextMiddlewareInfo[],
  fileMap: ReadonlyMap<string, SourceFile>,
  moduleCache?: JsModuleCache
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
      if (!mw.matchers.some((pat) => nextMatcherCoversPath(pat, route.path))) continue;
      if (
        mw.scopedMatchers !== undefined &&
        !mw.scopedMatchers.some((pat) => nextMatcherCoversPath(pat, route.path))
      ) {
        continue;
      }
      for (const g of mw.authGuards) addUnique(route.authGuards, g);
      for (const g of mw.roleGuards) addUnique(route.roleGuards, g);
    }
  };

  for (const file of files) {
    const appPath = nextRoutePathFromAppFile(file.path);
    if (appPath !== null) {
      const raw = file.content;
      const blanked = blankJsCode(raw);
      const lineStarts = buildLineIndex(raw);
      const lines = raw.split('\n');
      const imports = parseJsRelativeImports(file.path, raw, fileMap, blanked);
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
        enrichSignalsWithLocalHelpers(
          bodyRaw,
          bodyBlanked,
          localFns,
          sig,
          method,
          imports,
          fileMap,
          moduleCache
        );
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

      // 2. `export const GET = withAuth(async (req) => ...)` or `export const POST = postHandler`
      for (const m of blanked.matchAll(
        /\bexport\s+(?:const|let)\s+(GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD)\s*(?::[^=\n]{1,80})?=/g
      )) {
        const method = m[1] as HttpMethod | undefined;
        if (method === undefined || m.index === undefined || foundMethods.has(method)) continue;
        foundMethods.add(method);
        const line = lineAtOffset(lineStarts, m.index);
        const eqIdx = blanked.indexOf('=', m.index);
        const endIdx = findJsExpressionStatementEnd(blanked, eqIdx + 1);
        let exprRaw = raw.slice(eqIdx + 1, endIdx);
        let exprBlanked = blanked.slice(eqIdx + 1, endIdx);

        const sig = analyzeMiddlewareExpr(exprRaw, exprBlanked);
        const trimmedExpr = exprBlanked.trim();
        let resolvedName: string | undefined = method;

        // Resolve bare identifier RHS (`export const POST = postHandler`) via `localFns` or `imports`
        if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(trimmedExpr)) {
          resolvedName = trimmedExpr;
          const fnInfo = localFns.get(trimmedExpr);
          if (fnInfo !== undefined) {
            exprRaw = fnInfo.rawBody;
            exprBlanked = fnInfo.blankedBody;
          } else {
            const imp = imports.get(trimmedExpr);
            const impResolved =
              imp !== undefined ? resolveImportedJsFn(imp, fileMap, moduleCache) : undefined;
            if (impResolved !== undefined) {
              exprRaw = impResolved.fn.rawBody;
              exprBlanked = impResolved.fn.blankedBody;
            }
          }
        } else {
          // Also resolve identifier arguments inside wrapper HOF calls (`withAuth(postHandler)`)
          const openP = exprBlanked.indexOf('(');
          const closeP = openP >= 0 ? findMatchingDelim(exprBlanked, openP, '(', ')') : -1;
          if (closeP > openP) {
            const wArgs = splitTopLevelArgs(exprRaw, exprBlanked, openP + 1, closeP);
            for (const wa of wArgs) {
              const ident = wa.blanked.trim();
              if (/^[A-Za-z_$][A-Za-z0-9_$]*$/.test(ident)) {
                resolveIdentifierSignals(ident, localFns, imports, fileMap, moduleCache, sig);
              }
            }
          }
        }

        mergeGuardSignals(sig, analyzeHandlerBody(exprRaw, exprBlanked));
        enrichSignalsWithLocalHelpers(
          exprRaw,
          exprBlanked,
          localFns,
          sig,
          resolvedName,
          imports,
          fileMap,
          moduleCache
        );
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
          let bodyRaw = fnInfo?.rawBody ?? '';
          let bodyBlanked = fnInfo?.blankedBody ?? '';
          if (fnInfo === undefined) {
            const imp = imports.get(local);
            const impResolved =
              imp !== undefined ? resolveImportedJsFn(imp, fileMap, moduleCache) : undefined;
            if (impResolved !== undefined) {
              bodyRaw = impResolved.fn.rawBody;
              bodyBlanked = impResolved.fn.blankedBody;
            }
          }
          const sig = analyzeHandlerBody(bodyRaw, bodyBlanked);
          enrichSignalsWithLocalHelpers(
            bodyRaw,
            bodyBlanked,
            localFns,
            sig,
            local,
            imports,
            fileMap,
            moduleCache
          );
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
      const imports = parseJsRelativeImports(file.path, raw, fileMap, blanked);
      const localFns = collectJsFunctions(raw, blanked, lineStarts);
      const codeRaw = blankJsImportStatements(raw, blanked);
      const codeBlanked = blankJsImportStatements(blanked, blanked);
      const defIdx = codeBlanked.search(/\bexport\s+default\b/);
      if (defIdx < 0) continue;
      const line = lineAtOffset(lineStarts, defIdx);
      const sig = analyzeMiddlewareExpr(codeRaw.slice(defIdx), codeBlanked.slice(defIdx));
      mergeGuardSignals(sig, analyzeHandlerBody(codeRaw, codeBlanked));
      enrichSignalsWithLocalHelpers(
        codeRaw,
        codeBlanked,
        localFns,
        sig,
        undefined,
        imports,
        fileMap,
        moduleCache
      );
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
        tenantParams: extractTenantParamsFromPathAndBody(pagesPath, codeRaw),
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
  parentVar: string;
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

interface PyFnInfo {
  sigText: string;
  rawBody: string;
  codeBody: string;
}

interface PyImportBinding {
  targetFile: string;
  origName: string; // '__module__' when importing a module itself
}

interface ParsedPyModuleCacheEntry {
  fns: Map<string, PyFnInfo>;
  varInits: Map<string, string>;
  imports: Map<string, PyImportBinding>;
}

type PyModuleCache = Map<string, ParsedPyModuleCacheEntry>;

function readPythonBalancedBlock(
  codeLines: readonly string[],
  startIdx: number
): { text: string; endIdx: number } {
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

function parsePythonImports(
  filePath: string,
  codeLines: readonly string[],
  fileMap: ReadonlyMap<string, SourceFile>
): Map<string, PyImportBinding> {
  const pyImports = new Map<string, PyImportBinding>();

  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = codeLines[i] ?? '';
    // `from .routers.admin import router as admin_router` (single or multi-line `(...)`)
    const fromRe = /^\s*from\s+(\.{0,3}[A-Za-z0-9_.]*)\s+import\s+(.+)$/.exec(cl);
    if (fromRe?.[1] !== undefined && fromRe[2] !== undefined) {
      const modSpec = fromRe[1];
      let itemsStr = fromRe[2];
      if (itemsStr.includes('(')) {
        const blk = readPythonBalancedBlock(codeLines, i);
        const openP = blk.text.indexOf('(');
        const closeP = blk.text.lastIndexOf(')');
        if (openP >= 0 && closeP > openP) {
          itemsStr = blk.text.slice(openP + 1, closeP);
        }
        i = blk.endIdx;
      }
      const modFile = resolvePythonImport(filePath, modSpec, fileMap);
      for (const item of itemsStr.split(',')) {
        const cleaned = item.trim();
        if (cleaned === '') continue;
        const parts = cleaned.split(/\s+as\s+/);
        const orig = (parts[0] ?? '').trim();
        const local = (parts[1] ?? orig).trim();
        if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(local) || !/^[A-Za-z_][A-Za-z0-9_]*$/.test(orig)) {
          continue;
        }
        // Check if `from .routers import admin` resolves to submodule `routers/admin.py` first!
        const submodSpec = modSpec.endsWith('.') ? `${modSpec}${orig}` : `${modSpec}.${orig}`;
        const submodFile = resolvePythonImport(filePath, submodSpec, fileMap);
        if (submodFile !== undefined) {
          pyImports.set(local, { targetFile: submodFile, origName: '__module__' });
        } else if (modFile !== undefined) {
          pyImports.set(local, { targetFile: modFile, origName: orig });
        }
      }
      continue;
    }

    // `import routers.admin as admin` or `import routers.admin`
    const impRe = /^\s*import\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\s*$/.exec(cl);
    if (impRe?.[1] !== undefined) {
      const modPath = impRe[1];
      const alias = impRe[2] ?? modPath;
      const targetFile = resolvePythonImport(filePath, modPath, fileMap);
      if (targetFile !== undefined) {
        pyImports.set(alias, { targetFile, origName: '__module__' });
      }
    }
  }

  return pyImports;
}

function collectPythonModuleInfo(
  file: SourceFile,
  fileMap: ReadonlyMap<string, SourceFile>
): ParsedPyModuleCacheEntry {
  const lines = file.content.split('\n');
  const codeLines = lines.map(stripPythonComment);
  const fns = new Map<string, PyFnInfo>();
  const varInits = new Map<string, string>();
  const imports = parsePythonImports(file.path, codeLines, fileMap);

  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = codeLines[i] ?? '';
    const defMatch = /^\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(cl);
    if (defMatch?.[1] !== undefined) {
      const fnName = defMatch[1];
      const defIndent = indentOf(cl);
      const sigBlock = readPythonBalancedBlock(codeLines, i);
      const rawBodyLines: string[] = [];
      const codeBodyLines: string[] = [];
      let endBody = sigBlock.endIdx + 1;
      while (endBody < codeLines.length) {
        const rawLine = lines[endBody] ?? '';
        const cLine = codeLines[endBody] ?? '';
        if (rawLine.trim() !== '' && indentOf(rawLine) <= defIndent) break;
        rawBodyLines.push(rawLine);
        codeBodyLines.push(cLine);
        endBody += 1;
      }
      fns.set(fnName, {
        sigText: sigBlock.text,
        rawBody: rawBodyLines.join('\n'),
        codeBody: codeBodyLines.join('\n'),
      });
      continue;
    }

    // Module-level variable initializers (e.g. `oauth2_scheme = OAuth2PasswordBearer(...)`)
    if (indentOf(cl) === 0) {
      const assignM = /^([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/.exec(cl);
      if (assignM?.[1] !== undefined && assignM[2] !== undefined) {
        const blk = readPythonBalancedBlock(codeLines, i);
        const eqIdx = blk.text.indexOf('=');
        if (eqIdx >= 0) varInits.set(assignM[1], blk.text.slice(eqIdx + 1).trim());
      }
    }
  }

  return { fns, varInits, imports };
}

function getCachedPyModule(
  targetFile: string,
  fileMap: ReadonlyMap<string, SourceFile>,
  pyCache?: PyModuleCache
): ParsedPyModuleCacheEntry | undefined {
  const hit = pyCache?.get(targetFile);
  if (hit !== undefined) return hit;
  const f = fileMap.get(targetFile);
  if (f === undefined) return undefined;
  const parsed = collectPythonModuleInfo(f, fileMap);
  pyCache?.set(targetFile, parsed);
  return parsed;
}

function analyzePythonBodyAuth(rawBody: string, codeBody: string): GuardSignals {
  const sig = analyzeHandlerBody(rawBody, codeBody);
  // PyJWT `jwt.decode(token, SECRET, ...)` verifies signature unless `verify_signature` is False.
  if (/\bjwt\.decode\s*\(/.test(codeBody) && !/verify_signature['"]?\s*:\s*False/i.test(codeBody)) {
    addUnique(sig.authGuards, 'jwt.decode');
  }
  // FastAPI/Flask explicit auth refusal in a dependency/before_request helper:
  // `HTTPException(status_code=401)` / `abort(401)` paired with credential/token/session/user check.
  const pyRefuses =
    /\b(?:HTTPException\s*\([^)\n]*(?:40[13]|UNAUTHORIZED|FORBIDDEN)|abort\s*\(\s*40[13]\s*\))/.test(
      codeBody
    );
  const pyChecksAuth =
    /\b(?:token|jwt|bearer|api_?key|authorization|session|current_user|user|credentials|hmac|signature|secret)\b/i.test(
      codeBody
    );
  if (pyRefuses && pyChecksAuth && sig.authGuards.length === 0) {
    addUnique(sig.authGuards, 'python-auth-check');
  }
  return sig;
}

function resolvePythonSymbol(
  symExpr: string,
  curMod: ParsedPyModuleCacheEntry,
  fileMap: ReadonlyMap<string, SourceFile>,
  pyCache?: PyModuleCache
): { fn?: PyFnInfo; varInit?: string; ownerMod: ParsedPyModuleCacheEntry } | undefined {
  // Dotted expression `mod.symbol` (e.g. `auth.get_viewer` or `security.oauth2_scheme`)
  const dotIdx = symExpr.lastIndexOf('.');
  if (dotIdx > 0) {
    const modAlias = symExpr.slice(0, dotIdx);
    const attrName = symExpr.slice(dotIdx + 1);
    const imp = curMod.imports.get(modAlias);
    if (imp !== undefined) {
      const targetMod = getCachedPyModule(imp.targetFile, fileMap, pyCache);
      if (targetMod !== undefined) {
        const fn = targetMod.fns.get(attrName);
        const varInit = targetMod.varInits.get(attrName);
        if (fn !== undefined || varInit !== undefined) {
          return {
            ...(fn === undefined ? {} : { fn }),
            ...(varInit === undefined ? {} : { varInit }),
            ownerMod: targetMod,
          };
        }
      }
    }
    return undefined;
  }

  // Local function or variable initializer
  const localFn = curMod.fns.get(symExpr);
  const localVar = curMod.varInits.get(symExpr);
  if (localFn !== undefined || localVar !== undefined) {
    return {
      ...(localFn === undefined ? {} : { fn: localFn }),
      ...(localVar === undefined ? {} : { varInit: localVar }),
      ownerMod: curMod,
    };
  }

  // Direct imported symbol (`from .deps import get_viewer`)
  const imp = curMod.imports.get(symExpr);
  if (imp !== undefined && imp.origName !== '__module__') {
    const targetMod = getCachedPyModule(imp.targetFile, fileMap, pyCache);
    if (targetMod !== undefined) {
      const fn = targetMod.fns.get(imp.origName);
      const varInit = targetMod.varInits.get(imp.origName);
      if (fn !== undefined || varInit !== undefined) {
        return {
          ...(fn === undefined ? {} : { fn }),
          ...(varInit === undefined ? {} : { varInit }),
          ownerMod: targetMod,
        };
      }
    }
  }
  return undefined;
}

function analyzePythonDeps(
  text: string,
  curMod: ParsedPyModuleCacheEntry,
  fileMap: ReadonlyMap<string, SourceFile>,
  pyCache?: PyModuleCache,
  depth = 0
): GuardSignals {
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
      if (/scopes\s*=\s*[([{][^\]})]+/.test(text)) {
        addUnique(sig.roleGuards, `Security(${dep})`);
      }
    }
    // Inspect local/imported Python `def` body and variable initializer (e.g. `oauth2_scheme = OAuth2PasswordBearer(...)`)
    if (depth < 2) {
      const resolved = resolvePythonSymbol(dep, curMod, fileMap, pyCache);
      if (resolved !== undefined) {
        if (resolved.varInit !== undefined) {
          mergeGuardSignals(sig, analyzeMiddlewareExpr(resolved.varInit, resolved.varInit));
        }
        if (resolved.fn !== undefined) {
          mergeGuardSignals(sig, analyzePythonBodyAuth(resolved.fn.rawBody, resolved.fn.codeBody));
          // Recurse into chained `Depends(...)` inside the dependency function's signature!
          mergeGuardSignals(
            sig,
            analyzePythonDeps(resolved.fn.sigText, resolved.ownerMod, fileMap, pyCache, depth + 1)
          );
        }
      }
    }
  }

  // Also inspect custom Flask decorator functions (`@my_gate`) when defined locally or imported.
  if (depth < 2 && text.trimStart().startsWith('@')) {
    const decM = /^@([A-Za-z_][A-Za-z0-9_.]*)/.exec(text.trimStart());
    const decName = decM?.[1];
    if (decName !== undefined) {
      const resolved = resolvePythonSymbol(decName, curMod, fileMap, pyCache);
      if (resolved?.fn !== undefined) {
        mergeGuardSignals(sig, analyzePythonBodyAuth(resolved.fn.rawBody, resolved.fn.codeBody));
      }
    }
  }

  mergeGuardSignals(sig, analyzeMiddlewareExpr(text, text));
  return sig;
}

function extractPythonFileRaw(
  file: SourceFile,
  fileMap: ReadonlyMap<string, SourceFile>,
  pyCache?: PyModuleCache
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

  const curMod =
    getCachedPyModule(file.path, fileMap, pyCache) ?? collectPythonModuleInfo(file, fileMap);
  const pyImports = curMod.imports;

  // Detect FastAPI(), APIRouter(...), Flask(...), Blueprint(...)
  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = codeLines[i] ?? '';
    const initMatch =
      /^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(FastAPI|APIRouter|Flask|Blueprint)\s*\(/.exec(cl);
    if (initMatch?.[1] !== undefined && initMatch[2] !== undefined) {
      const varName = initMatch[1];
      const ctor = initMatch[2];
      const block = readPythonBalancedBlock(codeLines, i).text;
      const fw: 'fastapi' | 'flask' =
        ctor === 'FastAPI' || ctor === 'APIRouter' ? 'fastapi' : 'flask';
      const prefixMatch = /\b(?:prefix|url_prefix)\s*=\s*['"]([^'"\n]{1,150})['"]/.exec(block);
      const prefix = prefixMatch?.[1] ?? '';
      const sig = analyzePythonDeps(block, curMod, fileMap, pyCache);
      routers.set(varName, { framework: fw, prefix, signals: sig });
    }

    // Detect `app.include_router(admin_router | admin.router, prefix=..., dependencies=[...])`
    // or `app.register_blueprint(bp | mod.bp, url_prefix=...)`
    const mountMatch =
      /\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(include_router|register_blueprint)\s*\(/.exec(cl);
    if (mountMatch?.[1] !== undefined) {
      const parentVar = mountMatch[1];
      const block = readPythonBalancedBlock(codeLines, i).text;
      const openIdx = block.indexOf('(');
      const closeIdx = block.lastIndexOf(')');
      if (openIdx >= 0 && closeIdx > openIdx) {
        const inner = block.slice(openIdx + 1, closeIdx);
        const firstArgMatch = /^\s*([A-Za-z_][A-Za-z0-9_.]*)/.exec(inner);
        const targetExpr = firstArgMatch?.[1] ?? '';
        const prefixMatch = /\b(?:prefix|url_prefix)\s*=\s*['"]([^'"\n]{1,150})['"]/.exec(inner);
        const prefix = prefixMatch?.[1] ?? '';
        const sig = analyzePythonDeps(inner, curMod, fileMap, pyCache);

        const dotIdx = targetExpr.lastIndexOf('.');
        if (dotIdx > 0) {
          // Dotted module reference: `admin.router` or `routers.admin.router`
          const modAlias = targetExpr.slice(0, dotIdx);
          const attrName = targetExpr.slice(dotIdx + 1);
          const modImp = pyImports.get(modAlias);
          const targetFile =
            modImp?.targetFile ?? resolvePythonImport(file.path, modAlias, fileMap);
          if (targetFile !== undefined && attrName !== '') {
            mounts.push({
              parentFile: file.path,
              parentVar,
              targetFile,
              targetVar: attrName,
              prefix,
              signals: sig,
            });
          }
        } else {
          const imp = pyImports.get(targetExpr);
          if (imp !== undefined && imp.origName !== '__module__') {
            mounts.push({
              parentFile: file.path,
              parentVar,
              targetFile: imp.targetFile,
              targetVar: imp.origName,
              prefix,
              signals: sig,
            });
          } else if (routers.has(targetExpr)) {
            mounts.push({
              parentFile: file.path,
              parentVar,
              targetFile: file.path,
              targetVar: targetExpr,
              prefix,
              signals: sig,
            });
          }
        }
      }
    }
  }

  // First pass: collect Flask `@app.before_request` / `@bp.before_request` hooks
  for (let i = 0; i < codeLines.length; i += 1) {
    const cl = (codeLines[i] ?? '').trim();
    const beforeMatch = /^@([A-Za-z_][A-Za-z0-9_]*)\.before_request\b/.exec(cl);
    if (beforeMatch?.[1] !== undefined) {
      const rVar = beforeMatch[1];
      let j = i + 1;
      while (j < codeLines.length && !/^\s*(?:async\s+)?def\s+/.test(codeLines[j] ?? '')) {
        j += 1;
      }
      if (j < codeLines.length) {
        const defIndent = indentOf(codeLines[j] ?? '');
        const rawBodyLines: string[] = [];
        const codeBodyLines: string[] = [];
        for (let k = j + 1; k < codeLines.length; k += 1) {
          const cLine = codeLines[k] ?? '';
          const rLine = lines[k] ?? '';
          if (cLine.trim() === '') continue;
          if (indentOf(cLine) <= defIndent) break;
          rawBodyLines.push(rLine);
          codeBodyLines.push(cLine);
        }
        const rawBody = rawBodyLines.join('\n');
        const codeBody = codeBodyLines.join('\n');
        const sig = analyzePythonBodyAuth(rawBody, codeBody);
        // Resolve 1-hop helper calls inside `before_request`
        for (const cm of codeBody.matchAll(/\b([A-Za-z_][A-Za-z0-9_.]*)\s*\(/g)) {
          const callee = cm[1] ?? '';
          if (callee === '') continue;
          const resolved = resolvePythonSymbol(callee, curMod, fileMap, pyCache);
          if (resolved?.fn !== undefined) {
            mergeGuardSignals(
              sig,
              analyzePythonBodyAuth(resolved.fn.rawBody, resolved.fn.codeBody)
            );
          }
        }
        const existing = routers.get(rVar) ?? {
          framework: 'flask' as const,
          prefix: '',
          signals: emptyGuardSignals(),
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
      const block = readPythonBalancedBlock(codeLines, cursor);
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
    const sigBlock = readPythonBalancedBlock(codeLines, cursor);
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
    const decSignals = emptyGuardSignals();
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
          // Support list `[...]`, tuple `(...)`, and set `{...}` in Flask/FastAPI `methods=...`
          const methodsMatch = /\bmethods\s*=\s*[([{]([^\]})]{1,120})[\]})]/.exec(dec.text);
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
        mergeGuardSignals(decSignals, analyzePythonDeps(dec.text, curMod, fileMap, pyCache));
      }
    }

    if (routeDecs.length > 0) {
      const rawBody = rawBodyLines.join('\n');
      const codeBody = codeBodyLines.join('\n');
      const bodySignals = analyzePythonBodyAuth(rawBody, codeBody);
      const sigDeps = analyzePythonDeps(sigBlock.text, curMod, fileMap, pyCache);

      for (const rd of routeDecs) {
        const routerMeta = routers.get(rd.routerVar);
        const decDeps = analyzePythonDeps(rd.decText, curMod, fileMap, pyCache);
        const combined = emptyGuardSignals();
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

/** Propagates multi-hop FastAPI `include_router` & Flask `register_blueprint` mounts recursively top-down. */
function resolvePythonMounts(extractions: Map<string, PyFileExtraction>): ExtractedRoute[] {
  const mountsByParent = new Map<string, PyMount[]>();
  const mountedTargets = new Set<string>();

  for (const ext of extractions.values()) {
    for (const m of ext.mounts) {
      const pKey = `${m.parentFile}\0${m.parentVar}`;
      const list = mountsByParent.get(pKey) ?? [];
      list.push(m);
      mountsByParent.set(pKey, list);
      mountedTargets.add(`${m.targetFile}\0${m.targetVar}`);
    }
  }

  interface PyMountFrame {
    prefix: string;
    signals: GuardSignals;
  }

  const out: ExtractedRoute[] = [];
  const emittedMountedRoutes = new Set<{ routerVar: string; route: ExtractedRoute }>();

  const traverse = (
    curFile: string,
    curVar: string,
    frames: readonly PyMountFrame[],
    visiting: Set<string>
  ): void => {
    const ext = extractions.get(curFile);
    if (ext === undefined) return;
    const nodeKey = `${curFile}\0${curVar}`;
    if (visiting.has(nodeKey)) return;
    visiting.add(nodeKey);

    if (frames.length > 0) {
      for (const pending of ext.routes) {
        if (pending.routerVar !== curVar) continue;
        emittedMountedRoutes.add(pending);

        const cloned: ExtractedRoute = {
          ...pending.route,
          authGuards: [...pending.route.authGuards],
          roleGuards: [...pending.route.roleGuards],
          tenantParams: [...pending.route.tenantParams],
        };

        let curPath = cloned.path;
        for (let fi = frames.length - 1; fi >= 0; fi -= 1) {
          const frame = frames[fi];
          if (frame === undefined) continue;
          if (frame.prefix !== '' && frame.prefix !== '/') {
            curPath = joinRoutePaths(frame.prefix, curPath);
          }
          for (const g of frame.signals.authGuards) addUnique(cloned.authGuards, g);
          for (const g of frame.signals.roleGuards) addUnique(cloned.roleGuards, g);
          if (frame.signals.referencesActorScope) cloned.referencesActorScope = true;
        }

        cloned.path = curPath;
        cloned.normalizedPath = normalizeRoutePath(curPath);
        const pathParams = extractTenantParamsFromPathAndBody(curPath, '');
        for (const tp of pathParams) addUnique(cloned.tenantParams, tp);
        cloned.tenantParams.sort();
        out.push(cloned);
      }
    }

    const parentMeta = ext.routers.get(curVar);
    const outgoing = mountsByParent.get(nodeKey) ?? [];
    for (const m of outgoing) {
      const combinedMountSignals = emptyGuardSignals();
      if (parentMeta !== undefined) mergeGuardSignals(combinedMountSignals, parentMeta.signals);
      mergeGuardSignals(combinedMountSignals, m.signals);
      const combinedPrefix = joinRoutePaths(parentMeta?.prefix ?? '', m.prefix);
      traverse(
        m.targetFile,
        m.targetVar,
        [...frames, { prefix: combinedPrefix, signals: combinedMountSignals }],
        visiting
      );
    }

    visiting.delete(nodeKey);
  };

  // Start DFS from every unmounted root app/router that mounts child routers.
  for (const [pKey] of mountsByParent) {
    if (mountedTargets.has(pKey)) continue;
    const sep = pKey.indexOf('\0');
    traverse(pKey.slice(0, sep), pKey.slice(sep + 1), [], new Set<string>());
  }

  // Emit all unmounted routes (top-level app routes, standalone routers, or cycles).
  for (const ext of extractions.values()) {
    for (const pending of ext.routes) {
      if (!emittedMountedRoutes.has(pending)) {
        out.push(pending.route);
      }
    }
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
  publicEdgeFunctions: ReadonlySet<string>,
  moduleCache?: JsModuleCache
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

      // Strip complete ES import statements (including multi-line imports!) BEFORE analyzing body
      // or testing `refRe`, so unused imported auth helpers can NEVER suppress findings.
      const codeNoImportsRaw = blankJsImportStatements(raw, blanked);
      const codeNoImportsBlanked = blankJsImportStatements(blanked, blanked);

      const signals = analyzeHandlerBody(codeNoImportsRaw, codeNoImportsBlanked);
      enrichSignalsWithLocalHelpers(
        codeNoImportsRaw,
        codeNoImportsBlanked,
        localFns,
        signals,
        undefined,
        undefined,
        undefined,
        moduleCache
      );

      // Follow 1-level relative imports (e.g. `../_shared/auth.ts`) ONLY for symbols actually referenced in executable code.
      const imports = parseJsRelativeImports(entryPath, raw, fileMap, blanked);
      for (const [localSym, binding] of imports) {
        const refRe = new RegExp(`\\b${localSym.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}\\b`);
        if (!refRe.test(codeNoImportsBlanked)) continue;

        const resolved = resolveImportedJsFn(binding, fileMap, moduleCache);
        if (resolved !== undefined) {
          mergeGuardSignals(
            signals,
            analyzeHandlerBody(resolved.fn.rawBody, resolved.fn.blankedBody)
          );
          enrichSignalsWithLocalHelpers(
            resolved.fn.rawBody,
            resolved.fn.blankedBody,
            resolved.mod.localFns,
            signals,
            binding.importedName
          );
        } else {
          // Fallback: check if the imported symbol name itself is a known auth/role guard.
          const symToCheck = binding.importedName === 'default' ? localSym : binding.importedName;
          mergeGuardSignals(signals, analyzeMiddlewareExpr(symToCheck, symToCheck));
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
      const serveIdx = codeNoImportsBlanked.search(/\b(?:Deno\.)?serve\s*\(/);
      const defaultExportIdx = codeNoImportsBlanked.search(/\bexport\s+default\b/);
      const line =
        serveIdx >= 0
          ? lineAtOffset(lineStarts, serveIdx)
          : defaultExportIdx >= 0
            ? lineAtOffset(lineStarts, defaultExportIdx)
            : 1;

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
  const jsModuleCache: JsModuleCache = new Map();
  const pyModuleCache: PyModuleCache = new Map();

  const jsExtractions = new Map<string, JsFileExtraction>();
  const pyExtractions = new Map<string, PyFileExtraction>();

  for (const file of filtered) {
    // Skip Next.js route/pages API files and Supabase edge function files from generic JS router pass
    // (they are handled by their dedicated extractors with middleware & config.toml awareness).
    const isNextAppRoute = /(?:^|\/)(?:src\/)?app\/.*\/route\.[jt]sx?$/.test(file.path);
    const isNextPagesApi = /(?:^|\/)(?:src\/)?pages\/api\/.+\.[jt]sx?$/.test(file.path);
    const isSupabaseFn = /(?:^|\/)supabase\/functions\//.test(file.path);

    if (JS_EXT_RE.test(file.path) && !isNextAppRoute && !isNextPagesApi && !isSupabaseFn) {
      const ext = extractJsFileRaw(file, fileMap, jsModuleCache);
      if (
        ext.routes.length > 0 ||
        ext.mounts.length > 0 ||
        ext.middlewares.length > 0 ||
        ext.pendingUses.length > 0
      ) {
        jsExtractions.set(file.path, ext);
      }
    } else if (file.path.endsWith('.py')) {
      const ext = extractPythonFileRaw(file, fileMap, pyModuleCache);
      if (ext.routes.length > 0 || ext.mounts.length > 0 || ext.routers.size > 0) {
        pyExtractions.set(file.path, ext);
      }
    }
  }

  const nextMiddlewares = parseNextMiddleware(filtered);
  const allRoutes: ExtractedRoute[] = [
    ...resolveJsMounts(jsExtractions),
    ...extractNextJsRoutes(filtered, nextMiddlewares, fileMap, jsModuleCache),
    ...resolvePythonMounts(pyExtractions),
    ...extractPolyglotRoutes(filtered),
    ...extractSupabaseEdgeRoutes(filtered, fileMap, publicEdgeFunctions, jsModuleCache),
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
