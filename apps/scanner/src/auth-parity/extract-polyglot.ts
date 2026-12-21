// Polyglot route, middleware, auth-guard, role-guard, and tenant-scoping extractors
// for Django (urls.py + views.py / DRF), Go (chi, gin, net/http), and Rust (axum, actix-web).
//
// Zero external dependencies. Linear O(n) blanking and bounded delimiter scanning (zero ReDoS).
// Pure ASCII source.

import type { ExtractedRoute, HttpMethod, RouteFramework, SourceFile } from './extract-routes.js';
import { joinRoutePaths, normalizeRoutePath } from './extract-routes.js';

const MAX_ROUTES_PER_FILE = 500;
const MAX_SCAN_SPAN = 120_000;

interface PolyglotSignals {
  authGuards: string[];
  roleGuards: string[];
  explicitPublic: boolean;
  referencesActorScope: boolean;
  performsDataMutationOrRead: boolean;
}

function emptySignals(): PolyglotSignals {
  return {
    authGuards: [],
    roleGuards: [],
    explicitPublic: false,
    referencesActorScope: false,
    performsDataMutationOrRead: false,
  };
}

function addUnique(list: string[], value: string): void {
  if (value !== '' && !list.includes(value)) list.push(value);
}

function mergeSignals(target: PolyglotSignals, src: PolyglotSignals): void {
  for (const g of src.authGuards) addUnique(target.authGuards, g);
  for (const g of src.roleGuards) addUnique(target.roleGuards, g);
  if (src.explicitPublic) target.explicitPublic = true;
  if (src.referencesActorScope) target.referencesActorScope = true;
  if (src.performsDataMutationOrRead) target.performsDataMutationOrRead = true;
}

function buildLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAt(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, lo);
}

function findMatchingDelim(
  blanked: string,
  openIdx: number,
  openCh: string,
  closeCh: string
): number {
  if (blanked[openIdx] !== openCh) return -1;
  let depth = 0;
  const limit = Math.min(blanked.length, openIdx + MAX_SCAN_SPAN);
  for (let i = openIdx; i < limit; i += 1) {
    const ch = blanked[i];
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function splitTopLevelArgs(raw: string, blanked: string): { raw: string; blanked: string }[] {
  const out: { raw: string; blanked: string }[] = [];
  let paren = 0;
  let brace = 0;
  let bracket = 0;
  let start = 0;
  for (let i = 0; i < blanked.length; i += 1) {
    const ch = blanked[i];
    if (ch === '(') paren += 1;
    else if (ch === ')') paren = Math.max(0, paren - 1);
    else if (ch === '{') brace += 1;
    else if (ch === '}') brace = Math.max(0, brace - 1);
    else if (ch === '[') bracket += 1;
    else if (ch === ']') bracket = Math.max(0, bracket - 1);
    else if (ch === ',' && paren === 0 && brace === 0 && bracket === 0) {
      out.push({
        raw: raw.slice(start, i).trim(),
        blanked: blanked.slice(start, i).trim(),
      });
      start = i + 1;
    }
  }
  if (start < raw.length) {
    const tailRaw = raw.slice(start).trim();
    if (tailRaw.length > 0) {
      out.push({ raw: tailRaw, blanked: blanked.slice(start).trim() });
    }
  }
  return out;
}

const TENANT_PARAM_RE =
  /^(?:org|organization|tenant|project|account|workspace|team|company|customer|user|member|owner|invoice|billing|order|document|doc|secret|key|case|report|record|item|resource|subscription|file|asset|ticket|task|patient|payment|transaction|finding|scan|repo|repository)(?:_?id)?$/i;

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
  'doc',
  'docs',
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

function extractPolyglotTenantParams(rawPath: string): string[] {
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
    } else {
      const namedGroup = /\(\?P<([A-Za-z_][A-Za-z0-9_]*)>/.exec(seg);
      if (namedGroup?.[1]) paramName = namedGroup[1];
    }
    if (paramName === null || paramName === '') continue;
    if (TENANT_PARAM_RE.test(paramName)) {
      found.add(paramName);
    } else if (paramName.toLowerCase() === 'id') {
      const prev = (segments[i - 1] ?? '').toLowerCase();
      if (GENERIC_ID_RESOURCE_SEGMENTS.has(prev)) {
        found.add(`${prev.replace(/s$/, '')}Id`);
      }
    }
  }
  return [...found].sort();
}

function hasPublicCommentNearLine(
  lines: readonly string[],
  line1: number,
  prefix: '#' | '//'
): boolean {
  const start = Math.max(0, line1 - 4);
  const end = Math.min(lines.length, line1 + 1);
  for (let idx = start; idx < end; idx += 1) {
    const ln = lines[idx] ?? '';
    const commentIdx = ln.indexOf(prefix);
    if (commentIdx < 0) continue;
    const comment = ln.slice(commentIdx);
    if (/\bpanoptes-auth\s*:\s*public\b|@public\b|\bpublic-endpoint\b/i.test(comment)) {
      return true;
    }
  }
  return false;
}

// ---------------------------------------------------------------------------
// Shared polyglot guard / data / actor-scoping analyzers
// ---------------------------------------------------------------------------

const POLYGLOT_ROLE_RE: readonly { re: RegExp; label: string }[] = [
  {
    re: /\b(?:require|Require|assert|Assert|check|Check|ensure|Ensure)(?:Super)?Admin\b/,
    label: 'requireAdmin',
  },
  {
    re: /\b(?:require|Require|assert|Assert|check|Check|ensure|Ensure)(?:Role|Roles|Permission|Permissions|Scope|Scopes|Staff|Owner|Ops)\b/,
    label: 'requireRole',
  },
  {
    re: /\b(?:require|assert|check|verify|ensure)_(?:super_?admin|superuser|admin|owner|staff|role|roles|permission|permissions|scope|scopes)\b/i,
    label: 'require_role',
  },
  {
    re: /\b(?:AdminOnly|SuperAdminOnly|StaffOnly|RoleMiddleware|AdminMiddleware|AdminGuard|RequireAdmin|AdminUser|SuperAdminUser|StaffUser)\b/,
    label: 'adminGuard',
  },
  {
    re: /\b(?:staff_member_required|permission_required|user_passes_test|PermissionRequiredMixin|UserPassesTestMixin|StaffuserRequiredMixin|IsAdminUser|IsStaff|DjangoModelPermissions)\b/,
    label: 'djangoRoleGuard',
  },
  {
    re: /\.(?:is_staff|is_superuser|has_perm|has_perms|isAdmin|IsAdmin|IsSuperAdmin)\b/,
    label: 'user.isAdmin',
  },
  { re: /\.(?:role|Role)\s*[!=]=\s*["'`]/, label: 'actor.role' },
  { re: /#\[\s*(?:protect|has_roles|has_permissions)\s*\(/, label: 'actixGrants' },
];

const POLYGLOT_AUTH_RE: readonly { re: RegExp; label: string }[] = [
  {
    re: /\b(?:login_required|LoginRequiredMixin|IsAuthenticated|authentication_classes)\b/,
    label: 'login_required',
  },
  { re: /\brequest\.user\.is_authenticated\b/, label: 'request.user.is_authenticated' },
  {
    re: /\b(?:RequireAuth|AuthMiddleware|Authenticate|VerifyToken|VerifyJWT|JWTAuth|JwtAuth|BearerAuth|SessionAuth|AuthGuard|AuthRequired|EnsureAuth|SessionRequired|jwtauth\.Authenticator|jwtauth\.Verifier|GetCurrentUser|CurrentUserFromContext|UserFromContext)\b/,
    label: 'requireAuth',
  },
  {
    re: /\b(?:require_auth|verify_token|verify_jwt|authenticate|auth_middleware|auth_guard|jwt_auth|bearer_auth|session_auth|get_current_user)\b/i,
    label: 'require_auth',
  },
  {
    re: /\b(?:AuthUser|AuthenticatedUser|CurrentUser|Claims|JwtClaims|AuthSession|SessionUser|AuthenticatedPrincipal|BearerToken|Identity)\b/,
    label: 'authExtractor',
  },
  { re: /\bTypedHeader\s*<\s*Authorization\b/, label: 'TypedHeader<Authorization>' },
];

const POLYGLOT_PUBLIC_RE =
  /\b(?:AllowAny|allow_anonymous|public_route|PublicRoute|SkipAuth|NoAuth)\b/;

const POLYGLOT_ACTOR_SCOPE_RE =
  /\b(?:request\.user\b|self\.request\.user\b|(?:user|actor|claims|session|principal|caller|current_user|auth_user|authed)\s*(?:\.|->)\s*(?:id|ID|Id|sub|Sub|user_id|UserID|org_id|OrgID|OrgId|organization_id|OrganizationID|tenant_id|TenantID|TenantId|account_id|AccountID|workspace_id|WorkspaceID|owner_id|OwnerID)|(?:authorize|assert|check|verify|ensure|require)_?(?:tenant|org|organization|project|workspace|account|member|membership|owner|ownership|access)|(?:Authorize|Assert|Check|Verify|Ensure|Require)(?:Tenant|Org|Organization|Project|Workspace|Account|Member|Membership|Owner|Ownership|Access))\b/;

const POLYGLOT_DATA_ACCESS_RE: readonly RegExp[] = [
  /\.objects\s*\.\s*(?:get|filter|all|create|update|delete|values|first|exists|count)\s*\(/,
  /\bget_object_or_404\s*\(/,
  /\b(?:db|tx|pool|conn|store|repo|repository|gorm|sqlx)\s*(?:\.|::)\s*(?:Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|First|Find|Where|Take|Create|Save|Update|Updates|Delete|Get|Select|Insert|query|query_as|query_scalar|execute|fetch_one|fetch_all|fetch_optional|find_by_id|find|delete|update|insert)\b/,
  /\bsqlx::query(?:_as|_scalar)?!?\s*\(/,
  /\b(?:diesel|sea_orm)::/,
  /\.\s*(?:fetch_one|fetch_all|fetch_optional|execute|load|first|get_result|one|all|insert|update|delete_by_id|find_by_id)\s*\(/,
  /\b(?:SELECT\b[^;\n]{1,100}\bFROM\s+|INSERT\s+INTO\s+|UPDATE\s+[A-Za-z_"`][A-Za-z0-9_."`]{0,60}\s+SET\b|DELETE\s+FROM\s+)/i,
];

function analyzeTextSignals(rawText: string, codeText: string): PolyglotSignals {
  const sig = emptySignals();
  if (POLYGLOT_PUBLIC_RE.test(codeText)) {
    sig.explicitPublic = true;
  }
  for (const rule of POLYGLOT_ROLE_RE) {
    if (rule.re.test(codeText)) {
      addUnique(sig.roleGuards, rule.label);
      addUnique(sig.authGuards, rule.label);
    }
  }
  for (const rule of POLYGLOT_AUTH_RE) {
    if (rule.re.test(codeText)) {
      addUnique(sig.authGuards, rule.label);
    }
  }
  if (POLYGLOT_ACTOR_SCOPE_RE.test(codeText)) {
    // Do not count pure logging lines like `log.Printf("user=%s", user.ID)` as tenant scoping.
    const nonLogLines = codeText
      .split('\n')
      .filter(
        (l) =>
          !/^\s*(?:log|logger|fmt\.Print|println!|tracing::|info!|debug!|warn!|error!|print\s*\()/i.test(
            l
          )
      )
      .join('\n');
    if (POLYGLOT_ACTOR_SCOPE_RE.test(nonLogLines)) {
      sig.referencesActorScope = true;
    }
  }
  for (const dataRe of POLYGLOT_DATA_ACCESS_RE) {
    if (dataRe.test(rawText) || dataRe.test(codeText)) {
      sig.performsDataMutationOrRead = true;
      break;
    }
  }
  return sig;
}

// ---------------------------------------------------------------------------
// 1. Django Extractor (urls.py + views.py / DRF viewsets)
// ---------------------------------------------------------------------------

interface DjangoViewInfo {
  name: string;
  file: string;
  line: number;
  methods: HttpMethod[];
  signals: PolyglotSignals;
  explicitPublic: boolean;
  isClassBased: boolean;
  methodSignals: Map<HttpMethod, PolyglotSignals>;
  rawBody: string;
}

function stripPyComment(line: string): string {
  let quote: '"' | "'" | null = null;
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
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function isDjangoPythonFile(content: string): boolean {
  return /\bfrom\s+django\b|\bimport\s+django\b|\bfrom\s+rest_framework\b|\bimport\s+rest_framework\b|\burlpatterns\s*=/.test(
    content
  );
}

function parseDjangoViewsFromFile(file: SourceFile): Map<string, DjangoViewInfo> {
  const views = new Map<string, DjangoViewInfo>();
  if (!isDjangoPythonFile(file.content)) return views;

  const lines = file.content.split('\n');
  let i = 0;
  while (i < lines.length) {
    const rawLine = lines[i] ?? '';
    const trimmed = rawLine.trim();
    if (trimmed === '' || trimmed.startsWith('#')) {
      i += 1;
      continue;
    }

    // Collect stacked decorators at column 0
    const decorators: { line: number; text: string }[] = [];
    const decStart = i;
    while (i < lines.length && (lines[i] ?? '').startsWith('@')) {
      const dLine = i + 1;
      let dText = stripPyComment(lines[i] ?? '');
      let paren = 0;
      for (const ch of dText) {
        if (ch === '(') paren += 1;
        else if (ch === ')') paren = Math.max(0, paren - 1);
      }
      i += 1;
      while (paren > 0 && i < lines.length) {
        const nextLine = stripPyComment(lines[i] ?? '');
        dText += `\n${nextLine}`;
        for (const ch of nextLine) {
          if (ch === '(') paren += 1;
          else if (ch === ')') paren = Math.max(0, paren - 1);
        }
        i += 1;
      }
      decorators.push({ line: dLine, text: dText });
    }

    const headLine = lines[i] ?? '';
    const fnMatch = /^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/.exec(headLine);
    const clsMatch = /^class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:/.exec(headLine);

    if (fnMatch === null && clsMatch === null) {
      if (i === decStart) i += 1;
      continue;
    }

    const defLine = i + 1;
    i += 1;
    const bodyLines: string[] = [headLine];
    while (i < lines.length) {
      const ln = lines[i] ?? '';
      if (ln.trim() !== '' && !ln.startsWith(' ') && !ln.startsWith('\t')) break;
      bodyLines.push(ln);
      i += 1;
    }

    const rawBody = bodyLines.join('\n');
    const decText = decorators.map((d) => d.text).join('\n');
    const codeBody = bodyLines.map(stripPyComment).join('\n');
    const combinedCode = `${decText}\n${codeBody}`;
    const signals = analyzeTextSignals(`${decText}\n${rawBody}`, combinedCode);
    const explicitPublic =
      signals.explicitPublic ||
      hasPublicCommentNearLine(lines, decorators[0]?.line ?? defLine, '#');

    if (fnMatch !== null) {
      const name = fnMatch[1] ?? '';
      const params = fnMatch[2] ?? '';
      if (!/\brequest\b/.test(params) && decorators.length === 0) continue;

      const methods: HttpMethod[] = [];
      const apiViewMatch = /@api_view\s*\(\s*\[([^\]]+)\]/.exec(decText);
      const reqMethodsMatch = /@require_http_methods\s*\(\s*\[([^\]]+)\]/.exec(decText);
      const methodListStr = apiViewMatch?.[1] ?? reqMethodsMatch?.[1];
      if (methodListStr !== undefined) {
        for (const m of methodListStr.matchAll(/['"]([A-Za-z]+)['"]/g)) {
          const up = (m[1] ?? '').toUpperCase();
          if (['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'].includes(up)) {
            methods.push(up as HttpMethod);
          }
        }
      }
      if (/@require_POST\b/.test(decText)) methods.push('POST');
      if (/@require_GET\b/.test(decText)) methods.push('GET');
      if (methods.length === 0) {
        for (const m of codeBody.matchAll(
          /\brequest\.method\s*==\s*['"](GET|POST|PUT|PATCH|DELETE)['"]/g
        )) {
          const up = (m[1] ?? '').toUpperCase() as HttpMethod;
          if (!methods.includes(up)) methods.push(up);
        }
      }
      if (methods.length === 0) {
        // Heuristic: view name starting with create_/delete_/update_ or mutating ORM calls
        if (/\b(?:delete|destroy|remove)_/i.test(name)) methods.push('DELETE');
        else if (/\b(?:create|add|submit|import|export)_/i.test(name)) methods.push('POST');
        else if (/\b(?:update|edit|patch)_/i.test(name)) methods.push('PATCH');
        else methods.push('GET');
      }

      views.set(name, {
        name,
        file: file.path,
        line: decorators[0]?.line ?? defLine,
        methods,
        signals,
        explicitPublic,
        isClassBased: false,
        methodSignals: new Map(),
        rawBody,
      });
    } else if (clsMatch !== null) {
      const name = clsMatch[1] ?? '';
      const bases = clsMatch[2] ?? '';
      const baseSignals = analyzeTextSignals(bases, bases);
      mergeSignals(signals, baseSignals);

      // Extract class-level HTTP methods (`def get`, `def post`, `def put`, `def patch`, `def delete`)
      // and DRF ViewSet action methods (`list`, `retrieve`, `create`, `update`, `partial_update`, `destroy`)
      const methodSignals = new Map<HttpMethod, PolyglotSignals>();
      const methods: HttpMethod[] = [];
      const clsBodyLines = bodyLines.slice(1);
      // Extract class header lines (permission_classes = [...]) before first `def `
      const headerEnd = clsBodyLines.findIndex((l) => /^\s+(?:async\s+)?def\s+/.test(l));
      const classHeaderCode = (headerEnd >= 0 ? clsBodyLines.slice(0, headerEnd) : clsBodyLines)
        .map(stripPyComment)
        .join('\n');
      const classHeaderSignals = analyzeTextSignals(classHeaderCode, classHeaderCode);
      mergeSignals(classHeaderSignals, baseSignals);
      mergeSignals(classHeaderSignals, analyzeTextSignals(decText, decText));

      const mapMethodName = (mName: string): HttpMethod | null => {
        switch (mName) {
          case 'get':
          case 'list':
          case 'retrieve':
            return 'GET';
          case 'post':
          case 'create':
            return 'POST';
          case 'put':
          case 'update':
            return 'PUT';
          case 'patch':
          case 'partial_update':
            return 'PATCH';
          case 'delete':
          case 'destroy':
            return 'DELETE';
          default:
            return null;
        }
      };

      let mi = 0;
      while (mi < clsBodyLines.length) {
        const ln = clsBodyLines[mi] ?? '';
        const mMatch = /^(\s+)(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/.exec(ln);
        if (mMatch === null) {
          mi += 1;
          continue;
        }
        const indentLen = (mMatch[1] ?? '').length;
        const mName = mMatch[2] ?? '';
        const mBody: string[] = [ln];
        mi += 1;
        while (mi < clsBodyLines.length) {
          const nxt = clsBodyLines[mi] ?? '';
          if (nxt.trim() !== '') {
            const nxtIndent = /^(\s*)/.exec(nxt)?.[1]?.length ?? 0;
            if (nxtIndent <= indentLen) break;
          }
          mBody.push(nxt);
          mi += 1;
        }
        const httpM = mapMethodName(mName);
        if (httpM !== null) {
          const mRaw = mBody.join('\n');
          const mCode = mBody.map(stripPyComment).join('\n');
          const mSig = emptySignals();
          mergeSignals(mSig, classHeaderSignals);
          mergeSignals(mSig, analyzeTextSignals(mRaw, mCode));
          const existing = methodSignals.get(httpM);
          if (existing !== undefined) mergeSignals(existing, mSig);
          else methodSignals.set(httpM, mSig);
          if (!methods.includes(httpM)) methods.push(httpM);
        }
      }

      if (methods.length === 0) methods.push('GET');
      views.set(name, {
        name,
        file: file.path,
        line: decorators[0]?.line ?? defLine,
        methods,
        signals,
        explicitPublic,
        isClassBased: true,
        methodSignals,
        rawBody,
      });
    }
  }
  return views;
}

function cleanDjangoRegexPath(raw: string): string {
  let p = raw.trim();
  if (p.startsWith('^')) p = p.slice(1);
  if (p.endsWith('$')) p = p.slice(0, -1);
  p = p.replace(/\(\?P<([A-Za-z_][A-Za-z0-9_]*)>[^)]+\)/g, ':$1');
  if (p.length > 1 && p.endsWith('/')) p = p.slice(0, -1);
  return p;
}

function extractDjangoRoutes(files: readonly SourceFile[]): ExtractedRoute[] {
  const pyFiles = files.filter((f) => f.path.endsWith('.py') && isDjangoPythonFile(f.content));
  if (pyFiles.length === 0) return [];

  // Index all parsed Django views across files
  const viewsByFile = new Map<string, Map<string, DjangoViewInfo>>();
  const viewsByName = new Map<string, DjangoViewInfo>();
  for (const file of pyFiles) {
    const parsed = parseDjangoViewsFromFile(file);
    if (parsed.size > 0) {
      viewsByFile.set(file.path, parsed);
      for (const [vName, info] of parsed) {
        if (!viewsByName.has(vName)) viewsByName.set(vName, info);
      }
    }
  }

  const routes: ExtractedRoute[] = [];
  const referencedViews = new Set<string>();

  const resolveView = (urlsPath: string, refExpr: string): DjangoViewInfo | undefined => {
    const clean = refExpr
      .trim()
      .replace(/\.as_view\s*\([^)]*\)/, '')
      .trim();
    const parts = clean.split('.');
    const sym = parts[parts.length - 1] ?? '';
    if (sym === '') return undefined;

    // Prefer sibling views.py in same directory as urls.py
    const dir = urlsPath.includes('/') ? urlsPath.slice(0, urlsPath.lastIndexOf('/')) : '';
    const siblingViews = dir === '' ? 'views.py' : `${dir}/views.py`;
    const fromSibling = viewsByFile.get(siblingViews)?.get(sym);
    if (fromSibling !== undefined) return fromSibling;

    for (const [fPath, map] of viewsByFile) {
      if (dir !== '' && fPath.startsWith(`${dir}/`)) {
        const hit = map.get(sym);
        if (hit !== undefined) return hit;
      }
    }
    return viewsByName.get(sym);
  };

  // Parse urls.py / urlpatterns declarations
  for (const file of pyFiles) {
    if (!/\burlpatterns\b|\bpath\s*\(|\bre_path\s*\(|\brouter\.register\s*\(/.test(file.content)) {
      continue;
    }
    const lines = file.content.split('\n');
    const starts = buildLineStarts(file.content);

    // 1. `path('api/orders/<int:order_id>/', views.order_detail)` and `re_path(...)`
    const urlCallRe = /\b(?:re_path|path|url)\s*\(\s*r?['"]([^'"]*)['"]\s*,\s*([^,\n)]+)/g;
    for (const m of file.content.matchAll(urlCallRe)) {
      const rawRoute = m[1] ?? '';
      const targetExpr = (m[2] ?? '').trim();
      if (targetExpr.startsWith('include(')) continue;

      const offset = m.index ?? 0;
      const line = lineAt(starts, offset);
      const cleanedPath = cleanDjangoRegexPath(rawRoute);
      const fullPath = joinRoutePaths('/', cleanedPath);
      const view = resolveView(file.path, targetExpr);
      if (view !== undefined) {
        referencedViews.add(`${view.file}\0${view.name}`);
      }

      const explicitPublic =
        (view?.explicitPublic ?? false) || hasPublicCommentNearLine(lines, line, '#');
      const methods: HttpMethod[] = view !== undefined ? view.methods : ['GET'];

      for (const method of methods) {
        const sig = view?.methodSignals.get(method) ?? view?.signals ?? emptySignals();
        const combinedSignals = emptySignals();
        mergeSignals(combinedSignals, sig);
        // Check inline wrappers in urls.py like `login_required(views.foo)`
        mergeSignals(combinedSignals, analyzeTextSignals(targetExpr, targetExpr));

        routes.push({
          framework: 'django',
          method,
          path: fullPath,
          normalizedPath: normalizeRoutePath(fullPath),
          file: view?.file ?? file.path,
          line: view?.line ?? line,
          authGuards: [...combinedSignals.authGuards],
          roleGuards: [...combinedSignals.roleGuards],
          explicitPublic: explicitPublic || combinedSignals.explicitPublic,
          tenantParams: extractPolyglotTenantParams(fullPath),
          referencesActorScope: combinedSignals.referencesActorScope,
          performsDataMutationOrRead: combinedSignals.performsDataMutationOrRead,
          caseInsensitiveRouting: false,
          handlerName: view?.name ?? targetExpr.slice(0, 60),
        });
      }
    }

    // 2. DRF `router.register(r'orders', OrderViewSet)`
    const drfRegRe =
      /\b[A-Za-z_][A-Za-z0-9_]*\.register\s*\(\s*r?['"]([^'"]+)['"]\s*,\s*([A-Za-z0-9_.]+)/g;
    for (const m of file.content.matchAll(drfRegRe)) {
      const prefix = m[1] ?? '';
      const viewRef = m[2] ?? '';
      const offset = m.index ?? 0;
      const line = lineAt(starts, offset);
      const view = resolveView(file.path, viewRef);
      if (view !== undefined) referencedViews.add(`${view.file}\0${view.name}`);

      const collectionPath = joinRoutePaths('/api', prefix);
      const detailPath = joinRoutePaths(collectionPath, ':id');
      const pairs: { method: HttpMethod; path: string }[] = [
        { method: 'GET', path: collectionPath },
        { method: 'POST', path: collectionPath },
        { method: 'GET', path: detailPath },
        { method: 'PUT', path: detailPath },
        { method: 'DELETE', path: detailPath },
      ];
      for (const pair of pairs) {
        const sig = view?.methodSignals.get(pair.method) ?? view?.signals ?? emptySignals();
        routes.push({
          framework: 'django',
          method: pair.method,
          path: pair.path,
          normalizedPath: normalizeRoutePath(pair.path),
          file: view?.file ?? file.path,
          line: view?.line ?? line,
          authGuards: [...sig.authGuards],
          roleGuards: [...sig.roleGuards],
          explicitPublic:
            (view?.explicitPublic ?? false) ||
            sig.explicitPublic ||
            hasPublicCommentNearLine(lines, line, '#'),
          tenantParams: extractPolyglotTenantParams(pair.path),
          referencesActorScope: sig.referencesActorScope,
          performsDataMutationOrRead: sig.performsDataMutationOrRead,
          caseInsensitiveRouting: false,
          handlerName: view?.name ?? viewRef,
        });
      }
    }
  }

  // Standalone Django views.py fallback: emit unreferenced decorated views in `views.py`
  // when a project has Django views without a corresponding `urls.py` entry in the file list.
  const hasUrlsFile = pyFiles.some(
    (f) => f.path.endsWith('urls.py') || /\burlpatterns\s*=/.test(f.content)
  );
  if (!hasUrlsFile) {
    for (const [fPath, map] of viewsByFile) {
      if (!/(?:^|\/)(?:views|api_views|viewsets)\.py$/.test(fPath)) continue;
      const dirSeg = fPath.includes('/')
        ? (fPath.slice(0, fPath.lastIndexOf('/')).split('/').pop() ?? 'api')
        : 'api';
      for (const view of map.values()) {
        if (referencedViews.has(`${view.file}\0${view.name}`)) continue;
        const inferredPath = joinRoutePaths(`/api/${dirSeg}`, view.name.replaceAll('_', '-'));
        for (const method of view.methods) {
          const sig = view.methodSignals.get(method) ?? view.signals;
          routes.push({
            framework: 'django',
            method,
            path: inferredPath,
            normalizedPath: normalizeRoutePath(inferredPath),
            file: view.file,
            line: view.line,
            authGuards: [...sig.authGuards],
            roleGuards: [...sig.roleGuards],
            explicitPublic: view.explicitPublic || sig.explicitPublic,
            tenantParams: extractPolyglotTenantParams(inferredPath),
            referencesActorScope: sig.referencesActorScope,
            performsDataMutationOrRead: sig.performsDataMutationOrRead,
            caseInsensitiveRouting: false,
            handlerName: view.name,
          });
        }
      }
    }
  }

  return routes;
}

// ---------------------------------------------------------------------------
// 2. Go Extractor (chi, gin, net/http)
// ---------------------------------------------------------------------------

function blankGoCode(text: string): string {
  const n = text.length;
  const out = new Array<string>(n);
  let i = 0;
  while (i < n) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (ch === '/' && next === '/') {
      while (i < n && text[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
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
    if (ch === '"') {
      out[i] = '"';
      i += 1;
      while (i < n) {
        const c = text[i] ?? '';
        if (c === '\\' && i + 1 < n) {
          out[i] = ' ';
          out[i + 1] = text[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (c === '"') {
          out[i] = '"';
          i += 1;
          break;
        }
        out[i] = c === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    if (ch === '`') {
      out[i] = '`';
      i += 1;
      while (i < n) {
        const c = text[i] ?? '';
        if (c === '`') {
          out[i] = '`';
          i += 1;
          break;
        }
        out[i] = c === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    if (ch === "'") {
      out[i] = "'";
      i += 1;
      while (i < n) {
        const c = text[i] ?? '';
        if (c === '\\' && i + 1 < n) {
          out[i] = ' ';
          out[i + 1] = ' ';
          i += 2;
          continue;
        }
        if (c === "'") {
          out[i] = "'";
          i += 1;
          break;
        }
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    out[i] = ch;
    i += 1;
  }
  return out.join('');
}

interface GoFuncDef {
  name: string;
  rawBody: string;
  blankedBody: string;
  signals: PolyglotSignals;
}

function collectGoFunctions(file: SourceFile, blanked: string): Map<string, GoFuncDef> {
  const defs = new Map<string, GoFuncDef>();
  const fnRe = /\bfunc\s+(?:\([^)]*\)\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/g;
  for (const m of blanked.matchAll(fnRe)) {
    const name = m[1] ?? '';
    const start = m.index ?? 0;
    const openParen = blanked.indexOf('(', start + 4);
    if (openParen < 0) continue;
    // Skip receiver parens if present
    let sigParen = openParen;
    if (/^func\s*\(/.test(blanked.slice(start, openParen + 1))) {
      const recvClose = findMatchingDelim(blanked, openParen, '(', ')');
      if (recvClose < 0) continue;
      sigParen = blanked.indexOf('(', recvClose + 1);
      if (sigParen < 0) continue;
    }
    const closeParen = findMatchingDelim(blanked, sigParen, '(', ')');
    if (closeParen < 0) continue;
    const braceIdx = blanked.indexOf('{', closeParen + 1);
    if (braceIdx < 0 || braceIdx - closeParen > 200) continue;
    const closeBrace = findMatchingDelim(blanked, braceIdx, '{', '}');
    if (closeBrace < 0) continue;

    const rawBody = file.content.slice(start, closeBrace + 1);
    const blankedBody = blanked.slice(start, closeBrace + 1);
    defs.set(name, {
      name,
      rawBody,
      blankedBody,
      signals: analyzeTextSignals(rawBody, blankedBody),
    });
  }
  return defs;
}

function unquoteGoString(raw: string): string | null {
  const t = raw.trim();
  if (
    (t.startsWith('"') && t.endsWith('"') && t.length >= 2) ||
    (t.startsWith('`') && t.endsWith('`') && t.length >= 2)
  ) {
    return t.slice(1, -1);
  }
  return null;
}

function resolveGoHandlerSignals(
  exprRaw: string,
  exprBlanked: string,
  pkgFuncs: ReadonlyMap<string, GoFuncDef>
): { signals: PolyglotSignals; handlerName?: string } {
  const sig = analyzeTextSignals(exprRaw, exprBlanked);
  // Check inline closure or handler symbol name (including `h.CreateOrder` or `RequireAuth(h.CreateOrder)`)
  let handlerName: string | undefined;
  const ids = [...exprBlanked.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)].map((m) => m[1] ?? '');
  for (let idx = ids.length - 1; idx >= 0; idx -= 1) {
    const id = ids[idx] ?? '';
    const fn = pkgFuncs.get(id);
    if (fn !== undefined) {
      mergeSignals(sig, fn.signals);
      if (handlerName === undefined) handlerName = fn.name;
    }
  }
  return handlerName === undefined ? { signals: sig } : { signals: sig, handlerName };
}

function parseGoMethodToken(raw: string): HttpMethod | null {
  const up = raw.toUpperCase();
  if (['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'HEAD'].includes(up)) {
    return up as HttpMethod;
  }
  if (up === 'ANY' || up === 'HANDLE' || up === 'HANDLEFUNC') return 'ANY';
  return null;
}

function extractGoRoutes(files: readonly SourceFile[]): ExtractedRoute[] {
  const goFiles = files.filter((f) => f.path.endsWith('.go'));
  if (goFiles.length === 0) return [];

  // Group package functions by directory so handler refs across files in the same Go package resolve
  const blankedByFile = new Map<string, string>();
  const funcsByDir = new Map<string, Map<string, GoFuncDef>>();
  for (const file of goFiles) {
    const blanked = blankGoCode(file.content);
    blankedByFile.set(file.path, blanked);
    const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.';
    let dirMap = funcsByDir.get(dir);
    if (dirMap === undefined) {
      dirMap = new Map<string, GoFuncDef>();
      funcsByDir.set(dir, dirMap);
    }
    for (const [k, v] of collectGoFunctions(file, blanked)) {
      dirMap.set(k, v);
    }
  }

  const routes: ExtractedRoute[] = [];

  for (const file of goFiles) {
    const raw = file.content;
    const blanked = blankedByFile.get(file.path) ?? '';
    const dir = file.path.includes('/') ? file.path.slice(0, file.path.lastIndexOf('/')) : '.';
    const pkgFuncs = funcsByDir.get(dir) ?? new Map<string, GoFuncDef>();
    const lines = raw.split('\n');
    const starts = buildLineStarts(raw);

    const isChi = /github\.com\/go-chi\/chi|chi\.NewRouter\s*\(|chi\.Router\b/.test(raw);
    const isGin =
      /github\.com\/gin-gonic\/gin|gin\.Default\s*\(|gin\.New\s*\(|\*gin\.Engine\b|\*gin\.RouterGroup\b/.test(
        raw
      );
    const isNetHttp = /\b(?:http|mux)\.(?:HandleFunc|Handle)\s*\(|http\.NewServeMux\s*\(/.test(raw);
    if (!isChi && !isGin && !isNetHttp) continue;

    let emittedForFile = 0;

    // Track router/group state (`varName -> { prefix, signals, framework }`)
    interface GoRouterState {
      prefix: string;
      signals: PolyglotSignals;
      framework: RouteFramework;
    }

    const scanGoBlock = (
      blockStart: number,
      blockEnd: number,
      initialRouters: Map<string, GoRouterState>
    ): void => {
      const routers = new Map<string, GoRouterState>();
      for (const [k, v] of initialRouters) {
        const clonedSig = emptySignals();
        mergeSignals(clonedSig, v.signals);
        routers.set(k, { prefix: v.prefix, signals: clonedSig, framework: v.framework });
      }

      const sliceRaw = raw.slice(blockStart, blockEnd);
      const sliceBlanked = blanked.slice(blockStart, blockEnd);

      // Find top-level calls inside this block in source order by scanning sequentially.
      // Track nested block spans already descended into (Route/Group closures) so we don't double-scan.
      const descendedSpans: [number, number][] = [];
      const inDescended = (pos: number): boolean =>
        descendedSpans.some(([s, e]) => pos >= s && pos <= e);

      // 1. Discover group assignments: `api := r.Group("/api", mw...)`
      const groupAssignRe =
        /\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*([A-Za-z_][A-Za-z0-9_]*)\.Group\s*\(/g;
      const events: { pos: number; kind: string; match: RegExpExecArray }[] = [];
      let m: RegExpExecArray | null;
      while ((m = groupAssignRe.exec(sliceBlanked)) !== null) {
        events.push({ pos: m.index, kind: 'gin-group', match: m });
      }

      // 2. Discover `r.Use(...)`
      const useRe = /\b([A-Za-z_][A-Za-z0-9_]*)\.Use\s*\(/g;
      while ((m = useRe.exec(sliceBlanked)) !== null) {
        events.push({ pos: m.index, kind: 'use', match: m });
      }

      // 3. Discover Chi `r.Route("/prefix", func(sub chi.Router) { ... })` and `r.Group(func(sub chi.Router) { ... })`
      const chiScopeRe = /\b([A-Za-z_][A-Za-z0-9_]*)\.(Route|Group)\s*\(/g;
      while ((m = chiScopeRe.exec(sliceBlanked)) !== null) {
        events.push({ pos: m.index, kind: 'chi-scope', match: m });
      }

      // 4. Discover Chi `r.With(mw...).Post("/path", h)`
      const chiWithRe = /\b([A-Za-z_][A-Za-z0-9_]*)\.With\s*\(/g;
      while ((m = chiWithRe.exec(sliceBlanked)) !== null) {
        events.push({ pos: m.index, kind: 'chi-with', match: m });
      }

      // 5. Discover method route registrations:
      //    Chi: `r.Get/Post/Put/Patch/Delete(...)`
      //    Gin: `r.GET/POST/PUT/PATCH/DELETE/Any(...)`
      //    net/http: `http.HandleFunc/Handle(...)`, `mux.HandleFunc/Handle(...)`
      const routeRe =
        /\b([A-Za-z_][A-Za-z0-9_]*)\.(Get|Post|Put|Patch|Delete|Options|Head|GET|POST|PUT|PATCH|DELETE|OPTIONS|HEAD|Any|HandleFunc|Handle)\s*\(/g;
      while ((m = routeRe.exec(sliceBlanked)) !== null) {
        events.push({ pos: m.index, kind: 'route', match: m });
      }

      events.sort((a, b) => a.pos - b.pos);

      for (const ev of events) {
        if (emittedForFile >= MAX_ROUTES_PER_FILE) break;
        if (inDescended(ev.pos)) continue;

        const absPos = blockStart + ev.pos;
        const openParenLocal = sliceBlanked.indexOf('(', ev.pos);
        if (openParenLocal < 0) continue;
        const closeParenLocal = findMatchingDelim(sliceBlanked, openParenLocal, '(', ')');
        if (closeParenLocal < 0) continue;

        const argsRaw = sliceRaw.slice(openParenLocal + 1, closeParenLocal);
        const argsBlanked = sliceBlanked.slice(openParenLocal + 1, closeParenLocal);
        const args = splitTopLevelArgs(argsRaw, argsBlanked);

        if (ev.kind === 'gin-group') {
          const childVar = ev.match[1] ?? '';
          const parentVar = ev.match[2] ?? '';
          const firstPath = unquoteGoString(args[0]?.raw ?? '');
          if (firstPath === null) continue;
          const parent = routers.get(parentVar);
          const sig = emptySignals();
          if (parent !== undefined) mergeSignals(sig, parent.signals);
          for (const mwArg of args.slice(1)) {
            mergeSignals(sig, resolveGoHandlerSignals(mwArg.raw, mwArg.blanked, pkgFuncs).signals);
          }
          routers.set(childVar, {
            prefix: joinRoutePaths(parent?.prefix ?? '', firstPath),
            signals: sig,
            framework: 'go-gin',
          });
          continue;
        }

        if (ev.kind === 'use') {
          const rVar = ev.match[1] ?? '';
          const st = routers.get(rVar) ?? {
            prefix: '',
            signals: emptySignals(),
            framework: isGin ? 'go-gin' : 'go-chi',
          };
          for (const mwArg of args) {
            mergeSignals(
              st.signals,
              resolveGoHandlerSignals(mwArg.raw, mwArg.blanked, pkgFuncs).signals
            );
          }
          routers.set(rVar, st);
          continue;
        }

        if (ev.kind === 'chi-scope') {
          const parentVar = ev.match[1] ?? '';
          const kindMethod = ev.match[2] ?? '';
          const fnArg = kindMethod === 'Route' ? args[1] : args[0];
          if (fnArg === undefined || !fnArg.blanked.startsWith('func')) continue;
          const subPrefix =
            kindMethod === 'Route' ? (unquoteGoString(args[0]?.raw ?? '') ?? '') : '';
          const subParamMatch = /^func\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)/.exec(fnArg.blanked);
          const subVar = subParamMatch?.[1] ?? parentVar;
          const fnBraceRel = fnArg.blanked.indexOf('{');
          if (fnBraceRel < 0) continue;
          const fnPosInSlice = sliceBlanked.indexOf(fnArg.blanked, openParenLocal);
          if (fnPosInSlice < 0) continue;
          const absBraceStart = blockStart + fnPosInSlice + fnBraceRel;
          const absBraceEnd = findMatchingDelim(blanked, absBraceStart, '{', '}');
          if (absBraceEnd < 0) continue;

          descendedSpans.push([fnPosInSlice, absBraceEnd - blockStart]);

          const parent = routers.get(parentVar);
          const nextMap = new Map(routers);
          const inherited = emptySignals();
          if (parent !== undefined) mergeSignals(inherited, parent.signals);
          nextMap.set(subVar, {
            prefix: joinRoutePaths(parent?.prefix ?? '', subPrefix),
            signals: inherited,
            framework: 'go-chi',
          });
          scanGoBlock(absBraceStart + 1, absBraceEnd, nextMap);
          continue;
        }

        if (ev.kind === 'chi-with') {
          const parentVar = ev.match[1] ?? '';
          const afterClose = sliceBlanked.slice(closeParenLocal + 1);
          const chained = /^\s*\.(Get|Post|Put|Patch|Delete|Options|Head)\s*\(/.exec(afterClose);
          if (chained === null) continue;
          const methodTok = chained[1] ?? '';
          const method = parseGoMethodToken(methodTok);
          if (method === null) continue;
          const chainOpen = closeParenLocal + 1 + afterClose.indexOf('(');
          const chainClose = findMatchingDelim(sliceBlanked, chainOpen, '(', ')');
          if (chainClose < 0) continue;

          // Mark chained call span as handled so generic `route` event skips it
          descendedSpans.push([closeParenLocal + 1, chainClose]);

          const routeArgs = splitTopLevelArgs(
            sliceRaw.slice(chainOpen + 1, chainClose),
            sliceBlanked.slice(chainOpen + 1, chainClose)
          );
          const routePath = unquoteGoString(routeArgs[0]?.raw ?? '');
          if (routePath === null) continue;

          const parent = routers.get(parentVar);
          const sig = emptySignals();
          if (parent !== undefined) mergeSignals(sig, parent.signals);
          for (const mwArg of args) {
            mergeSignals(sig, resolveGoHandlerSignals(mwArg.raw, mwArg.blanked, pkgFuncs).signals);
          }
          let handlerName: string | undefined;
          for (const hArg of routeArgs.slice(1)) {
            const resolved = resolveGoHandlerSignals(hArg.raw, hArg.blanked, pkgFuncs);
            mergeSignals(sig, resolved.signals);
            if (resolved.handlerName !== undefined) handlerName = resolved.handlerName;
          }

          const fullPath = joinRoutePaths(parent?.prefix ?? '', routePath);
          const line = lineAt(starts, absPos);
          routes.push({
            framework: 'go-chi',
            method,
            path: fullPath,
            normalizedPath: normalizeRoutePath(fullPath),
            file: file.path,
            line,
            authGuards: [...sig.authGuards],
            roleGuards: [...sig.roleGuards],
            explicitPublic: sig.explicitPublic || hasPublicCommentNearLine(lines, line, '//'),
            tenantParams: extractPolyglotTenantParams(fullPath),
            referencesActorScope: sig.referencesActorScope,
            performsDataMutationOrRead: sig.performsDataMutationOrRead,
            caseInsensitiveRouting: false,
            ...(handlerName === undefined ? {} : { handlerName }),
          });
          emittedForFile += 1;
          continue;
        }

        if (ev.kind === 'route') {
          const recv = ev.match[1] ?? '';
          const verb = ev.match[2] ?? '';
          // Skip `http.Get("https://...")` outbound client calls (only 1 arg!)
          if (args.length < 2) continue;
          const rawPattern = unquoteGoString(args[0]?.raw ?? '');
          if (rawPattern === null) continue;

          let method = parseGoMethodToken(verb);
          let routePath = rawPattern;
          if (verb === 'HandleFunc' || verb === 'Handle') {
            // Go 1.22 net/http pattern: `"POST /api/orders/{id}"`
            const go122 = /^(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)$/.exec(
              rawPattern.trim()
            );
            if (go122 !== null && go122[1] !== undefined && go122[2] !== undefined) {
              method = go122[1] as HttpMethod;
              routePath = go122[2];
            } else {
              method = 'ANY';
            }
          }
          if (method === null) continue;
          if (!routePath.startsWith('/')) continue;

          const routerState = routers.get(recv);
          const fw: RouteFramework =
            verb === 'HandleFunc' || verb === 'Handle'
              ? 'go-nethttp'
              : (routerState?.framework ??
                (isGin && verb === verb.toUpperCase() ? 'go-gin' : isChi ? 'go-chi' : 'go-gin'));

          const sig = emptySignals();
          if (routerState !== undefined) mergeSignals(sig, routerState.signals);
          let handlerName: string | undefined;
          for (const hArg of args.slice(1)) {
            const resolved = resolveGoHandlerSignals(hArg.raw, hArg.blanked, pkgFuncs);
            mergeSignals(sig, resolved.signals);
            if (resolved.handlerName !== undefined) handlerName = resolved.handlerName;
          }

          // For Go net/http `HandleFunc`, also check `r.Method == http.MethodPost` inside inline handler
          if (method === 'ANY' && args[1] !== undefined) {
            const mCheck =
              /r\.Method\s*==\s*(?:http\.Method(Get|Post|Put|Patch|Delete)|"(GET|POST|PUT|PATCH|DELETE)")/.exec(
                args[1].raw
              );
            const detected = (mCheck?.[1] ?? mCheck?.[2])?.toUpperCase();
            if (detected !== undefined) {
              const parsedM = parseGoMethodToken(detected);
              if (parsedM !== null) method = parsedM;
            }
          }

          const fullPath = joinRoutePaths(routerState?.prefix ?? '', routePath);
          const line = lineAt(starts, absPos);
          routes.push({
            framework: fw,
            method,
            path: fullPath,
            normalizedPath: normalizeRoutePath(fullPath),
            file: file.path,
            line,
            authGuards: [...sig.authGuards],
            roleGuards: [...sig.roleGuards],
            explicitPublic: sig.explicitPublic || hasPublicCommentNearLine(lines, line, '//'),
            tenantParams: extractPolyglotTenantParams(fullPath),
            referencesActorScope: sig.referencesActorScope,
            performsDataMutationOrRead: sig.performsDataMutationOrRead,
            caseInsensitiveRouting: false,
            ...(handlerName === undefined ? {} : { handlerName }),
          });
          emittedForFile += 1;
        }
      }
    };

    const seed = new Map<string, GoRouterState>();
    // Seed router vars initialized via `r := chi.NewRouter()` or `r := gin.Default()`
    for (const m of blanked.matchAll(
      /\b([A-Za-z_][A-Za-z0-9_]*)\s*:?=\s*(chi\.NewRouter|gin\.(?:Default|New)|http\.NewServeMux)\s*\(/g
    )) {
      const v = m[1] ?? '';
      const ctor = m[2] ?? '';
      seed.set(v, {
        prefix: '',
        signals: emptySignals(),
        framework: ctor.startsWith('chi')
          ? 'go-chi'
          : ctor.startsWith('gin')
            ? 'go-gin'
            : 'go-nethttp',
      });
    }
    scanGoBlock(0, raw.length, seed);
  }

  return routes;
}

// ---------------------------------------------------------------------------
// 3. Rust Extractor (axum, actix-web)
// ---------------------------------------------------------------------------

// Blanks Rust comments (nested block comments), string/raw-string literals, and cfg(test) modules.
function blankRustCode(text: string): string {
  const n = text.length;
  const out = new Array<string>(n);
  let i = 0;
  while (i < n) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (ch === '/' && next === '/') {
      while (i < n && text[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      let depth = 1;
      while (i < n && depth > 0) {
        if (text[i] === '/' && text[i + 1] === '*') {
          out[i] = ' ';
          out[i + 1] = ' ';
          depth += 1;
          i += 2;
        } else if (text[i] === '*' && text[i + 1] === '/') {
          out[i] = ' ';
          out[i + 1] = ' ';
          depth -= 1;
          i += 2;
        } else {
          out[i] = text[i] === '\n' ? '\n' : ' ';
          i += 1;
        }
      }
      continue;
    }
    // Raw string `r#"..."#` or `br#"..."#`
    if (
      (ch === 'r' && (next === '"' || next === '#')) ||
      (ch === 'b' && next === 'r' && (text[i + 2] === '"' || text[i + 2] === '#'))
    ) {
      let j = ch === 'b' ? i + 2 : i + 1;
      let hashes = 0;
      while (j < n && text[j] === '#') {
        hashes += 1;
        j += 1;
      }
      if (text[j] === '"') {
        while (i <= j) {
          out[i] = text[i] ?? ' ';
          i += 1;
        }
        while (i < n) {
          if (text[i] === '"') {
            let matchHashes = 0;
            while (matchHashes < hashes && text[i + 1 + matchHashes] === '#') {
              matchHashes += 1;
            }
            if (matchHashes === hashes) {
              out[i] = '"';
              i += 1;
              for (let k = 0; k < hashes; k += 1) {
                out[i] = '#';
                i += 1;
              }
              break;
            }
          }
          out[i] = text[i] === '\n' ? '\n' : ' ';
          i += 1;
        }
        continue;
      }
    }
    if (ch === '"') {
      out[i] = '"';
      i += 1;
      while (i < n) {
        const c = text[i] ?? '';
        if (c === '\\' && i + 1 < n) {
          out[i] = ' ';
          out[i + 1] = text[i + 1] === '\n' ? '\n' : ' ';
          i += 2;
          continue;
        }
        if (c === '"') {
          out[i] = '"';
          i += 1;
          break;
        }
        out[i] = c === '\n' ? '\n' : ' ';
        i += 1;
      }
      continue;
    }
    out[i] = ch;
    i += 1;
  }

  let result = out.join('');
  // Blank `#[cfg(test)] mod ... { ... }` blocks so inline Rust unit tests never trigger FPs.
  const cfgTestRe =
    /#\[\s*cfg\s*\(\s*test\s*\)\s*\]\s*(?:pub\s+)?mod\s+[A-Za-z_][A-Za-z0-9_]*\s*\{/g;
  for (const m of result.matchAll(cfgTestRe)) {
    const start = m.index ?? 0;
    const openBrace = result.indexOf('{', start);
    if (openBrace < 0) continue;
    const closeBrace = findMatchingDelim(result, openBrace, '{', '}');
    if (closeBrace < 0) continue;
    const slice = result.slice(start, closeBrace + 1);
    const blankedBlock = slice.replace(/[^\n]/g, ' ');
    result = `${result.slice(0, start)}${blankedBlock}${result.slice(closeBrace + 1)}`;
  }
  return result;
}

interface RustFuncDef {
  name: string;
  file: string;
  line: number;
  rawText: string;
  blankedText: string;
  signals: PolyglotSignals;
  explicitPublic: boolean;
}

function collectRustFunctions(
  file: SourceFile,
  blanked: string,
  starts: readonly number[],
  lines: readonly string[]
): Map<string, RustFuncDef> {
  const defs = new Map<string, RustFuncDef>();
  const fnRe =
    /\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(/g;
  for (const m of blanked.matchAll(fnRe)) {
    const name = m[1] ?? '';
    const start = m.index ?? 0;
    const openParen = blanked.indexOf('(', start);
    if (openParen < 0) continue;
    const closeParen = findMatchingDelim(blanked, openParen, '(', ')');
    if (closeParen < 0) continue;
    const openBrace = blanked.indexOf('{', closeParen + 1);
    if (openBrace < 0 || openBrace - closeParen > 260) continue;
    const closeBrace = findMatchingDelim(blanked, openBrace, '{', '}');
    if (closeBrace < 0) continue;

    const rawText = file.content.slice(start, closeBrace + 1);
    const blankedText = blanked.slice(start, closeBrace + 1);
    const line = lineAt(starts, start);
    defs.set(name, {
      name,
      file: file.path,
      line,
      rawText,
      blankedText,
      signals: analyzeTextSignals(rawText, blankedText),
      explicitPublic: hasPublicCommentNearLine(lines, line, '//'),
    });
  }
  return defs;
}

function unquoteRustString(raw: string): string | null {
  const t = raw.trim();
  if (t.startsWith('"') && t.endsWith('"') && t.length >= 2) {
    return t.slice(1, -1);
  }
  const rawMatch = /^r(#*)"([\s\S]*)"\1$/.exec(t);
  return rawMatch?.[2] ?? null;
}

function extractRustRoutes(files: readonly SourceFile[]): ExtractedRoute[] {
  const rsFiles = files.filter((f) => f.path.endsWith('.rs'));
  if (rsFiles.length === 0) return [];

  const blankedByFile = new Map<string, string>();
  const allFuncs = new Map<string, RustFuncDef>();
  const funcsByFile = new Map<string, Map<string, RustFuncDef>>();

  for (const file of rsFiles) {
    const blanked = blankRustCode(file.content);
    blankedByFile.set(file.path, blanked);
    const starts = buildLineStarts(file.content);
    const lines = file.content.split('\n');
    const localFuncs = collectRustFunctions(file, blanked, starts, lines);
    funcsByFile.set(file.path, localFuncs);
    for (const [k, v] of localFuncs) {
      if (!allFuncs.has(k)) allFuncs.set(k, v);
    }
  }

  const resolveRustFn = (filePath: string, expr: string): RustFuncDef | undefined => {
    const cleaned = expr.trim();
    const parts = cleaned.split('::');
    const sym = parts[parts.length - 1]?.replace(/[^A-Za-z0-9_]/g, '') ?? '';
    if (sym === '') return undefined;
    return funcsByFile.get(filePath)?.get(sym) ?? allFuncs.get(sym);
  };

  const routes: ExtractedRoute[] = [];

  for (const file of rsFiles) {
    const raw = file.content;
    const blanked = blankedByFile.get(file.path) ?? '';
    const starts = buildLineStarts(raw);
    const lines = raw.split('\n');

    const isAxum = /\baxum::|\bRouter::new\s*\(/.test(raw);
    const isActix =
      /\bactix_web::|\bweb::scope\s*\(|#\[\s*(?:actix_web::)?(?:get|post|put|patch|delete|route)\s*\(/.test(
        raw
      );
    if (!isAxum && !isActix) continue;

    // (A) Actix-web procedural macro routes: `#[get("/api/orders/{id}")]` + optional `#[protect("ADMIN")]`
    if (isActix) {
      // Collect scoped middleware wrappers: `web::scope("/api/admin").wrap(AuthMiddleware).service(handler)`
      const scopeByHandler = new Map<string, { prefix: string; signals: PolyglotSignals }>();
      const scopeRe = /\bweb::scope\s*\(/g;
      for (const sm of blanked.matchAll(scopeRe)) {
        const sStart = sm.index ?? 0;
        const openP = blanked.indexOf('(', sStart);
        const closeP = findMatchingDelim(blanked, openP, '(', ')');
        if (closeP < 0) continue;
        const scopePrefix = unquoteRustString(raw.slice(openP + 1, closeP)) ?? '';
        // Walk fluent `.wrap(...)`, `.service(...)`, `.route(...)` chain
        let cursor = closeP + 1;
        const scopeSignals = emptySignals();
        const scopeHandlers: string[] = [];
        while (cursor < blanked.length) {
          const rest = blanked.slice(cursor);
          const nextChain = /^\s*\.(wrap|wrap_fn|service|route)\s*\(/.exec(rest);
          if (nextChain === null) break;
          const kind = nextChain[1] ?? '';
          const cOpen = cursor + rest.indexOf('(');
          const cClose = findMatchingDelim(blanked, cOpen, '(', ')');
          if (cClose < 0) break;
          const argRaw = raw.slice(cOpen + 1, cClose);
          const argBlanked = blanked.slice(cOpen + 1, cClose);
          if (kind === 'wrap' || kind === 'wrap_fn') {
            mergeSignals(scopeSignals, analyzeTextSignals(argRaw, argBlanked));
          } else if (kind === 'service') {
            const sym = argBlanked.trim().split('::').pop()?.trim() ?? '';
            if (sym !== '' && /^[A-Za-z_][A-Za-z0-9_]*$/.test(sym)) {
              scopeHandlers.push(sym);
            }
          } else if (kind === 'route') {
            const rArgs = splitTopLevelArgs(argRaw, argBlanked);
            const rPath = unquoteRustString(rArgs[0]?.raw ?? '');
            const rSpec = rArgs[1]?.blanked ?? '';
            if (rPath !== null) {
              const verbMatch = /\bweb::(get|post|put|patch|delete|head)\s*\(\s*\)/.exec(rSpec);
              const toMatch = /\.to\s*\(\s*([A-Za-z0-9_:]+)\s*\)/.exec(rSpec);
              const method = (verbMatch?.[1] ?? 'GET').toUpperCase() as HttpMethod;
              const fnDef = toMatch?.[1] ? resolveRustFn(file.path, toMatch[1]) : undefined;
              const sig = emptySignals();
              mergeSignals(sig, scopeSignals);
              if (fnDef !== undefined) mergeSignals(sig, fnDef.signals);
              const fullPath = joinRoutePaths(scopePrefix, rPath);
              const line = lineAt(starts, cOpen);
              routes.push({
                framework: 'rust-actix',
                method,
                path: fullPath,
                normalizedPath: normalizeRoutePath(fullPath),
                file: fnDef?.file ?? file.path,
                line: fnDef?.line ?? line,
                authGuards: [...sig.authGuards],
                roleGuards: [...sig.roleGuards],
                explicitPublic:
                  sig.explicitPublic ||
                  (fnDef?.explicitPublic ?? false) ||
                  hasPublicCommentNearLine(lines, line, '//'),
                tenantParams: extractPolyglotTenantParams(fullPath),
                referencesActorScope: sig.referencesActorScope,
                performsDataMutationOrRead: sig.performsDataMutationOrRead,
                caseInsensitiveRouting: false,
                handlerName: fnDef?.name ?? toMatch?.[1] ?? 'handler',
              });
            }
          }
          cursor = cClose + 1;
        }
        for (const h of scopeHandlers) {
          const cloned = emptySignals();
          mergeSignals(cloned, scopeSignals);
          scopeByHandler.set(h, { prefix: scopePrefix, signals: cloned });
        }
      }

      // Scan attribute-annotated handlers: `#[get("/path")]` ... `async fn handler(...)`
      const attrRe =
        /#\[\s*(?:actix_web::)?(get|post|put|patch|delete|head|route)\s*\(([^)]*)\)\s*\]/g;
      for (const am of raw.matchAll(attrRe)) {
        const attrStart = am.index ?? 0;
        // Skip matches inside blanked regions (comments or #[cfg(test)])
        if ((blanked[attrStart] ?? ' ') !== '#') continue;
        const verb = (am[1] ?? '').toLowerCase();
        const attrArgs = am[2] ?? '';
        const pathMatch = /"([^"]+)"/.exec(attrArgs);
        if (pathMatch?.[1] === undefined) continue;
        const routePath = pathMatch[1];

        const method: HttpMethod =
          verb === 'route'
            ? ((
                /\bmethod\s*=\s*"([A-Za-z]+)"/.exec(attrArgs)?.[1] ?? 'GET'
              ).toUpperCase() as HttpMethod)
            : (verb.toUpperCase() as HttpMethod);

        // Look ahead for the associated `fn` definition (allowing intervening attributes like `#[protect("ADMIN")]`)
        const afterAttr = blanked.slice(attrStart + am[0].length, attrStart + am[0].length + 600);
        const fnHeaderMatch =
          /\b(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?fn\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:<[^>]*>)?\s*\(/.exec(
            afterAttr
          );
        if (fnHeaderMatch?.[1] === undefined) continue;
        const fnName = fnHeaderMatch[1];
        const betweenRaw = raw.slice(
          attrStart,
          attrStart + am[0].length + (fnHeaderMatch.index ?? 0)
        );
        const fnDef = funcsByFile.get(file.path)?.get(fnName);
        const scoped = scopeByHandler.get(fnName);

        const sig = emptySignals();
        mergeSignals(sig, analyzeTextSignals(betweenRaw, betweenRaw));
        if (scoped !== undefined) mergeSignals(sig, scoped.signals);
        if (fnDef !== undefined) mergeSignals(sig, fnDef.signals);

        const fullPath = joinRoutePaths(scoped?.prefix ?? '', routePath);
        const line = lineAt(starts, attrStart);
        routes.push({
          framework: 'rust-actix',
          method,
          path: fullPath,
          normalizedPath: normalizeRoutePath(fullPath),
          file: file.path,
          line,
          authGuards: [...sig.authGuards],
          roleGuards: [...sig.roleGuards],
          explicitPublic:
            sig.explicitPublic ||
            (fnDef?.explicitPublic ?? false) ||
            hasPublicCommentNearLine(lines, line, '//'),
          tenantParams: extractPolyglotTenantParams(fullPath),
          referencesActorScope: sig.referencesActorScope,
          performsDataMutationOrRead: sig.performsDataMutationOrRead,
          caseInsensitiveRouting: false,
          handlerName: fnName,
        });
      }
    }

    // (B) Axum fluent Router chains: `Router::new().route("/api/orders/:id", get(h1).post(h2)).route_layer(...)`
    if (isAxum) {
      interface PendingAxumRoute {
        method: HttpMethod;
        path: string;
        line: number;
        signals: PolyglotSignals;
        explicitPublic: boolean;
        handlerName: string;
      }

      const routerChains = new Map<string, PendingAxumRoute[]>();
      const routerStartRe = /\bRouter::new\s*\(\s*\)/g;
      for (const rm of blanked.matchAll(routerStartRe)) {
        const startPos = rm.index ?? 0;
        // Check if assigned to a local variable (`let admin = Router::new()...`)
        const beforeLine = blanked.slice(Math.max(0, startPos - 80), startPos);
        const letMatch = /\blet\s+(?:mut\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*$/.exec(
          beforeLine
        );
        const routerVar = letMatch?.[1];

        const chainRoutes: PendingAxumRoute[] = [];
        let cursor = startPos + rm[0].length;
        while (cursor < blanked.length) {
          const rest = blanked.slice(cursor);
          const methodCall = /^\s*\.(route|nest|merge|layer|route_layer|with_state)\s*\(/.exec(
            rest
          );
          if (methodCall === null) break;
          const kind = methodCall[1] ?? '';
          const cOpen = cursor + rest.indexOf('(');
          const cClose = findMatchingDelim(blanked, cOpen, '(', ')');
          if (cClose < 0) break;

          const argRaw = raw.slice(cOpen + 1, cClose);
          const argBlanked = blanked.slice(cOpen + 1, cClose);
          const cArgs = splitTopLevelArgs(argRaw, argBlanked);
          const line = lineAt(starts, cOpen);

          if (kind === 'route' && cArgs.length >= 2) {
            const routePath = unquoteRustString(cArgs[0]?.raw ?? '');
            const routingExprRaw = cArgs[1]?.raw ?? '';
            const routingExprBlanked = cArgs[1]?.blanked ?? '';
            if (routePath !== null) {
              const verbRe = /\b(get|post|put|patch|delete|head|options)\s*\(\s*([^)]+)\)/g;
              for (const vm of routingExprBlanked.matchAll(verbRe)) {
                const verb = (vm[1] ?? 'get').toUpperCase() as HttpMethod;
                const handlerExpr = (vm[2] ?? '').trim();
                const fnDef = resolveRustFn(file.path, handlerExpr);
                const sig = emptySignals();
                mergeSignals(sig, analyzeTextSignals(routingExprRaw, routingExprBlanked));
                if (fnDef !== undefined) mergeSignals(sig, fnDef.signals);
                chainRoutes.push({
                  method: verb,
                  path: routePath,
                  line,
                  signals: sig,
                  explicitPublic:
                    sig.explicitPublic ||
                    (fnDef?.explicitPublic ?? false) ||
                    hasPublicCommentNearLine(lines, line, '//'),
                  handlerName: fnDef?.name ?? handlerExpr.slice(0, 60),
                });
              }
            }
          } else if (kind === 'layer' || kind === 'route_layer') {
            // In Axum, `.layer()` / `.route_layer()` applies to all routes already registered on the chain!
            const layerSig = analyzeTextSignals(argRaw, argBlanked);
            // Also check referenced middleware helper function bodies
            for (const idm of argBlanked.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
              const fnDef = resolveRustFn(file.path, idm[1] ?? '');
              if (fnDef !== undefined) mergeSignals(layerSig, fnDef.signals);
            }
            for (const pr of chainRoutes) {
              mergeSignals(pr.signals, layerSig);
            }
          } else if (kind === 'nest' && cArgs.length >= 2) {
            const nestPrefix = unquoteRustString(cArgs[0]?.raw ?? '') ?? '';
            const childVar = cArgs[1]?.blanked.trim().replace(/\(\s*\)$/, '') ?? '';
            const childRoutes = routerChains.get(childVar);
            if (childRoutes !== undefined) {
              for (const cr of childRoutes) {
                const clonedSig = emptySignals();
                mergeSignals(clonedSig, cr.signals);
                chainRoutes.push({
                  ...cr,
                  path: joinRoutePaths(nestPrefix, cr.path),
                  signals: clonedSig,
                });
              }
              routerChains.delete(childVar);
            }
          } else if (kind === 'merge' && cArgs.length >= 1) {
            const childVar = cArgs[0]?.blanked.trim().replace(/\(\s*\)$/, '') ?? '';
            const childRoutes = routerChains.get(childVar);
            if (childRoutes !== undefined) {
              for (const cr of childRoutes) {
                const clonedSig = emptySignals();
                mergeSignals(clonedSig, cr.signals);
                chainRoutes.push({ ...cr, signals: clonedSig });
              }
              routerChains.delete(childVar);
            }
          }
          cursor = cClose + 1;
        }

        if (routerVar !== undefined) {
          routerChains.set(routerVar, chainRoutes);
        } else {
          for (const pr of chainRoutes) {
            routes.push({
              framework: 'rust-axum',
              method: pr.method,
              path: pr.path,
              normalizedPath: normalizeRoutePath(pr.path),
              file: file.path,
              line: pr.line,
              authGuards: [...pr.signals.authGuards],
              roleGuards: [...pr.signals.roleGuards],
              explicitPublic: pr.explicitPublic || pr.signals.explicitPublic,
              tenantParams: extractPolyglotTenantParams(pr.path),
              referencesActorScope: pr.signals.referencesActorScope,
              performsDataMutationOrRead: pr.signals.performsDataMutationOrRead,
              caseInsensitiveRouting: false,
              handlerName: pr.handlerName,
            });
          }
        }
      }

      // Emit any remaining top-level named Axum routers that were not nested/merged
      for (const list of routerChains.values()) {
        for (const pr of list) {
          routes.push({
            framework: 'rust-axum',
            method: pr.method,
            path: pr.path,
            normalizedPath: normalizeRoutePath(pr.path),
            file: file.path,
            line: pr.line,
            authGuards: [...pr.signals.authGuards],
            roleGuards: [...pr.signals.roleGuards],
            explicitPublic: pr.explicitPublic || pr.signals.explicitPublic,
            tenantParams: extractPolyglotTenantParams(pr.path),
            referencesActorScope: pr.signals.referencesActorScope,
            performsDataMutationOrRead: pr.signals.performsDataMutationOrRead,
            caseInsensitiveRouting: false,
            handlerName: pr.handlerName,
          });
        }
      }
    }
  }

  return routes;
}

/** Extracts routes across Django, Go (`chi`/`gin`/`net/http`), and Rust (`axum`/`actix-web`). */
export function extractPolyglotRoutes(files: readonly SourceFile[]): ExtractedRoute[] {
  return [...extractDjangoRoutes(files), ...extractGoRoutes(files), ...extractRustRoutes(files)];
}
