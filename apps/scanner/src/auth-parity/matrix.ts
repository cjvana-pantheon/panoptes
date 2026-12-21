// Sibling outlier, role-downgrade, BOLA/IDOR, Edge verify_jwt, and cross-layer proxy parity
// analyzer for the Panoptes auth-parity scanner.
//
// Zero external dependencies; 100% deterministic.

import type { ExtractedProxyRule, ProxyKind } from './extract-proxy.js';
import type { ExtractedRoute, HttpMethod, RouteFramework } from './extract-routes.js';

export const AUTH_PARITY_RULE_IDS = [
  'auth-parity-sibling-outlier',
  'auth-parity-role-downgrade-outlier',
  'auth-parity-bola-idor-outlier',
  'auth-parity-edge-verify-jwt-unverified',
  'auth-parity-proxy-origin-mismatch',
] as const;

export type AuthParityRuleId = (typeof AUTH_PARITY_RULE_IDS)[number];

export type AuthParitySeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface PeerEvidence {
  method: HttpMethod;
  path: string;
  file: string;
  line: number;
  guards: string[];
}

export interface PrefixCoverageStat {
  workspace: string;
  prefix: string;
  totalRoutes: number;
  publicRoutes: number;
  evaluatedRoutes: number;
  authenticatedRoutes: number;
  roleGuardedRoutes: number;
  unauthenticatedRoutes: number;
  authCoverage: number;
  dominantAuthGuards: string[];
  dominantRoleGuards: string[];
}

export interface AuthParityFinding {
  ruleId: AuthParityRuleId;
  severity: AuthParitySeverity;
  cwe: string;
  cweList: string[];
  title: string;
  message: string;
  remediation: string;
  file: string;
  line: number;
  /** Stable, line-number-free fingerprint anchor. */
  anchor: string;
  prefix?: string;
  method?: HttpMethod;
  routePath?: string;
  framework?: RouteFramework | ProxyKind;
  peerEvidence: PeerEvidence[];
  evidence: Record<string, string | number | boolean | null>;
}

export interface MatrixAnalysisOptions {
  /** Minimum guarded sibling routes before flagging an outlier. Default: 2. */
  minGuardedSiblings?: number;
  /** Minimum auth coverage ratio (0..1) in a prefix group. Default: 0.7. */
  minAuthCoverage?: number;
  /** Minimum role-guard coverage ratio (0..1) among authenticated siblings. Default: 0.7. */
  minRoleCoverage?: number;
  /** Minimum actor-scope coverage ratio (0..1) among parameterized DB siblings. Default: 0.65. */
  minScopeCoverage?: number;
  /** Rules to disable (optional). */
  disabledRules?: ReadonlySet<AuthParityRuleId>;
  /** Emit Supabase Edge `verify_jwt = false` findings. Default: true. */
  includeEdgeVerifyJwt?: boolean;
}

export interface MatrixAnalysisResult {
  prefixStats: PrefixCoverageStat[];
  findings: AuthParityFinding[];
}

const STRUCTURAL_SEGMENTS = new Set<string>(['api', 'rest', 'rpc', 'graphql']);

const INHERENTLY_PUBLIC_SEGMENTS = new Set<string>([
  'health',
  'healthz',
  'readyz',
  'livez',
  'readiness',
  'liveness',
  'ping',
  'metrics',
  'login',
  'signin',
  'sign-in',
  'logout',
  'signout',
  'sign-out',
  'signup',
  'sign-up',
  'register',
  'callback',
  'oauth',
  'oauth2',
  'oidc',
  'sso',
  'saml',
  'jwks',
  'jwks.json',
  'forgot-password',
  'reset-password',
  'verify-email',
  'magic-link',
  'csrf',
  'webhook',
  'webhooks',
  'public',
  '.well-known',
  'well-known',
  'robots.txt',
  'sitemap.xml',
  'favicon.ico',
  'openapi.json',
  'openapi',
  'swagger',
  'manifest.json',
]);

const PRIVILEGED_SEGMENTS = new Set<string>([
  'admin',
  'superadmin',
  'ops',
  'internal',
  'staff',
  'billing',
  'payments',
  'secrets',
  'keys',
  'debug',
  'system',
  'audit',
  'export',
  'exports',
  'backoffice',
  'impersonate',
]);

const ROLE_REQUIRED_ADMIN_SEGMENTS = new Set<string>([
  'admin',
  'superadmin',
  'ops',
  'internal',
  'staff',
  'billing',
  'payments',
  'export',
  'exports',
  'backoffice',
  'impersonate',
]);

const SENSITIVE_PROXY_EXPOSURE_SEGMENTS = new Set<string>([
  'admin',
  'superadmin',
  'ops',
  'internal',
  'debug',
  'metrics',
  'staff',
  'system',
]);

const MUTATING_METHODS = new Set<HttpMethod>(['POST', 'PUT', 'PATCH', 'DELETE']);
const CRUD_MUTATING_METHODS = new Set<HttpMethod>(['PUT', 'PATCH', 'DELETE']);

const NON_MUTATING_PUBLIC_SEGMENTS = new Set<string>([
  'webhook',
  'webhooks',
  'sso',
  'saml',
  'oauth',
  'oauth2',
  'oidc',
  'metrics',
  'reset-password',
  'forgot-password',
  'health',
  'healthz',
  'readyz',
  'livez',
  'readiness',
  'liveness',
  'ping',
  'jwks',
  'jwks.json',
  'openapi',
  'openapi.json',
  'swagger',
]);

const SELF_SERVICE_SEGMENTS = new Set<string>(['me', 'profile', 'self', 'whoami', 'session']);

const GLOBAL_ADMIN_GUARD_RE =
  /\b(?:requireSuperAdmin|requireAdmin|adminOnly|superAdminOnly|requireOps|opsOnly|get_current_admin|get_current_superuser|admin_required)\b|:(?:super_?admin|admin|ops|staff|root|system_?admin)\b/i;

const SEVERITY_RANK: Record<AuthParitySeverity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

function isVersionSegment(seg: string): boolean {
  return /^v\d+$/.test(seg.toLowerCase());
}

/** Derives a monorepo workspace bucket (`apps/*`, `services/*`, `packages/*`, `workers/*`, `backend`, `frontend`, or `.`). */
export function workspaceRootOf(filePath: string): string {
  const parts = filePath.split('/');
  if (
    parts.length >= 3 &&
    (parts[0] === 'apps' ||
      parts[0] === 'services' ||
      parts[0] === 'packages' ||
      parts[0] === 'workers') &&
    parts[1] !== undefined
  ) {
    return `${parts[0]}/${parts[1]}`;
  }
  if (parts.length >= 2 && (parts[0] === 'backend' || parts[0] === 'frontend')) {
    return parts[0];
  }
  return '.';
}

/** Returns true for standard inherently public endpoints excluded from sibling auth-outlier alerts. */
export function isInherentlyPublicRoute(route: ExtractedRoute): boolean {
  if (route.explicitPublic) return true;
  if (route.method === 'OPTIONS' || route.method === 'HEAD') return true;
  const segments = route.normalizedPath
    .split('/')
    .filter((s) => s !== '' && s !== ':param')
    .map((s) => s.toLowerCase());
  if (segments.length === 0) return true;
  // Never auto-exempt routes under privileged namespaces (admin, internal, ops, staff, billing, etc.).
  if (segments.some((seg) => PRIVILEGED_SEGMENTS.has(seg))) return false;
  const isCrudMutation = CRUD_MUTATING_METHODS.has(route.method);
  return segments.some((seg) => {
    if (!INHERENTLY_PUBLIC_SEGMENTS.has(seg)) return false;
    if (isCrudMutation && NON_MUTATING_PUBLIC_SEGMENTS.has(seg)) return false;
    return true;
  });
}

function isSelfServicePath(normalizedPath: string): boolean {
  const segments = normalizedPath
    .split('/')
    .filter((s) => s !== '' && s !== ':param')
    .map((s) => s.toLowerCase());
  const last = segments[segments.length - 1];
  return last !== undefined && SELF_SERVICE_SEGMENTS.has(last);
}

function isPrivilegedPrefix(prefix: string): boolean {
  const segments = prefix
    .split('/')
    .filter((s) => s !== '')
    .map((s) => s.toLowerCase());
  return segments.some((seg) => PRIVILEGED_SEGMENTS.has(seg));
}

function isSensitiveProxyPath(normalizedPath: string): boolean {
  const segments = normalizedPath
    .split('/')
    .filter((s) => s !== '' && s !== ':param')
    .map((s) => s.toLowerCase());
  return segments.some((seg) => SENSITIVE_PROXY_EXPOSURE_SEGMENTS.has(seg));
}

/** Computes the namespace prefix for a route given all sibling normalized paths in its workspace. */
export function computeNamespacePrefix(
  normalizedPath: string,
  allWorkspacePaths: ReadonlySet<string>
): string {
  const segments = normalizedPath.split('/').filter((s) => s !== '');
  if (segments.length === 0) return '/';

  let idx = 0;
  while (
    idx < segments.length &&
    (STRUCTURAL_SEGMENTS.has((segments[idx] ?? '').toLowerCase()) ||
      isVersionSegment(segments[idx] ?? ''))
  ) {
    idx += 1;
  }

  // Only structural segments (e.g. `/api` or `/api/v1`)
  if (idx >= segments.length) {
    return `/${segments.join('/')}`;
  }

  const domainPrefix = `/${segments.slice(0, idx + 1).join('/')}`;
  if (segments.length > idx + 1) {
    // Has sub-segments like `/api/admin/export` or `/api/v1/projects/:param` -> `/api/admin` or `/api/v1/projects`
    return domainPrefix;
  }

  // Single segment after structural prefix (e.g. `/api/projects` or `/api/export`):
  // If other routes exist under `<domainPrefix>/...`, keep it inside `domainPrefix`;
  // otherwise group with the parent structural prefix (`/api` or `/`).
  const childPrefix = `${domainPrefix}/`;
  for (const other of allWorkspacePaths) {
    if (other.startsWith(childPrefix)) return domainPrefix;
  }
  return idx > 0 ? `/${segments.slice(0, idx).join('/')}` : '/';
}

function topGuards(routes: readonly ExtractedRoute[], kind: 'auth' | 'role', limit = 3): string[] {
  const counts = new Map<string, number>();
  for (const r of routes) {
    const list = kind === 'role' ? r.roleGuards : r.authGuards;
    const unique = new Set(list);
    for (const g of unique) {
      counts.set(g, (counts.get(g) ?? 0) + 1);
    }
  }
  return [...counts.entries()]
    .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
    .slice(0, limit)
    .map(([name]) => name);
}

function toPeerEvidence(
  routes: readonly ExtractedRoute[],
  kind: 'auth' | 'role' | 'scope',
  limit = 5
): PeerEvidence[] {
  return routes.slice(0, limit).map((r) => ({
    method: r.method,
    path: r.path,
    file: r.file,
    line: r.line,
    guards:
      kind === 'role'
        ? [...r.roleGuards]
        : kind === 'scope'
          ? r.authGuards.length > 0
            ? [...r.authGuards, 'actor-scope']
            : ['actor-scope']
          : [...r.authGuards],
  }));
}

function canonicalTenantFamily(paramName: string): string {
  const lower = paramName.toLowerCase().replace(/_?id$/, '');
  if (lower === 'org' || lower === 'organization') return 'org';
  if (lower === 'tenant') return 'tenant';
  if (lower === 'project') return 'project';
  if (lower === 'account') return 'account';
  if (lower === 'workspace') return 'workspace';
  if (lower === 'team') return 'team';
  if (lower === 'company') return 'company';
  if (lower === 'customer') return 'customer';
  if (lower === 'user' || lower === 'member' || lower === 'owner') return 'user';
  return lower === '' ? 'resource' : lower;
}

/** Rejects potentially catastrophic regexes so proxy regex evaluation stays strictly linear. */
function isSafeBoundedRegex(pattern: string): boolean {
  if (pattern.length === 0 || pattern.length > 200) return false;
  // Reject backreferences and lookbehinds
  if (/\\[1-9]|\(\?<[=!]/.test(pattern)) return false;
  // Reject adjacent unbounded wildcards
  if (/\.\*[^/]*\.\*|\.\+[^/]*\.\+/.test(pattern)) return false;

  // Reject nested quantifiers (a group containing a quantifier followed by another quantifier).
  const groupHasQuantifier: boolean[] = [];
  let inClass = false;
  let totalQuantifiers = 0;
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i] ?? '';
    if (ch === '\\') {
      i += 1;
      continue;
    }
    if (ch === '[') {
      inClass = true;
      continue;
    }
    if (ch === ']') {
      inClass = false;
      continue;
    }
    if (inClass) continue;
    if (ch === '(') {
      groupHasQuantifier.push(false);
      continue;
    }
    if (ch === ')') {
      const hadQ = groupHasQuantifier.pop() ?? false;
      const next = pattern[i + 1] ?? '';
      if (hadQ && (next === '*' || next === '+' || next === '?' || next === '{')) {
        return false;
      }
      if (hadQ && groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
      continue;
    }
    if (ch === '*' || ch === '+' || ch === '{') {
      totalQuantifiers += 1;
      if (totalQuantifiers > 6) return false;
      if (groupHasQuantifier.length > 0) {
        groupHasQuantifier[groupHasQuantifier.length - 1] = true;
      }
    }
  }
  return true;
}

function globSegmentMatch(patternSeg: string, pathSeg: string): boolean {
  if (patternSeg === '*' || patternSeg === '**') return true;
  if (!patternSeg.includes('*')) return patternSeg === pathSeg;
  const parts = patternSeg.split('*');
  let pos = 0;
  for (let i = 0; i < parts.length; i += 1) {
    const part = parts[i] ?? '';
    if (i === 0) {
      if (!pathSeg.startsWith(part)) return false;
      pos = part.length;
    } else if (i === parts.length - 1) {
      if (!pathSeg.endsWith(part) || pathSeg.length - part.length < pos) return false;
    } else {
      const idx = pathSeg.indexOf(part, pos);
      if (idx < 0) return false;
      pos = idx + part.length;
    }
  }
  return true;
}

function globPatternCoversPath(rawGlob: string, normRoute: string): boolean {
  let clean = rawGlob.trim().toLowerCase();
  const protoIdx = clean.indexOf('://');
  if (protoIdx >= 0) {
    const slash = clean.indexOf('/', protoIdx + 3);
    clean = slash >= 0 ? clean.slice(slash) : '/';
  } else if (!clean.startsWith('/') && clean.includes('/')) {
    const slash = clean.indexOf('/');
    if (clean.slice(0, slash).includes('.')) clean = clean.slice(slash);
  }
  if (!clean.startsWith('/')) clean = `/${clean}`;

  const patSegs = clean.split('/').filter((s) => s !== '');
  const routeSegs = normRoute.split('/').filter((s) => s !== '');

  // Linear iterative DP over segments (max 64 segments).
  if (patSegs.length > 64 || routeSegs.length > 64) return false;
  let pi = 0;
  let ri = 0;
  while (pi < patSegs.length && ri < routeSegs.length) {
    const ps = patSegs[pi] ?? '';
    if (ps === '**') {
      if (pi === patSegs.length - 1) return true;
      // Advance ri to match remainder
      for (let k = ri; k <= routeSegs.length; k += 1) {
        if (
          globPatternCoversPath(
            `/${patSegs.slice(pi + 1).join('/')}`,
            `/${routeSegs.slice(k).join('/')}`
          )
        ) {
          return true;
        }
      }
      return false;
    }
    if (pi === patSegs.length - 1 && (ps === '*' || ps.endsWith('*'))) {
      // Trailing `*` (e.g. `/api/admin*` or `/api/*`) covers this segment and any deeper subpaths.
      return globSegmentMatch(ps, routeSegs[ri] ?? '');
    }
    if (!globSegmentMatch(ps, routeSegs[ri] ?? '')) return false;
    pi += 1;
    ri += 1;
  }
  if (pi === patSegs.length && ri === routeSegs.length) return true;
  if (pi === patSegs.length - 1 && (patSegs[pi] === '*' || patSegs[pi] === '**')) return true;
  return false;
}

function proxyRuleCoversPath(rule: ExtractedProxyRule, routePath: string): boolean {
  const normRoute = routePath.toLowerCase();
  const normProxy = rule.normalizedPath.toLowerCase();
  if (rule.matchKind === 'catch_all' || normProxy === '/') return true;
  if (rule.matchKind === 'exact') return normRoute === normProxy;

  if (rule.matchKind === 'regex_cs' || rule.matchKind === 'regex_ci') {
    const rawPat = rule.rawPath.replace(/^\(\?i\)/, '');
    if (isSafeBoundedRegex(rawPat)) {
      try {
        const re = new RegExp(rawPat, 'i');
        return re.test(normRoute) || re.test(routePath);
      } catch {
        // Fall through to normalized prefix check on malformed regex.
      }
    }
    return normRoute === normProxy || normRoute.startsWith(`${normProxy}/`);
  }

  if (rule.matchKind === 'glob' && rule.rawPath.includes('*')) {
    const trimmed = rule.rawPath.trim();
    const firstStar = trimmed.indexOf('*');
    const isSimpleTrailingWildcard =
      firstStar >= 0 &&
      firstStar >= trimmed.length - 2 &&
      !trimmed.slice(0, firstStar).includes('*');
    if (!isSimpleTrailingWildcard) {
      return globPatternCoversPath(trimmed, normRoute);
    }
  }

  return normRoute === normProxy || normRoute.startsWith(`${normProxy}/`);
}

function proxyAppliesToWorkspace(proxyFile: string, routeFile: string): boolean {
  const proxyWs = workspaceRootOf(proxyFile);
  if (proxyWs === '.') return true;
  return proxyWs === workspaceRootOf(routeFile);
}

/**
 * Models Nginx's exact location selection precedence within a server block:
 *   1. Exact match (`=`)
 *   2. Longest prefix match; if `^~` (`prefix_priority`), stop immediately
 *   3. First matching regex (`~` / `~*`) in declaration order
 *   4. Fallback to the longest prefix / catch-all match from step 2
 */
function resolveWinningNginxRule(
  scopeRules: readonly ExtractedProxyRule[],
  routePath: string
): ExtractedProxyRule | null {
  // 1. Exact (`=`)
  for (const r of scopeRules) {
    if (r.matchKind === 'exact' && proxyRuleCoversPath(r, routePath)) {
      return r;
    }
  }

  // 2. Longest prefix (`prefix`, `prefix_priority`, `catch_all`)
  let bestPrefix: ExtractedProxyRule | null = null;
  let bestLen = -1;
  for (const r of scopeRules) {
    if (
      r.matchKind !== 'prefix' &&
      r.matchKind !== 'prefix_priority' &&
      r.matchKind !== 'catch_all'
    ) {
      continue;
    }
    if (!proxyRuleCoversPath(r, routePath)) continue;
    const len = r.normalizedPath === '/' ? 1 : r.normalizedPath.length;
    if (len > bestLen) {
      bestLen = len;
      bestPrefix = r;
    }
  }

  if (bestPrefix !== null && bestPrefix.matchKind === 'prefix_priority') {
    return bestPrefix;
  }

  // 3. First matching regex (`~` / `~*`) in declaration order overrides non-`^~` prefixes!
  for (const r of scopeRules) {
    if (
      (r.matchKind === 'regex_cs' || r.matchKind === 'regex_ci') &&
      proxyRuleCoversPath(r, routePath)
    ) {
      return r;
    }
  }

  // 4. Fallback to longest prefix / catch-all match
  return bestPrefix;
}

function sensitivePrefixOf(normalizedPath: string): string {
  const segments = normalizedPath.split('/').filter((s) => s !== '');
  for (let i = 0; i < segments.length; i += 1) {
    const seg = (segments[i] ?? '').toLowerCase();
    if (SENSITIVE_PROXY_EXPOSURE_SEGMENTS.has(seg)) {
      return `/${segments.slice(0, i + 1).join('/')}`;
    }
  }
  return normalizedPath;
}

export function analyzeAuthParityMatrix(
  routes: readonly ExtractedRoute[],
  proxyRules: readonly ExtractedProxyRule[],
  options: MatrixAnalysisOptions = {}
): MatrixAnalysisResult {
  const minGuardedSiblings = options.minGuardedSiblings ?? 2;
  const minAuthCoverage = options.minAuthCoverage ?? 0.7;
  const minRoleCoverage = options.minRoleCoverage ?? 0.7;
  const minScopeCoverage = options.minScopeCoverage ?? 0.65;
  const disabled = options.disabledRules ?? new Set<AuthParityRuleId>();

  const findings: AuthParityFinding[] = [];
  const prefixStats: PrefixCoverageStat[] = [];

  // Partition non-edge web routes by workspace root.
  const webRoutes = routes.filter((r) => r.framework !== 'supabase-edge');
  const workspacePaths = new Map<string, Set<string>>();
  for (const r of webRoutes) {
    const ws = workspaceRootOf(r.file);
    let set = workspacePaths.get(ws);
    if (set === undefined) {
      set = new Set<string>();
      workspacePaths.set(ws, set);
    }
    set.add(r.normalizedPath);
  }

  // Group routes by `(workspace, prefix)`
  const groups = new Map<string, { workspace: string; prefix: string; routes: ExtractedRoute[] }>();
  const routePrefixMap = new Map<ExtractedRoute, { workspace: string; prefix: string }>();
  for (const r of webRoutes) {
    const ws = workspaceRootOf(r.file);
    const paths = workspacePaths.get(ws) ?? new Set<string>();
    const prefix = computeNamespacePrefix(r.normalizedPath, paths);
    routePrefixMap.set(r, { workspace: ws, prefix });
    const key = `${ws}\0${prefix}`;
    let grp = groups.get(key);
    if (grp === undefined) {
      grp = { workspace: ws, prefix, routes: [] };
      groups.set(key, grp);
    }
    grp.routes.push(r);
  }

  const sortedGroups = [...groups.values()].sort(
    (a, b) => a.workspace.localeCompare(b.workspace) || a.prefix.localeCompare(b.prefix)
  );

  // Track which workspaces already use RBAC / role guards so privileged admin/billing/export
  // routes missing role guards are caught even when an entire sub-router omitted role checks,
  // without false-positiving on single-tenant apps that do not use role guards at all.
  const workspaceRoleRoutes = new Map<string, ExtractedRoute[]>();
  for (const r of webRoutes) {
    if (r.roleGuards.length === 0) continue;
    const ws = workspaceRootOf(r.file);
    const list = workspaceRoleRoutes.get(ws) ?? [];
    list.push(r);
    workspaceRoleRoutes.set(ws, list);
  }

  const emittedSiblingAnchors = new Set<string>();
  const emittedRoleAnchors = new Set<string>();

  // -------------------------------------------------------------------------
  // Analysis 1 & 2: Sibling Auth Outlier & Role Downgrade Outlier
  // -------------------------------------------------------------------------
  for (const grp of sortedGroups) {
    const publicRoutes = grp.routes.filter(isInherentlyPublicRoute);
    const evaluated = grp.routes.filter((r) => !isInherentlyPublicRoute(r));
    const guarded = evaluated.filter((r) => r.authGuards.length > 0 || r.roleGuards.length > 0);
    const unguarded = evaluated.filter(
      (r) => r.authGuards.length === 0 && r.roleGuards.length === 0
    );
    const roleGuarded = evaluated.filter((r) => r.roleGuards.length > 0);

    const coverage = evaluated.length === 0 ? 1 : guarded.length / evaluated.length;
    const domAuth = topGuards(guarded, 'auth');
    const domRole = topGuards(roleGuarded, 'role');

    prefixStats.push({
      workspace: grp.workspace,
      prefix: grp.prefix,
      totalRoutes: grp.routes.length,
      publicRoutes: publicRoutes.length,
      evaluatedRoutes: evaluated.length,
      authenticatedRoutes: guarded.length,
      roleGuardedRoutes: roleGuarded.length,
      unauthenticatedRoutes: unguarded.length,
      authCoverage: Number(coverage.toFixed(4)),
      dominantAuthGuards: domAuth,
      dominantRoleGuards: domRole,
    });

    const prefixLabel = grp.prefix === '/' ? '/*' : `${grp.prefix}/*`;

    // 1. Missing-auth sibling outlier (plus same-file/same-prefix mutating route outlier)
    if (!disabled.has('auth-parity-sibling-outlier') && unguarded.length > 0) {
      const meetsPrefixThreshold =
        guarded.length >= minGuardedSiblings && coverage >= minAuthCoverage;
      const guardLabel = domAuth.length > 0 ? domAuth.join(', ') : 'authentication middleware';
      const peers = toPeerEvidence(guarded, 'auth');

      for (const outlier of unguarded) {
        const sameFileGuarded = guarded.filter((r) => r.file === outlier.file);
        const isMutatingSameRouterOutlier =
          MUTATING_METHODS.has(outlier.method) &&
          ((guarded.length >= minGuardedSiblings && coverage >= 0.5) ||
            (sameFileGuarded.length >= 1 &&
              sameFileGuarded.length / (sameFileGuarded.length + 1) >= 0.5 &&
              evaluated.length >= 2));

        if (!meetsPrefixThreshold && !isMutatingSameRouterOutlier) continue;

        const isCritical = isPrivilegedPrefix(grp.prefix) || MUTATING_METHODS.has(outlier.method);
        const severity: AuthParitySeverity = isCritical ? 'critical' : 'high';
        const cweList = isCritical ? ['CWE-862', 'CWE-306'] : ['CWE-862'];
        const anchor = `auth-parity:sibling:${grp.workspace}:${grp.prefix}:${outlier.method}:${outlier.normalizedPath}:${outlier.file}`;
        if (emittedSiblingAnchors.has(anchor)) continue;
        emittedSiblingAnchors.add(anchor);

        const effectivePeers = meetsPrefixThreshold
          ? peers
          : toPeerEvidence(sameFileGuarded.length > 0 ? sameFileGuarded : guarded, 'auth');
        const effectiveGuardLabel = meetsPrefixThreshold
          ? guardLabel
          : topGuards(sameFileGuarded.length > 0 ? sameFileGuarded : guarded, 'auth').join(', ') ||
            guardLabel;

        findings.push({
          ruleId: 'auth-parity-sibling-outlier',
          severity,
          cwe: 'CWE-862',
          cweList,
          title: `Missing authentication on ${outlier.method} ${outlier.path} (sibling outlier under ${prefixLabel})`,
          message:
            `${guarded.length} of ${evaluated.length} routes under ${prefixLabel} enforce ` +
            `${effectiveGuardLabel}; ${outlier.method} ${outlier.path} at ${outlier.file}:${outlier.line} ` +
            'has no auth middleware or handler check.',
          remediation:
            `Apply the same authentication guard (${effectiveGuardLabel}) used by sibling routes under ` +
            `${prefixLabel}, or add an explicit // panoptes-auth: public (or @public) annotation ` +
            'if this endpoint is intentionally unauthenticated.',
          file: outlier.file,
          line: outlier.line,
          anchor,
          prefix: grp.prefix,
          method: outlier.method,
          routePath: outlier.path,
          framework: outlier.framework,
          peerEvidence: effectivePeers,
          evidence: {
            prefix: prefixLabel,
            method: outlier.method,
            route: outlier.path,
            framework: outlier.framework,
            guarded_siblings: guarded.length,
            total_siblings: evaluated.length,
            coverage_pct: Math.round(coverage * 100),
            dominant_guards: effectiveGuardLabel,
          },
        });
      }
    }

    // 2. Role downgrade outlier (authenticated with basic auth only where siblings enforce a role guard,
    //    or privileged admin/billing/export routes lacking role checks in an RBAC-enabled workspace)
    const roleEligible = guarded.filter((r) => !isSelfServicePath(r.normalizedPath));
    const roleGuardedEligible = roleEligible.filter((r) => r.roleGuards.length > 0);
    const basicOnly = roleEligible.filter((r) => r.roleGuards.length === 0);
    const roleCoverage =
      roleEligible.length === 0 ? 0 : roleGuardedEligible.length / roleEligible.length;
    const wsRolePeers = workspaceRoleRoutes.get(grp.workspace) ?? [];

    if (!disabled.has('auth-parity-role-downgrade-outlier') && basicOnly.length > 0) {
      const meetsRolePrefixThreshold =
        roleGuardedEligible.length >= minGuardedSiblings && roleCoverage >= minRoleCoverage;

      for (const outlier of basicOnly) {
        const routeSegs = outlier.normalizedPath
          .split('/')
          .filter((s) => s !== '' && s !== ':param')
          .map((s) => s.toLowerCase());
        const isPrivilegedAdminBillingExport = routeSegs.some((seg) =>
          ROLE_REQUIRED_ADMIN_SEGMENTS.has(seg)
        );
        const meetsPrivilegedRbacFallback =
          isPrivilegedAdminBillingExport &&
          wsRolePeers.length >= minGuardedSiblings &&
          (roleGuardedEligible.length >= 1 ||
            MUTATING_METHODS.has(outlier.method) ||
            routeSegs.some(
              (s) =>
                s === 'admin' ||
                s === 'superadmin' ||
                s === 'export' ||
                s === 'exports' ||
                s === 'billing'
            ));

        if (!meetsRolePrefixThreshold && !meetsPrivilegedRbacFallback) continue;

        const peerPool = roleGuardedEligible.length > 0 ? roleGuardedEligible : wsRolePeers;
        const roleLabel =
          (roleGuardedEligible.length > 0 ? domRole : topGuards(wsRolePeers, 'role')).join(', ') ||
          'a role guard';
        const peers = toPeerEvidence(peerPool, 'role');
        const currentAuth = outlier.authGuards.join(', ') || 'basic auth';
        const anchor = `auth-parity:role-downgrade:${grp.workspace}:${grp.prefix}:${outlier.method}:${outlier.normalizedPath}:${outlier.file}`;
        if (emittedRoleAnchors.has(anchor)) continue;
        emittedRoleAnchors.add(anchor);

        findings.push({
          ruleId: 'auth-parity-role-downgrade-outlier',
          severity: 'high',
          cwe: 'CWE-863',
          cweList: ['CWE-863', 'CWE-862'],
          title: `Role guard downgraded on ${outlier.method} ${outlier.path} under ${prefixLabel}`,
          message: meetsRolePrefixThreshold
            ? `${roleGuardedEligible.length} of ${roleEligible.length} authenticated routes under ${prefixLabel} ` +
              `enforce role guard ${roleLabel}; ${outlier.method} ${outlier.path} at ` +
              `${outlier.file}:${outlier.line} only checks ${currentAuth} without a role/privilege guard.`
            : `Privileged route ${outlier.method} ${outlier.path} at ${outlier.file}:${outlier.line} ` +
              `only checks ${currentAuth} without a role/admin guard (${roleLabel} is enforced on ` +
              `${peerPool.length} peer route(s) in workspace ${grp.workspace}).`,
          remediation:
            `Enforce ${roleLabel} (or an equivalent RBAC/privilege check) on ${outlier.method} ` +
            `${outlier.path} to match peer routes under ${prefixLabel}.`,
          file: outlier.file,
          line: outlier.line,
          anchor,
          prefix: grp.prefix,
          method: outlier.method,
          routePath: outlier.path,
          framework: outlier.framework,
          peerEvidence: peers,
          evidence: {
            prefix: prefixLabel,
            method: outlier.method,
            route: outlier.path,
            framework: outlier.framework,
            role_guarded_siblings: roleGuardedEligible.length,
            authenticated_siblings: roleEligible.length,
            role_coverage_pct: Math.round(roleCoverage * 100),
            dominant_role_guards: roleLabel,
            outlier_auth_guards: currentAuth,
          },
        });
      }
    }
  }

  // -------------------------------------------------------------------------
  // Analysis 3: BOLA / IDOR Tenant-Scope Outlier
  // -------------------------------------------------------------------------
  if (!disabled.has('auth-parity-bola-idor-outlier')) {
    const bolaCandidates = webRoutes.filter(
      (r) =>
        !isInherentlyPublicRoute(r) &&
        r.tenantParams.length > 0 &&
        r.performsDataMutationOrRead &&
        (r.authGuards.length > 0 || r.roleGuards.length > 0)
    );

    const emittedBolaRoutes = new Set<ExtractedRoute>();

    const evaluateBolaGroup = (groupLabel: string, members: readonly ExtractedRoute[]): void => {
      const scoped = members.filter((r) => r.referencesActorScope);
      if (scoped.length < minGuardedSiblings) return;

      const scopedMostlyGlobalAdmin =
        scoped.filter((r) => r.roleGuards.some((g) => GLOBAL_ADMIN_GUARD_RE.test(g))).length /
          scoped.length >=
        0.5;
      // Exclude global-admin cross-tenant endpoints from tenant-user BOLA comparison.
      const eligible = scopedMostlyGlobalAdmin
        ? members
        : members.filter((r) => !r.roleGuards.some((g) => GLOBAL_ADMIN_GUARD_RE.test(g)));
      const eligibleScoped = eligible.filter((r) => r.referencesActorScope);
      const unscoped = eligible.filter((r) => !r.referencesActorScope);
      if (eligibleScoped.length < minGuardedSiblings || unscoped.length === 0) return;
      const scopeCov = eligibleScoped.length / eligible.length;
      if (scopeCov < minScopeCoverage) return;

      const peers = toPeerEvidence(eligibleScoped, 'scope');

      for (const outlier of unscoped) {
        if (emittedBolaRoutes.has(outlier)) continue;

        emittedBolaRoutes.add(outlier);
        const meta = routePrefixMap.get(outlier);
        const ws = meta?.workspace ?? workspaceRootOf(outlier.file);
        const prefix = meta?.prefix ?? '/';
        const paramsLabel = outlier.tenantParams.join(', ');
        const anchor = `auth-parity:bola:${ws}:${outlier.method}:${outlier.normalizedPath}:${outlier.file}`;

        findings.push({
          ruleId: 'auth-parity-bola-idor-outlier',
          severity: 'high',
          cwe: 'CWE-639',
          cweList: ['CWE-639', 'CWE-863'],
          title: `Potential BOLA/IDOR on ${outlier.method} ${outlier.path} (unscoped ${paramsLabel})`,
          message:
            `${eligibleScoped.length} of ${eligible.length} parameterized routes in ${groupLabel} enforce ` +
            `authenticated actor/tenant scoping; ${outlier.method} ${outlier.path} at ` +
            `${outlier.file}:${outlier.line} reads/writes data using (${paramsLabel}) without ` +
            'referencing the authenticated actor or tenant scope.',
          remediation:
            `Verify that the authenticated actor/session is authorized for the requested ` +
            `(${paramsLabel}) resource (for example via session.orgId/actor.id checks, ` +
            'authorizeTenant/assertMember middleware, or row-level security bound to the caller).',
          file: outlier.file,
          line: outlier.line,
          anchor,
          prefix,
          method: outlier.method,
          routePath: outlier.path,
          framework: outlier.framework,
          peerEvidence: peers,
          evidence: {
            group: groupLabel,
            method: outlier.method,
            route: outlier.path,
            framework: outlier.framework,
            tenant_params: paramsLabel,
            scoped_siblings: eligibleScoped.length,
            total_parameterized_siblings: eligible.length,
            scope_coverage_pct: Math.round(scopeCov * 100),
          },
        });
      }
    };

    // First pass: same `(workspace, prefix)`
    const byPrefix = new Map<string, { label: string; routes: ExtractedRoute[] }>();
    for (const r of bolaCandidates) {
      const meta = routePrefixMap.get(r);
      const ws = meta?.workspace ?? workspaceRootOf(r.file);
      const prefix = meta?.prefix ?? '/';
      const key = `${ws}\0${prefix}`;
      let bucket = byPrefix.get(key);
      if (bucket === undefined) {
        bucket = { label: prefix === '/' ? '/*' : `${prefix}/*`, routes: [] };
        byPrefix.set(key, bucket);
      }
      bucket.routes.push(r);
    }
    for (const bucket of [...byPrefix.values()].sort((a, b) => a.label.localeCompare(b.label))) {
      evaluateBolaGroup(bucket.label, bucket.routes);
    }

    // Second pass: same `(workspace, tenantParamFamily)` for parameterized routes spread across prefixes
    const byParamFamily = new Map<string, { label: string; routes: ExtractedRoute[] }>();
    for (const r of bolaCandidates) {
      const ws = workspaceRootOf(r.file);
      const families = new Set(r.tenantParams.map(canonicalTenantFamily));
      for (const fam of families) {
        const key = `${ws}\0${fam}`;
        let bucket = byParamFamily.get(key);
        if (bucket === undefined) {
          bucket = { label: `:${fam}Id routes`, routes: [] };
          byParamFamily.set(key, bucket);
        }
        bucket.routes.push(r);
      }
    }
    for (const bucket of [...byParamFamily.values()].sort((a, b) =>
      a.label.localeCompare(b.label)
    )) {
      evaluateBolaGroup(bucket.label, bucket.routes);
    }
  }

  // -------------------------------------------------------------------------
  // Analysis 4: Supabase / Edge Function `verify_jwt = false` Without Verification
  // -------------------------------------------------------------------------
  if (
    options.includeEdgeVerifyJwt !== false &&
    !disabled.has('auth-parity-edge-verify-jwt-unverified')
  ) {
    const edgeRoutes = routes.filter((r) => r.framework === 'supabase-edge');
    const verifiedEdgePeers = edgeRoutes.filter(
      (r) => !r.gatewayJwtDisabled || r.authGuards.length > 0 || r.roleGuards.length > 0
    );

    for (const fn of edgeRoutes) {
      if (!fn.gatewayJwtDisabled) continue;
      if (fn.explicitPublic) continue;
      if (fn.authGuards.length > 0 || fn.roleGuards.length > 0) continue;

      const fnName = fn.handlerName ?? fn.normalizedPath;
      const privilegedName =
        /(?:admin|billing|export|delete|sync|internal|migrate|keys|secrets|ops|users|payment)/i.test(
          fnName
        );
      const isCritical = fn.privilegedDataAccess === true || privilegedName;
      const severity: AuthParitySeverity = isCritical ? 'critical' : 'high';
      const anchor = `auth-parity:edge-verify-jwt:${fn.file}:${fnName}`;
      const configRef =
        fn.configFile !== undefined
          ? `${fn.configFile}:${fn.configLine ?? 1}`
          : 'supabase/config.toml';

      findings.push({
        ruleId: 'auth-parity-edge-verify-jwt-unverified',
        severity,
        cwe: 'CWE-287',
        cweList: ['CWE-287', 'CWE-306'],
        title: `Edge Function '${fnName}' disables verify_jwt without in-handler verification`,
        message:
          `Supabase Edge Function '${fnName}' sets verify_jwt = false in ${configRef}, and ` +
          `${fn.file}:${fn.line} performs no JWT, session, API-key, or cryptographic webhook ` +
          'signature verification and carries no explicit @public / panoptes-auth: public marker.',
        remediation:
          'Set verify_jwt = true in supabase/config.toml, or verify the caller inside the handler ' +
          '(auth.getUser / jwtVerify / timingSafeEqual / HMAC webhook signature verification). ' +
          'If this endpoint is intentionally unauthenticated, document the public contract with ' +
          '// panoptes-auth: public.',
        file: fn.file,
        line: fn.line,
        anchor,
        prefix: '/functions/v1',
        method: fn.method,
        routePath: fn.path,
        framework: 'supabase-edge',
        peerEvidence: toPeerEvidence(verifiedEdgePeers, 'auth', 3),
        evidence: {
          function: fnName,
          config_file: fn.configFile ?? null,
          config_line: fn.configLine ?? null,
          verify_jwt: false,
          privileged_data_access: fn.privilegedDataAccess === true,
          performs_data_access: fn.performsDataMutationOrRead,
        },
      });
    }
  }

  // -------------------------------------------------------------------------
  // Analysis 5: Cross-Layer Reverse-Proxy / Edge <-> Origin Parity Mismatches
  // -------------------------------------------------------------------------
  if (!disabled.has('auth-parity-proxy-origin-mismatch') && proxyRules.length > 0) {
    const emittedProxyAnchors = new Set<string>();
    const sensitiveOriginRoutes = webRoutes.filter(
      (r) => !r.explicitPublic && isSensitiveProxyPath(r.normalizedPath)
    );

    for (const rule of proxyRules) {
      // 5A. Nginx off-by-slash / path-normalization rewrite bypass or alias traversal
      if (rule.offBySlashRisk || rule.aliasTraversalRisk) {
        const kind = rule.aliasTraversalRisk ? 'alias-traversal' : 'off-by-slash';
        const anchor = `auth-parity:proxy:${kind}:${rule.file}:${rule.rawPath}`;
        if (!emittedProxyAnchors.has(anchor)) {
          emittedProxyAnchors.add(anchor);
          const hazardDesc = rule.aliasTraversalRisk
            ? `Nginx location '${rule.rawPath}' omits a trailing slash while its alias target ends with '/', enabling off-by-slash parent directory traversal.`
            : `Nginx prefix location '${rule.rawPath}' omits a trailing slash while proxy_pass '${rule.target ?? ''}' includes a URI path/trailing slash, enabling path-normalization (..;/) and sibling-route bypasses.`;
          findings.push({
            ruleId: 'auth-parity-proxy-origin-mismatch',
            severity: 'high',
            cwe: 'CWE-863',
            cweList: ['CWE-863', 'CWE-22'],
            title: `Nginx ${kind} path-normalization bypass on '${rule.rawPath}'`,
            message: `${hazardDesc} (${rule.file}:${rule.line})`,
            remediation: rule.aliasTraversalRisk
              ? `Add a matching trailing slash to location '${rule.rawPath}/' so Nginx cannot traverse above the alias root.`
              : `Match trailing slashes consistently (e.g. 'location ${rule.rawPath}/' with '${rule.target ?? ''}') or use an exact/strict boundary location so crafted paths cannot normalize into privileged upstream routes.`,
            file: rule.file,
            line: rule.line,
            anchor,
            prefix: rule.normalizedPath,
            framework: rule.proxy,
            peerEvidence: toPeerEvidence(
              sensitiveOriginRoutes.filter((r) => proxyAppliesToWorkspace(rule.file, r.file)),
              'auth',
              4
            ),
            evidence: {
              proxy: rule.proxy,
              mismatch_kind: kind,
              proxy_path: rule.rawPath,
              proxy_target: rule.target ?? null,
              match_kind: rule.matchKind,
            },
          });
        }
      }

      // 5B. Case-sensitive proxy auth/deny rule vs case-insensitive origin router (e.g. Express default)
      if (
        rule.caseSensitiveMatcher === true &&
        (rule.deniesAccess || rule.authGuards.length > 0) &&
        rule.normalizedPath !== '/'
      ) {
        const matchingCiRoutes = webRoutes.filter(
          (r) =>
            proxyAppliesToWorkspace(rule.file, r.file) &&
            r.caseInsensitiveRouting === true &&
            proxyRuleCoversPath(rule, r.normalizedPath)
        );
        if (matchingCiRoutes.length > 0) {
          const anchor = `auth-parity:proxy:case-mismatch:${rule.file}:${rule.rawPath}`;
          if (!emittedProxyAnchors.has(anchor)) {
            emittedProxyAnchors.add(anchor);
            const sample = matchingCiRoutes[0];
            const guardSummary = rule.deniesAccess
              ? 'denies access'
              : `enforces ${rule.authGuards.join(', ')}`;
            findings.push({
              ruleId: 'auth-parity-proxy-origin-mismatch',
              severity: 'high',
              cwe: 'CWE-863',
              cweList: ['CWE-863', 'CWE-287'],
              title: `Case-sensitive ${rule.proxy} rule on '${rule.rawPath}' bypassable against case-insensitive origin router`,
              message:
                `${rule.proxy} rule '${rule.rawPath}' (${rule.file}:${rule.line}) ${guardSummary} ` +
                `case-sensitively, while ${matchingCiRoutes.length} matching origin route(s) ` +
                `(e.g. ${sample?.method ?? 'GET'} ${sample?.path ?? rule.normalizedPath} at ` +
                `${sample?.file ?? ''}:${sample?.line ?? 1}, ${sample?.framework ?? 'express'}) ` +
                'route case-insensitively. Mixed-case requests (e.g. /Admin or /API/ADMIN) can bypass the proxy rule.',
              remediation:
                rule.proxy === 'nginx'
                  ? `Use a case-insensitive regex location (location ~* ^${rule.normalizedPath}(/|$)), enforce authentication/authorization at the origin application, and enable case-sensitive routing where supported.`
                  : `Make the ${rule.proxy} matcher case-insensitive or enforce authentication/authorization directly in the origin application rather than relying solely on case-sensitive proxy path matching.`,
              file: rule.file,
              line: rule.line,
              anchor,
              prefix: rule.normalizedPath,
              framework: rule.proxy,
              peerEvidence: toPeerEvidence(matchingCiRoutes, 'auth', 5),
              evidence: {
                proxy: rule.proxy,
                mismatch_kind: 'case-sensitivity-bypass',
                proxy_path: rule.rawPath,
                match_kind: rule.matchKind,
                origin_routes_affected: matchingCiRoutes.length,
                origin_framework: sample?.framework ?? null,
              },
            });
          }
        }
      }

      // 5C. Non-forced Netlify _redirects / netlify.toml auth or deny rule (missing `!` / `force = true`)
      if (rule.proxy === 'netlify' && rule.nonForcedRedirect === true) {
        const hasRoles = (rule.requiredRoles?.length ?? 0) > 0;
        // Standard Netlify custom 404 fallback (`/* /404.html 404`) must NOT be forced (`404!` breaks static sites).
        const isCatchAll404Fallback =
          (rule.matchKind === 'catch_all' || rule.normalizedPath === '/') &&
          rule.statusCode === 404 &&
          !hasRoles;
        const isSensitiveRedirect =
          rule.action === 'redirect' &&
          isSensitiveProxyPath(rule.normalizedPath) &&
          /\/(?:login|signin|401|403|404|unauthorized|forbidden)/i.test(rule.target ?? '');
        if (!isCatchAll404Fallback && (hasRoles || rule.deniesAccess || isSensitiveRedirect)) {
          const anchor = `auth-parity:proxy:netlify-non-forced:${rule.file}:${rule.rawPath}`;
          if (!emittedProxyAnchors.has(anchor)) {
            emittedProxyAnchors.add(anchor);
            const reason = hasRoles
              ? `Role-gated rule (${(rule.requiredRoles ?? []).join(', ')})`
              : rule.deniesAccess
                ? `Block rule (status ${rule.statusCode ?? 403})`
                : `Sensitive redirect to '${rule.target ?? ''}'`;
            findings.push({
              ruleId: 'auth-parity-proxy-origin-mismatch',
              severity: 'high',
              cwe: 'CWE-863',
              cweList: ['CWE-863', 'CWE-287'],
              title: `Non-forced Netlify access rule on '${rule.rawPath}' can be shadowed by static assets`,
              message:
                `${reason} for '${rule.rawPath}' at ${rule.file}:${rule.line} omits the force ` +
                'flag (`!` in _redirects or `force = true` in netlify.toml). Netlify skips ' +
                'non-forced rules whenever a matching file exists in the publish directory.',
              remediation:
                `Append '!' to the status code (e.g. '${rule.statusCode ?? 200}!') in _redirects ` +
                'or set `force = true` in netlify.toml so the rule cannot be bypassed by static assets.',
              file: rule.file,
              line: rule.line,
              anchor,
              prefix: rule.normalizedPath,
              framework: 'netlify',
              peerEvidence: [],
              evidence: {
                proxy: 'netlify',
                mismatch_kind: 'netlify-non-forced-access-rule',
                proxy_path: rule.rawPath,
                status_code: rule.statusCode ?? null,
                roles: (rule.requiredRoles ?? []).join(',') || null,
                forced: false,
              },
            });
          }
        }
      }

      // 5D. Cloudflare `_routes.json` explicitly excluding a sensitive origin prefix from Worker middleware
      if (rule.proxy === 'cloudflare' && rule.action === 'exclude') {
        const excludedSensitive = sensitiveOriginRoutes.filter(
          (r) =>
            proxyAppliesToWorkspace(rule.file, r.file) &&
            proxyRuleCoversPath(rule, r.normalizedPath)
        );
        if (excludedSensitive.length > 0 || isSensitiveProxyPath(rule.normalizedPath)) {
          const anchor = `auth-parity:proxy:cf-exclude:${rule.file}:${rule.rawPath}`;
          if (!emittedProxyAnchors.has(anchor)) {
            emittedProxyAnchors.add(anchor);
            findings.push({
              ruleId: 'auth-parity-proxy-origin-mismatch',
              severity: 'high',
              cwe: 'CWE-862',
              cweList: ['CWE-862', 'CWE-863'],
              title: `Cloudflare _routes.json excludes sensitive path '${rule.rawPath}' from Worker execution`,
              message:
                `Cloudflare routing rule in ${rule.file}:${rule.line} excludes '${rule.rawPath}' ` +
                'from Worker/Pages Functions middleware, bypassing edge auth checks on that prefix.',
              remediation:
                `Remove '${rule.rawPath}' from _routes.json exclude so edge authentication runs, ` +
                'and enforce authorization directly on the origin handler.',
              file: rule.file,
              line: rule.line,
              anchor,
              prefix: rule.normalizedPath,
              framework: 'cloudflare',
              peerEvidence: toPeerEvidence(excludedSensitive, 'auth', 5),
              evidence: {
                proxy: 'cloudflare',
                mismatch_kind: 'cloudflare-sensitive-exclude',
                proxy_path: rule.rawPath,
                origin_routes_affected: excludedSensitive.length,
              },
            });
          }
        }
      }
    }

    // 5E. Unprotected sensitive origin routes (`/admin/*`, `/internal/*`, `/debug/*`, `/metrics`)
    //     exposed through a broad catch-all `/` or parent-prefix proxy (or Nginx regex override)
    //     with no auth/deny rule covering them.
    const unprotectedSensitiveRoutes = webRoutes.filter(
      (r) =>
        !r.explicitPublic &&
        r.authGuards.length === 0 &&
        r.roleGuards.length === 0 &&
        isSensitiveProxyPath(r.normalizedPath)
    );

    if (unprotectedSensitiveRoutes.length > 0) {
      // Group unprotected sensitive routes by their sensitive prefix (e.g. `/admin`, `/internal`, `/debug`, `/metrics`)
      const bySensitivePrefix = new Map<string, ExtractedRoute[]>();
      for (const r of unprotectedSensitiveRoutes) {
        const sp = sensitivePrefixOf(r.normalizedPath);
        const list = bySensitivePrefix.get(sp) ?? [];
        list.push(r);
        bySensitivePrefix.set(sp, list);
      }
      const sortedSpEntries = [...bySensitivePrefix.entries()].sort((a, b) =>
        a[0].localeCompare(b[0])
      );

      // 5E-Nginx: Evaluate Nginx scopes using true `=` > `^~` > `~`/`~*` > longest-prefix precedence.
      const nginxScopes = new Map<string, ExtractedProxyRule[]>();
      for (const p of proxyRules) {
        if (p.proxy !== 'nginx') continue;
        const scopeKey = `${p.file}\0${p.serverScope ?? 'root'}`;
        const list = nginxScopes.get(scopeKey) ?? [];
        list.push(p);
        nginxScopes.set(scopeKey, list);
      }

      for (const [, scopeRules] of [...nginxScopes.entries()].sort((a, b) =>
        a[0].localeCompare(b[0])
      )) {
        const sortedScope = [...scopeRules].sort((a, b) => a.line - b.line);
        const scopeFile = sortedScope[0]?.file ?? '';

        for (const [sp, spRoutes] of sortedSpEntries) {
          const wsRoutes = spRoutes.filter((r) => proxyAppliesToWorkspace(scopeFile, r.file));
          if (wsRoutes.length === 0) continue;

          const exposedByWinner = new Map<ExtractedProxyRule, ExtractedRoute[]>();
          for (const r of wsRoutes) {
            const winner = resolveWinningNginxRule(sortedScope, r.normalizedPath);
            if (
              winner !== null &&
              winner.action === 'proxy' &&
              winner.authGuards.length === 0 &&
              !winner.deniesAccess
            ) {
              const list = exposedByWinner.get(winner) ?? [];
              list.push(r);
              exposedByWinner.set(winner, list);
            }
          }

          for (const [bp, forwarded] of exposedByWinner) {
            const anchor = `auth-parity:proxy:unprotected-origin:${bp.file}:${bp.rawPath}:${sp}`;
            if (emittedProxyAnchors.has(anchor)) continue;
            emittedProxyAnchors.add(anchor);

            const sample = forwarded[0];
            findings.push({
              ruleId: 'auth-parity-proxy-origin-mismatch',
              severity: 'high',
              cwe: 'CWE-862',
              cweList: ['CWE-862', 'CWE-287'],
              title: `Broad ${bp.proxy} proxy '${bp.rawPath}' exposes unprotected sensitive origin prefix '${sp}'`,
              message:
                `${bp.proxy} forwards '${bp.rawPath}' (${bp.file}:${bp.line}) without an auth or ` +
                `deny rule covering '${sp}', exposing ${forwarded.length} unprotected origin route(s) ` +
                `(e.g. ${sample?.method ?? 'GET'} ${sample?.path ?? sp} at ` +
                `${sample?.file ?? ''}:${sample?.line ?? 1}).`,
              remediation:
                `Add an explicit deny or authentication block for '${sp}' in ${bp.file} ` +
                `(e.g. deny all / auth_request / forward_auth) AND enforce authentication directly ` +
                'in the origin handler.',
              file: bp.file,
              line: bp.line,
              anchor,
              prefix: sp,
              framework: bp.proxy,
              peerEvidence: toPeerEvidence(forwarded, 'auth', 5),
              evidence: {
                proxy: bp.proxy,
                mismatch_kind: 'unprotected-sensitive-origin',
                proxy_path: bp.rawPath,
                sensitive_prefix: sp,
                exposed_routes: forwarded.length,
                sample_route: sample?.path ?? sp,
              },
            });
          }
        }
      }

      // 5E-Other: Non-Nginx broad proxies (Caddy, Traefik, Netlify, Cloudflare)
      const broadProxies = proxyRules.filter(
        (p) =>
          p.proxy !== 'nginx' &&
          p.action === 'proxy' &&
          p.authGuards.length === 0 &&
          !p.deniesAccess &&
          (p.matchKind === 'catch_all' || p.normalizedPath === '/' || p.normalizedPath === '/api')
      );
      const protectiveRules = proxyRules.filter(
        (p) =>
          p.proxy !== 'nginx' &&
          (p.deniesAccess || p.authGuards.length > 0) &&
          p.nonForcedRedirect !== true
      );

      for (const [sp, spRoutes] of sortedSpEntries) {
        for (const bp of broadProxies) {
          const wsRoutes = spRoutes.filter((r) => proxyAppliesToWorkspace(bp.file, r.file));
          if (wsRoutes.length === 0) continue;

          // Check if ANY protective rule in the same proxy config covers this sensitive prefix.
          const coveredInSameProxy = protectiveRules.some(
            (pr) =>
              pr.file === bp.file &&
              wsRoutes.every((r) => proxyRuleCoversPath(pr, r.normalizedPath))
          );
          if (coveredInSameProxy) continue;

          const forwarded = wsRoutes.filter((r) => proxyRuleCoversPath(bp, r.normalizedPath));
          if (forwarded.length === 0) continue;
          const anchor = `auth-parity:proxy:unprotected-origin:${bp.file}:${bp.rawPath}:${sp}`;
          if (emittedProxyAnchors.has(anchor)) continue;
          emittedProxyAnchors.add(anchor);

          const sample = forwarded[0];
          findings.push({
            ruleId: 'auth-parity-proxy-origin-mismatch',
            severity: 'high',
            cwe: 'CWE-862',
            cweList: ['CWE-862', 'CWE-287'],
            title: `Broad ${bp.proxy} proxy '${bp.rawPath}' exposes unprotected sensitive origin prefix '${sp}'`,
            message:
              `${bp.proxy} forwards '${bp.rawPath}' (${bp.file}:${bp.line}) without an auth or ` +
              `deny rule covering '${sp}', exposing ${forwarded.length} unprotected origin route(s) ` +
              `(e.g. ${sample?.method ?? 'GET'} ${sample?.path ?? sp} at ` +
              `${sample?.file ?? ''}:${sample?.line ?? 1}).`,
            remediation:
              `Add an explicit deny or authentication block for '${sp}' in ${bp.file} ` +
              `(e.g. deny all / auth_request / forward_auth) AND enforce authentication directly ` +
              'in the origin handler.',
            file: bp.file,
            line: bp.line,
            anchor,
            prefix: sp,
            framework: bp.proxy,
            peerEvidence: toPeerEvidence(forwarded, 'auth', 5),
            evidence: {
              proxy: bp.proxy,
              mismatch_kind: 'unprotected-sensitive-origin',
              proxy_path: bp.rawPath,
              sensitive_prefix: sp,
              exposed_routes: forwarded.length,
              sample_route: sample?.path ?? sp,
            },
          });
        }
      }
    }
  }

  // Sort findings deterministically: severity desc, ruleId asc, file asc, line asc, anchor asc.
  findings.sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.ruleId.localeCompare(b.ruleId) ||
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.anchor.localeCompare(b.anchor)
  );

  return { prefixStats, findings };
}
