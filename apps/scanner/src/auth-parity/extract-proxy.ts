// Reverse-proxy, edge, and gateway rule extractor for the Panoptes auth-parity scanner.
//
// Supports Nginx, Caddy, Traefik (dynamic YAML/TOML), Netlify (netlify.toml & _redirects),
// and Cloudflare (wrangler.toml/jsonc, _routes.json, Access policy configs).
// Zero external dependencies; strictly linear O(n) scanning with zero ReDoS regexes.

import { type SourceFile, normalizeRoutePath } from './extract-routes.js';

export type ProxyKind = 'nginx' | 'caddy' | 'traefik' | 'netlify' | 'cloudflare';

export type ProxyMatchKind =
  'exact' | 'prefix' | 'prefix_priority' | 'regex_cs' | 'regex_ci' | 'glob' | 'catch_all';

export type ProxyAction = 'proxy' | 'deny' | 'redirect' | 'allow' | 'auth_protect' | 'exclude';

export interface ExtractedProxyRule {
  proxy: ProxyKind;
  file: string;
  line: number;
  /** Raw matcher / location / from pattern as declared in config. */
  rawPath: string;
  /** Normalized path/prefix suitable for origin comparison. */
  normalizedPath: string;
  matchKind: ProxyMatchKind;
  action: ProxyAction;
  /** Auth directives protecting this rule (e.g. nginx:auth_request, caddy:forward_auth). */
  authGuards: string[];
  /** Explicit deny (deny all, respond 403, status 403/404, abort). */
  deniesAccess: boolean;
  /** Upstream / proxy_pass / rewrite target if declared. */
  target?: string;
  /** Nginx off-by-slash / path-normalization rewrite hazard (location without `/` + proxy_pass with URI `/`). */
  offBySlashRisk?: boolean;
  /** Nginx alias off-by-slash directory traversal hazard. */
  aliasTraversalRisk?: boolean;
  /** True when the proxy matcher is case-sensitive. */
  caseSensitiveMatcher?: boolean;
  /** True when a Netlify redirect/auth/block rule omits `!` / `force = true`. */
  nonForcedRedirect?: boolean;
  /** HTTP status code when declared (Netlify / Nginx return / Caddy respond). */
  statusCode?: number;
  /** Required roles if declared (e.g. Netlify Role=admin). */
  requiredRoles?: string[];
}

function addUnique(target: string[], value: string): void {
  if (!target.includes(value)) target.push(value);
}

function stripHashComment(line: string): string {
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
    if (ch === '"' || ch === "'") quote = ch;
    else if (ch === '#') return line.slice(0, i);
  }
  return line;
}

function unquote(value: string): string {
  const t = value.trim();
  if (t.length >= 2) {
    const first = t[0];
    const last = t[t.length - 1];
    if ((first === '"' || first === "'") && first === last) {
      return t.slice(1, -1);
    }
  }
  return t;
}

/** Extracts a clean static prefix from a proxy path/glob/regex pattern for origin matching. */
function normalizeProxyPattern(raw: string): string {
  let s = raw.trim();
  // Strip regex anchors `^`, `$` and common regex suffixes like `(/.*)?`, `.*`, `$`
  if (s.startsWith('^')) s = s.slice(1);
  if (s.endsWith('$')) s = s.slice(0, -1);
  s = s.replace(/\(\/\.?\*\)\??$/, '');
  s = s.replace(/\/?\.\*$/, '');
  s = s.replace(/\/\*+$/, '');
  s = s.replace(/\*+$/, '');
  // Strip protocol + host from full URL patterns like `example.com/api/*` or `https://example.com/api/*`
  const protoIdx = s.indexOf('://');
  if (protoIdx >= 0) {
    const slashAfterHost = s.indexOf('/', protoIdx + 3);
    s = slashAfterHost >= 0 ? s.slice(slashAfterHost) : '/';
  } else if (!s.startsWith('/') && s.includes('/')) {
    const firstSlash = s.indexOf('/');
    const hostPart = s.slice(0, firstSlash);
    if (hostPart.includes('.')) {
      s = s.slice(firstSlash);
    }
  }
  if (s === '' || s === '/') return '/';
  return normalizeRoutePath(s);
}

// ---------------------------------------------------------------------------
// 1. Nginx Config Extractor
// ---------------------------------------------------------------------------

function isNginxCandidate(file: SourceFile): boolean {
  const lower = file.path.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  const pathLooksNginx =
    base === 'nginx.conf' ||
    base.endsWith('.conf') ||
    lower.includes('nginx') ||
    lower.includes('sites-available/') ||
    lower.includes('sites-enabled/') ||
    lower.includes('conf.d/');
  if (!pathLooksNginx) return false;
  return /\b(?:location|proxy_pass|server\s*\{|auth_request)\b/.test(file.content);
}

function proxyPassHasUriPath(target: string): boolean {
  const clean = target.trim().replace(/;$/, '');
  const protoIdx = clean.indexOf('://');
  if (protoIdx < 0) return clean.includes('/');
  const afterHost = clean.indexOf('/', protoIdx + 3);
  return afterHost >= 0;
}

interface NginxLocationBlock {
  modifier: string;
  rawPath: string;
  line: number;
  body: string;
  inheritedAuth: string[];
}

function parseNginxLocations(content: string): NginxLocationBlock[] {
  const blocks: NginxLocationBlock[] = [];
  const lines = content.split('\n');
  let braceDepth = 0;
  let serverDepth = -1;
  let serverAuth: string[] = [];

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    if (clean === '') continue;

    // Detect server block start
    if (/^server\s*\{/.test(clean)) {
      serverDepth = braceDepth + 1;
      serverAuth = [];
    }

    // Track server-level auth directives before locations
    if (serverDepth >= 0 && braceDepth === serverDepth) {
      const ar = /^auth_request\s+([^;\s]+)/.exec(clean);
      if (ar?.[1] !== undefined && ar[1] !== 'off') addUnique(serverAuth, 'nginx:auth_request');
      const ab = /^auth_basic\s+([^;]+)/.exec(clean);
      if (ab?.[1] !== undefined && unquote(ab[1]) !== 'off')
        addUnique(serverAuth, 'nginx:auth_basic');
      const aj = /^auth_jwt\s+([^;]+)/.exec(clean);
      if (aj?.[1] !== undefined && unquote(aj[1]) !== 'off')
        addUnique(serverAuth, 'nginx:auth_jwt');
    }

    // Detect `location [modifier] <pattern> {`
    const locMatch = /^location\s+(?:(=|\^~|~\*|~)\s+)?([^\s{]+)\s*\{(.*)$/.exec(clean);
    if (locMatch !== null) {
      const modifier = locMatch[1] ?? '';
      const rawPath = unquote(locMatch[2] ?? '');
      const line = i + 1;
      // Collect balanced block body
      let locDepth = 1;
      const bodyParts: string[] = [];
      const sameLineRest = locMatch[3] ?? '';
      let closedOnSameLine = false;
      for (let k = 0; k < sameLineRest.length; k += 1) {
        const ch = sameLineRest[k];
        if (ch === '{') locDepth += 1;
        else if (ch === '}') {
          locDepth -= 1;
          if (locDepth === 0) {
            bodyParts.push(sameLineRest.slice(0, k));
            closedOnSameLine = true;
            break;
          }
        }
      }
      if (!closedOnSameLine) {
        bodyParts.push(sameLineRest);
        let j = i + 1;
        while (j < lines.length && locDepth > 0) {
          const innerClean = stripHashComment(lines[j] ?? '');
          let lineSliceEnd = innerClean.length;
          for (let k = 0; k < innerClean.length; k += 1) {
            const ch = innerClean[k];
            if (ch === '{') locDepth += 1;
            else if (ch === '}') {
              locDepth -= 1;
              if (locDepth === 0) {
                lineSliceEnd = k;
                break;
              }
            }
          }
          bodyParts.push(innerClean.slice(0, lineSliceEnd));
          j += 1;
        }
        i = j - 1;
      }
      blocks.push({
        modifier,
        rawPath,
        line,
        body: bodyParts.join('\n'),
        inheritedAuth: [...serverAuth],
      });
      continue;
    }

    // Update brace depth for non-location lines
    for (let k = 0; k < clean.length; k += 1) {
      if (clean[k] === '{') braceDepth += 1;
      else if (clean[k] === '}') {
        braceDepth = Math.max(0, braceDepth - 1);
        if (serverDepth >= 0 && braceDepth < serverDepth) {
          serverDepth = -1;
          serverAuth = [];
        }
      }
    }
  }

  return blocks;
}

function extractNginxRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const blocks = parseNginxLocations(file.content);

  for (const blk of blocks) {
    const authGuards = [...blk.inheritedAuth];
    let deniesAccess = false;
    let target: string | undefined;
    let statusCode: number | undefined;
    let hasAllowIp = false;
    let hasAllowAll = false;
    let aliasTarget: string | undefined;

    for (const rawLine of blk.body.split('\n')) {
      const stmt = rawLine.trim();
      if (stmt === '') continue;

      const ar = /\bauth_request\s+([^;\s]+)/.exec(stmt);
      if (ar?.[1] !== undefined) {
        if (ar[1] === 'off') {
          const idx = authGuards.indexOf('nginx:auth_request');
          if (idx >= 0) authGuards.splice(idx, 1);
        } else {
          addUnique(authGuards, 'nginx:auth_request');
        }
      }

      const ab = /\bauth_basic\s+([^;]+)/.exec(stmt);
      if (ab?.[1] !== undefined) {
        if (unquote(ab[1]) === 'off') {
          const idx = authGuards.indexOf('nginx:auth_basic');
          if (idx >= 0) authGuards.splice(idx, 1);
        } else {
          addUnique(authGuards, 'nginx:auth_basic');
        }
      }

      const aj = /\bauth_jwt\s+([^;]+)/.exec(stmt);
      if (aj?.[1] !== undefined) {
        if (unquote(aj[1]) === 'off') {
          const idx = authGuards.indexOf('nginx:auth_jwt');
          if (idx >= 0) authGuards.splice(idx, 1);
        } else {
          addUnique(authGuards, 'nginx:auth_jwt');
        }
      }

      if (/\bdeny\s+all\s*;/.test(stmt)) {
        deniesAccess = true;
      }
      const allowM = /\ballow\s+([^;\s]+)\s*;/.exec(stmt);
      if (allowM?.[1] !== undefined) {
        if (allowM[1] === 'all') hasAllowAll = true;
        else hasAllowIp = true;
      }

      const retM = /\breturn\s+(\d{3})\b/.exec(stmt);
      if (retM?.[1] !== undefined) {
        statusCode = Number(retM[1]);
        if (statusCode === 401 || statusCode === 403 || statusCode === 404 || statusCode === 444) {
          deniesAccess = true;
        }
      }

      const ppM = /\bproxy_pass\s+([^;\s]+)/.exec(stmt);
      if (ppM?.[1] !== undefined) {
        target = ppM[1];
      }

      const aliasM = /\balias\s+([^;\s]+)/.exec(stmt);
      if (aliasM?.[1] !== undefined) {
        aliasTarget = aliasM[1];
      }
    }

    if (hasAllowIp && deniesAccess && !hasAllowAll) {
      addUnique(authGuards, 'nginx:ip-allowlist');
    }

    let matchKind: ProxyMatchKind;
    let caseSensitiveMatcher = true;
    if (blk.modifier === '=') {
      matchKind = 'exact';
    } else if (blk.modifier === '^~') {
      matchKind = 'prefix_priority';
    } else if (blk.modifier === '~') {
      matchKind = 'regex_cs';
      caseSensitiveMatcher = true;
    } else if (blk.modifier === '~*') {
      matchKind = 'regex_ci';
      caseSensitiveMatcher = false;
    } else if (blk.rawPath === '/') {
      matchKind = 'catch_all';
    } else {
      matchKind = 'prefix';
    }

    // Detect Nginx off-by-slash / path-normalization rewrite mismatch:
    // 1. Prefix location without trailing slash (e.g. `location /public`) + `proxy_pass http://app/;`
    //    (target ends with `/` or includes URI path), enabling `..;/` or prefix boundary confusion.
    const isPrefixWithoutSlash =
      (matchKind === 'prefix' || matchKind === 'prefix_priority') &&
      blk.rawPath !== '/' &&
      !blk.rawPath.endsWith('/');
    const offBySlashRisk =
      isPrefixWithoutSlash && target !== undefined && proxyPassHasUriPath(target);

    // 2. Classic Nginx alias traversal: `location /static` (no trailing `/`) + `alias /var/www/static/;`
    const aliasTraversalRisk =
      isPrefixWithoutSlash && aliasTarget !== undefined && aliasTarget.endsWith('/');

    let action: ProxyAction = 'allow';
    if (deniesAccess && target === undefined) action = 'deny';
    else if (target !== undefined) action = 'proxy';
    else if (statusCode !== undefined && statusCode >= 300 && statusCode < 400) action = 'redirect';
    else if (authGuards.length > 0) action = 'auth_protect';

    rules.push({
      proxy: 'nginx',
      file: file.path,
      line: blk.line,
      rawPath: blk.rawPath,
      normalizedPath: normalizeProxyPattern(blk.rawPath),
      matchKind,
      action,
      authGuards,
      deniesAccess,
      caseSensitiveMatcher,
      ...(target === undefined ? {} : { target }),
      ...(offBySlashRisk ? { offBySlashRisk: true } : {}),
      ...(aliasTraversalRisk ? { aliasTraversalRisk: true } : {}),
      ...(statusCode === undefined ? {} : { statusCode }),
    });
  }

  return rules;
}

// ---------------------------------------------------------------------------
// 2. Caddyfile Extractor
// ---------------------------------------------------------------------------

function isCaddyCandidate(file: SourceFile): boolean {
  const lower = file.path.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  return base === 'caddyfile' || base.endsWith('.caddy') || base.endsWith('.caddyfile');
}

function extractCaddyRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lines = file.content.split('\n');

  // First pass: collect named matchers (`@admin path /api/admin*` or `@admin { path /api/admin* }`)
  const namedMatchers = new Map<string, string[]>();
  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    const inlineMatcher = /^(@[A-Za-z0-9_-]+)\s+path(?:_regexp)?\s+(.+)$/.exec(clean);
    if (inlineMatcher?.[1] !== undefined && inlineMatcher[2] !== undefined) {
      const paths = inlineMatcher[2]
        .split(/\s+/)
        .map((p) => unquote(p))
        .filter((p) => p !== '');
      namedMatchers.set(inlineMatcher[1], paths);
      continue;
    }
    const blockMatcher = /^(@[A-Za-z0-9_-]+)\s*\{$/.exec(clean);
    if (blockMatcher?.[1] !== undefined) {
      const mName = blockMatcher[1];
      const paths: string[] = [];
      let j = i + 1;
      while (j < lines.length) {
        const inner = stripHashComment(lines[j] ?? '').trim();
        if (inner === '}') break;
        const pm = /^path(?:_regexp)?\s+(.+)$/.exec(inner);
        if (pm?.[1] !== undefined) {
          for (const p of pm[1].split(/\s+/)) {
            const cleanP = unquote(p);
            if (cleanP !== '') paths.push(cleanP);
          }
        }
        j += 1;
      }
      if (paths.length > 0) namedMatchers.set(mName, paths);
      i = j;
    }
  }

  const resolveMatcherPaths = (token: string | undefined): string[] => {
    if (token === undefined || token === '' || token === '*') return ['/'];
    if (token.startsWith('@')) return namedMatchers.get(token) ?? ['/'];
    if (token.startsWith('/')) return [token];
    return ['/'];
  };

  // Second pass: scan `handle`, `handle_path`, `route` blocks and top-level directives
  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    if (clean === '') continue;

    // Block directives: `handle [/path | @matcher] { ... }`, `handle_path /prefix/* { ... }`, `route [...] { ... }`
    const blockMatch = /^(handle_path|handle|route)\s*(?:([^\s{]+)\s*)?\{$/.exec(clean);
    if (blockMatch?.[1] !== undefined) {
      const matcherToken = blockMatch[2];
      const startLine = i + 1;
      let depth = 1;
      const bodyLines: string[] = [];
      let j = i + 1;
      while (j < lines.length && depth > 0) {
        const ln = stripHashComment(lines[j] ?? '').trim();
        if (ln.endsWith('{')) depth += 1;
        else if (ln === '}') depth -= 1;
        if (depth > 0) bodyLines.push(ln);
        j += 1;
      }
      const body = bodyLines.join('\n');
      const authGuards: string[] = [];
      let deniesAccess = false;
      let target: string | undefined;
      let statusCode: number | undefined;

      if (/\bforward_auth\b/.test(body)) addUnique(authGuards, 'caddy:forward_auth');
      if (/\bbasic_?auth\b/.test(body)) addUnique(authGuards, 'caddy:basic_auth');
      if (/\bjwtauth\b|\bauthorize\b/.test(body)) addUnique(authGuards, 'caddy:auth');
      if (/\babort\b/.test(body)) deniesAccess = true;
      const respM = /\brespond\b[^\n]*\b(401|403|404)\b/.exec(body);
      if (respM?.[1] !== undefined) {
        deniesAccess = true;
        statusCode = Number(respM[1]);
      }
      const rpM = /\breverse_proxy\s+([^\s{]+)/.exec(body);
      if (rpM?.[1] !== undefined) target = rpM[1];

      const paths = resolveMatcherPaths(matcherToken);
      for (const rawPath of paths) {
        const norm = normalizeProxyPattern(rawPath);
        const matchKind: ProxyMatchKind =
          rawPath === '/' || rawPath === '*' || rawPath === '/*'
            ? 'catch_all'
            : rawPath.includes('*')
              ? 'glob'
              : 'prefix';
        const action: ProxyAction =
          deniesAccess && target === undefined
            ? 'deny'
            : target !== undefined
              ? 'proxy'
              : authGuards.length > 0
                ? 'auth_protect'
                : 'allow';
        rules.push({
          proxy: 'caddy',
          file: file.path,
          line: startLine,
          rawPath,
          normalizedPath: norm,
          matchKind,
          action,
          authGuards: [...authGuards],
          deniesAccess,
          caseSensitiveMatcher: true,
          ...(target === undefined ? {} : { target }),
          ...(statusCode === undefined ? {} : { statusCode }),
        });
      }
      i = j - 1;
      continue;
    }

    // Standalone single-line directives inside site block:
    // `forward_auth /admin/* auth:9000`, `basic_auth /admin/* { ... }`, `respond /admin/* 403`, `reverse_proxy /api/* app:3000`
    const standaloneAuth = /^(forward_auth|basic_?auth)\s+([/@][^\s{]+)/.exec(clean);
    if (standaloneAuth?.[1] !== undefined && standaloneAuth[2] !== undefined) {
      const directive = standaloneAuth[1];
      for (const rawPath of resolveMatcherPaths(standaloneAuth[2])) {
        rules.push({
          proxy: 'caddy',
          file: file.path,
          line: i + 1,
          rawPath,
          normalizedPath: normalizeProxyPattern(rawPath),
          matchKind: rawPath.includes('*') ? 'glob' : 'prefix',
          action: 'auth_protect',
          authGuards: [`caddy:${directive}`],
          deniesAccess: false,
          caseSensitiveMatcher: true,
        });
      }
      continue;
    }

    const standaloneRespond = /^respond\s+([/@][^\s]+)\s+[^\n]*\b(401|403|404)\b/.exec(clean);
    if (standaloneRespond?.[1] !== undefined && standaloneRespond[2] !== undefined) {
      const code = Number(standaloneRespond[2]);
      for (const rawPath of resolveMatcherPaths(standaloneRespond[1])) {
        rules.push({
          proxy: 'caddy',
          file: file.path,
          line: i + 1,
          rawPath,
          normalizedPath: normalizeProxyPattern(rawPath),
          matchKind: rawPath.includes('*') ? 'glob' : 'prefix',
          action: 'deny',
          authGuards: [],
          deniesAccess: true,
          caseSensitiveMatcher: true,
          statusCode: code,
        });
      }
      continue;
    }

    const standaloneProxy = /^reverse_proxy\s+(?:([/@][^\s{]+)\s+)?([^\s{]+)/.exec(clean);
    if (standaloneProxy?.[2] !== undefined) {
      const matcher = standaloneProxy[1];
      const upstream = standaloneProxy[2];
      // Skip if upstream is a flag or brace
      if (upstream.startsWith('{') || upstream === '}') continue;
      for (const rawPath of resolveMatcherPaths(matcher)) {
        const isCatchAll = matcher === undefined || rawPath === '/' || rawPath === '/*';
        rules.push({
          proxy: 'caddy',
          file: file.path,
          line: i + 1,
          rawPath,
          normalizedPath: normalizeProxyPattern(rawPath),
          matchKind: isCatchAll ? 'catch_all' : rawPath.includes('*') ? 'glob' : 'prefix',
          action: 'proxy',
          authGuards: [],
          deniesAccess: false,
          target: upstream,
          caseSensitiveMatcher: true,
        });
      }
    }
  }

  return rules;
}

// ---------------------------------------------------------------------------
// 3. Traefik Dynamic Config Extractor (YAML & TOML)
// ---------------------------------------------------------------------------

function isTraefikCandidate(file: SourceFile): boolean {
  const lower = file.path.toLowerCase();
  if (!/\.(?:ya?ml|toml)$/.test(lower)) return false;
  return (
    (lower.includes('traefik') || lower.includes('dynamic') || /\brouters\b/.test(file.content)) &&
    /\b(?:PathPrefix|Path|PathRegexp|Host)\s*\(/.test(file.content)
  );
}

const TRAEFIK_AUTH_MW_RE =
  /\b(?:auth|forward[-_]?auth|basic[-_]?auth|digest[-_]?auth|jwt|oauth|oidc|sso|rbac|admin[-_]?guard|ip[-_]?allow|ip[-_]?white|access[-_]?control)\b/i;

function extractTraefikPathsFromRule(
  ruleExpr: string
): { rawPath: string; matchKind: ProxyMatchKind }[] {
  const out: { rawPath: string; matchKind: ProxyMatchKind }[] = [];
  const fnRe = /\b(PathPrefix|PathRegexp|Path)\s*\(([^)]{1,300})\)/g;
  for (const m of ruleExpr.matchAll(fnRe)) {
    const kind = m[1];
    const inner = m[2] ?? '';
    for (const q of inner.matchAll(/[`'"]([^`'"\n]{1,200})[`'"]/g)) {
      const rawPath = q[1] ?? '';
      if (rawPath === '') continue;
      const matchKind: ProxyMatchKind =
        kind === 'Path'
          ? 'exact'
          : kind === 'PathRegexp'
            ? 'regex_cs'
            : rawPath === '/'
              ? 'catch_all'
              : 'prefix';
      out.push({ rawPath, matchKind });
    }
  }
  // Host-only rule without Path/PathPrefix acts as a catch-all `/` proxy.
  if (out.length === 0 && /\bHost\s*\(/.test(ruleExpr)) {
    out.push({ rawPath: '/', matchKind: 'catch_all' });
  }
  return out;
}

function extractTraefikRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lines = file.content.split('\n');

  // Identify declared auth middlewares (`forwardAuth`, `basicAuth`, `digestAuth`, `ipAllowList`, `ipWhiteList`)
  const authMiddlewareNames = new Set<string>();
  const routers: {
    name: string;
    line: number;
    rule: string;
    middlewares: string[];
    service?: string;
  }[] = [];

  if (file.path.endsWith('.toml')) {
    let sectionKind: 'router' | 'middleware' | null = null;
    let curRouter: {
      name: string;
      line: number;
      rule: string;
      middlewares: string[];
      service?: string;
    } | null = null;

    for (let i = 0; i < lines.length; i += 1) {
      const clean = stripHashComment(lines[i] ?? '').trim();
      if (clean === '') continue;
      if (clean.startsWith('[') && clean.endsWith(']')) {
        if (curRouter !== null) {
          routers.push(curRouter);
          curRouter = null;
        }
        const header = clean.slice(1, -1).trim();
        const rm = /^http\.routers\.([A-Za-z0-9_-]+)$/.exec(header);
        if (rm?.[1] !== undefined) {
          sectionKind = 'router';
          curRouter = { name: rm[1], line: i + 1, rule: '', middlewares: [] };
          continue;
        }
        const mm = /^http\.middlewares\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)$/.exec(header);
        if (mm?.[1] !== undefined && mm[2] !== undefined) {
          sectionKind = 'middleware';
          if (/^(?:forwardAuth|basicAuth|digestAuth|ipAllowList|ipWhiteList)$/i.test(mm[2])) {
            authMiddlewareNames.add(mm[1]);
          }
          continue;
        }
        sectionKind = null;
        continue;
      }

      if (sectionKind === 'router' && curRouter !== null) {
        const eq = clean.indexOf('=');
        if (eq <= 0) continue;
        const key = clean.slice(0, eq).trim();
        const val = clean.slice(eq + 1).trim();
        if (key === 'rule') {
          curRouter.rule = unquote(val);
        } else if (key === 'service') {
          curRouter.service = unquote(val);
        } else if (key === 'middlewares') {
          for (const item of val.matchAll(/['"]([^'"]+)['"]/g)) {
            if (item[1] !== undefined) curRouter.middlewares.push(item[1]);
          }
        }
      }
    }
    if (curRouter !== null) routers.push(curRouter);
  } else {
    // Indentation-based YAML scan for `http.routers.*` and `http.middlewares.*`
    let inSection: 'routers' | 'middlewares' | null = null;
    let sectionIndent = -1;
    let itemIndent = -1;
    let currentMwName: string | null = null;
    let currentRouter: {
      name: string;
      line: number;
      rule: string;
      middlewares: string[];
      service?: string;
    } | null = null;
    let inMwList = false;

    const indentLen = (s: string): number => {
      let c = 0;
      while (c < s.length && s[c] === ' ') c += 1;
      return c;
    };

    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i] ?? '';
      const clean = stripHashComment(raw);
      const trimmed = clean.trim();
      if (trimmed === '') continue;
      const ind = indentLen(clean);

      if (inSection !== null && ind <= sectionIndent) {
        if (currentRouter !== null) {
          routers.push(currentRouter);
          currentRouter = null;
        }
        inSection = null;
        itemIndent = -1;
        currentMwName = null;
        inMwList = false;
      }

      if (trimmed === 'routers:') {
        inSection = 'routers';
        sectionIndent = ind;
        itemIndent = -1;
        continue;
      }
      if (trimmed === 'middlewares:' && inSection !== 'routers') {
        inSection = 'middlewares';
        sectionIndent = ind;
        itemIndent = -1;
        continue;
      }

      if (inSection === 'middlewares') {
        if (itemIndent < 0 || ind === itemIndent) {
          const m = /^([A-Za-z0-9_-]+):\s*$/.exec(trimmed);
          if (m?.[1] !== undefined) {
            itemIndent = ind;
            currentMwName = m[1];
          }
        } else if (currentMwName !== null && ind > itemIndent) {
          if (/^(?:forwardAuth|basicAuth|digestAuth|ipAllowList|ipWhiteList)\s*:/i.test(trimmed)) {
            authMiddlewareNames.add(currentMwName);
          }
        }
        continue;
      }

      if (inSection === 'routers') {
        if (itemIndent < 0 || ind === itemIndent) {
          const m = /^([A-Za-z0-9_-]+):\s*$/.exec(trimmed);
          if (m?.[1] !== undefined) {
            if (currentRouter !== null) routers.push(currentRouter);
            itemIndent = ind;
            currentRouter = { name: m[1], line: i + 1, rule: '', middlewares: [] };
            inMwList = false;
          }
          continue;
        }
        if (currentRouter !== null && ind > itemIndent) {
          if (inMwList && trimmed.startsWith('- ')) {
            currentRouter.middlewares.push(unquote(trimmed.slice(2).trim()));
            continue;
          }
          inMwList = false;
          const ruleM = /^rule:\s*(.+)$/.exec(trimmed);
          if (ruleM?.[1] !== undefined) {
            currentRouter.rule = unquote(ruleM[1]);
            continue;
          }
          const svcM = /^service:\s*(.+)$/.exec(trimmed);
          if (svcM?.[1] !== undefined) {
            currentRouter.service = unquote(svcM[1]);
            continue;
          }
          const mwInline = /^middlewares:\s*\[([^\]]*)\]/.exec(trimmed);
          if (mwInline?.[1] !== undefined) {
            for (const part of mwInline[1].split(',')) {
              const name = unquote(part.trim());
              if (name !== '') currentRouter.middlewares.push(name);
            }
            continue;
          }
          if (trimmed === 'middlewares:') {
            inMwList = true;
          }
        }
      }
    }
    if (currentRouter !== null) routers.push(currentRouter);
  }

  for (const r of routers) {
    if (r.rule === '') continue;
    const authGuards: string[] = [];
    for (const mw of r.middlewares) {
      const bareName = mw.split('@')[0] ?? mw;
      if (authMiddlewareNames.has(bareName) || TRAEFIK_AUTH_MW_RE.test(bareName)) {
        addUnique(authGuards, `traefik:${bareName}`);
      }
    }
    for (const pathSpec of extractTraefikPathsFromRule(r.rule)) {
      rules.push({
        proxy: 'traefik',
        file: file.path,
        line: r.line,
        rawPath: pathSpec.rawPath,
        normalizedPath: normalizeProxyPattern(pathSpec.rawPath),
        matchKind: pathSpec.matchKind,
        action: 'proxy',
        authGuards: [...authGuards],
        deniesAccess: false,
        caseSensitiveMatcher: true,
        ...(r.service === undefined ? {} : { target: r.service }),
      });
    }
  }

  return rules;
}

// ---------------------------------------------------------------------------
// 4. Netlify (`netlify.toml` [[redirects]] & `_redirects`)
// ---------------------------------------------------------------------------

function extractNetlifyTomlRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lines = file.content.split('\n');

  interface DraftRedirect {
    line: number;
    from: string;
    to: string;
    status: number;
    force: boolean;
    roles: string[];
  }

  let current: DraftRedirect | null = null;
  let inConditions = false;

  const flush = (): void => {
    if (current === null || current.from === '') return;
    const isDeny =
      current.status === 401 ||
      current.status === 403 ||
      current.status === 404 ||
      /\/(?:403|404|unauthorized|forbidden)(?:\.html)?$/i.test(current.to);
    const isProxy = current.status === 200 && /^https?:\/\//i.test(current.to);
    const authGuards = current.roles.map((r) => `netlify:Role=${r}`);
    const action: ProxyAction = isDeny
      ? 'deny'
      : isProxy
        ? 'proxy'
        : authGuards.length > 0
          ? 'auth_protect'
          : 'redirect';
    const matchKind: ProxyMatchKind =
      current.from === '/*' || current.from === '/'
        ? 'catch_all'
        : current.from.includes('*') || current.from.includes(':')
          ? 'glob'
          : 'exact';
    rules.push({
      proxy: 'netlify',
      file: file.path,
      line: current.line,
      rawPath: current.from,
      normalizedPath: normalizeProxyPattern(current.from),
      matchKind,
      action,
      authGuards,
      deniesAccess: isDeny,
      target: current.to,
      caseSensitiveMatcher: false,
      nonForcedRedirect: !current.force,
      statusCode: current.status,
      ...(current.roles.length > 0 ? { requiredRoles: [...current.roles] } : {}),
    });
    current = null;
    inConditions = false;
  };

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    if (clean === '') continue;

    if (clean === '[[redirects]]') {
      flush();
      current = { line: i + 1, from: '', to: '', status: 301, force: false, roles: [] };
      inConditions = false;
      continue;
    }

    if (clean.startsWith('[') && clean.endsWith(']')) {
      const hdr = clean.slice(1, -1).trim();
      if (current !== null && hdr === 'redirects.conditions') {
        inConditions = true;
      } else {
        flush();
      }
      continue;
    }

    if (current === null) continue;
    const eq = clean.indexOf('=');
    if (eq <= 0) continue;
    const key = clean.slice(0, eq).trim();
    const val = clean.slice(eq + 1).trim();

    if (inConditions) {
      if (key === 'Role' || key === 'role') {
        for (const rm of val.matchAll(/['"]([^'"]+)['"]/g)) {
          if (rm[1] !== undefined) current.roles.push(rm[1]);
        }
      }
      continue;
    }

    if (key === 'from') current.from = unquote(val);
    else if (key === 'to') current.to = unquote(val);
    else if (key === 'status') {
      const n = Number(val);
      if (Number.isFinite(n)) current.status = n;
    } else if (key === 'force') {
      current.force = val === 'true';
    } else if (key === 'conditions') {
      const roleM = /Role\s*=\s*\[([^\]]*)\]/.exec(val);
      if (roleM?.[1] !== undefined) {
        for (const rm of roleM[1].matchAll(/['"]([^'"]+)['"]/g)) {
          if (rm[1] !== undefined) current.roles.push(rm[1]);
        }
      }
    }
  }
  flush();

  return rules;
}

function extractNetlifyRedirectsFile(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lines = file.content.split('\n');

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    if (clean === '') continue;
    const tokens = clean.split(/\s+/);
    const from = tokens[0];
    const to = tokens[1];
    if (from === undefined || to === undefined || !from.startsWith('/')) continue;

    let status = 301;
    let force = false;
    const roles: string[] = [];

    for (let t = 2; t < tokens.length; t += 1) {
      const tok = tokens[t] ?? '';
      const statusM = /^(\d{3})(!)?$/.exec(tok);
      if (statusM?.[1] !== undefined) {
        status = Number(statusM[1]);
        force = statusM[2] === '!';
        continue;
      }
      const roleM = /^Role=(.+)$/i.exec(tok);
      if (roleM?.[1] !== undefined) {
        for (const r of roleM[1].split(',')) {
          if (r.trim() !== '') roles.push(r.trim());
        }
      }
    }

    const isDeny =
      status === 401 ||
      status === 403 ||
      status === 404 ||
      /\/(?:403|404|unauthorized|forbidden)(?:\.html)?$/i.test(to);
    const isProxy = status === 200 && /^https?:\/\//i.test(to);
    const authGuards = roles.map((r) => `netlify:Role=${r}`);
    const action: ProxyAction = isDeny
      ? 'deny'
      : isProxy
        ? 'proxy'
        : authGuards.length > 0
          ? 'auth_protect'
          : 'redirect';
    const matchKind: ProxyMatchKind =
      from === '/*' || from === '/'
        ? 'catch_all'
        : from.includes('*') || from.includes(':')
          ? 'glob'
          : 'exact';

    rules.push({
      proxy: 'netlify',
      file: file.path,
      line: i + 1,
      rawPath: from,
      normalizedPath: normalizeProxyPattern(from),
      matchKind,
      action,
      authGuards,
      deniesAccess: isDeny,
      target: to,
      caseSensitiveMatcher: false,
      nonForcedRedirect: !force,
      statusCode: status,
      ...(roles.length > 0 ? { requiredRoles: roles } : {}),
    });
  }

  return rules;
}

// ---------------------------------------------------------------------------
// 5. Cloudflare (`wrangler.toml`, `wrangler.jsonc`, `_routes.json`, Access configs)
// ---------------------------------------------------------------------------

/** Strips `//` and `/* ... *\/` comments from JSONC while keeping quoted strings intact. */
function stripJsoncComments(text: string): string {
  let out = '';
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (inString) {
      out += ch;
      if (ch === '\\' && i + 1 < text.length) {
        out += next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out += ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') i += 1;
      continue;
    }
    if (ch === '/' && next === '*') {
      i += 2;
      while (i < text.length) {
        if (text[i] === '*' && text[i + 1] === '/') {
          i += 2;
          break;
        }
        i += 1;
      }
      continue;
    }
    out += ch;
    i += 1;
  }
  // Remove trailing commas before `}` or `]`
  return out.replace(/,(\s*[}\]])/g, '$1');
}

function extractCloudflareRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lower = file.path.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);

  if (base === '_routes.json') {
    try {
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      if (typeof parsed === 'object' && parsed !== null) {
        const obj = parsed as Record<string, unknown>;
        const includes = Array.isArray(obj.include) ? obj.include : [];
        const excludes = Array.isArray(obj.exclude) ? obj.exclude : [];
        for (const inc of includes) {
          if (typeof inc !== 'string' || !inc.startsWith('/')) continue;
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: 1,
            rawPath: inc,
            normalizedPath: normalizeProxyPattern(inc),
            matchKind: inc === '/*' ? 'catch_all' : inc.includes('*') ? 'glob' : 'exact',
            action: 'proxy',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
        for (const exc of excludes) {
          if (typeof exc !== 'string' || !exc.startsWith('/')) continue;
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: 1,
            rawPath: exc,
            normalizedPath: normalizeProxyPattern(exc),
            matchKind: exc.includes('*') ? 'glob' : 'exact',
            action: 'exclude',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
      }
    } catch {
      // Ignore malformed JSON
    }
    return rules;
  }

  if (base === 'wrangler.toml') {
    const lines = file.content.split('\n');
    let inRoutesTable = false;
    let routeLine = 1;
    let routePattern = '';
    const flushRoute = (): void => {
      if (routePattern === '') return;
      const norm = normalizeProxyPattern(routePattern);
      rules.push({
        proxy: 'cloudflare',
        file: file.path,
        line: routeLine,
        rawPath: routePattern,
        normalizedPath: norm,
        matchKind: norm === '/' ? 'catch_all' : routePattern.includes('*') ? 'glob' : 'exact',
        action: 'proxy',
        authGuards: [],
        deniesAccess: false,
        caseSensitiveMatcher: true,
      });
      routePattern = '';
    };

    for (let i = 0; i < lines.length; i += 1) {
      const clean = stripHashComment(lines[i] ?? '').trim();
      if (clean === '') continue;
      if (clean === '[[routes]]') {
        flushRoute();
        inRoutesTable = true;
        routeLine = i + 1;
        continue;
      }
      if (clean.startsWith('[') && clean.endsWith(']')) {
        flushRoute();
        inRoutesTable = false;
        continue;
      }
      if (inRoutesTable) {
        const pm = /^pattern\s*=\s*(.+)$/.exec(clean);
        if (pm?.[1] !== undefined) routePattern = unquote(pm[1]);
        continue;
      }
      // Single-line `route = "example.com/api/*"` or `routes = [ ... ]`
      const single = /^route\s*=\s*(.+)$/.exec(clean);
      if (single?.[1] !== undefined) {
        const pat = unquote(single[1]);
        if (pat !== '') {
          const norm = normalizeProxyPattern(pat);
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: i + 1,
            rawPath: pat,
            normalizedPath: norm,
            matchKind: norm === '/' ? 'catch_all' : pat.includes('*') ? 'glob' : 'exact',
            action: 'proxy',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
        continue;
      }
      const arr = /^routes\s*=\s*\[([^\]]*)\]/.exec(clean);
      if (arr?.[1] !== undefined) {
        for (const item of arr[1].matchAll(/['"]([^'"]+)['"]/g)) {
          const pat = item[1] ?? '';
          if (pat === '') continue;
          const norm = normalizeProxyPattern(pat);
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: i + 1,
            rawPath: pat,
            normalizedPath: norm,
            matchKind: norm === '/' ? 'catch_all' : pat.includes('*') ? 'glob' : 'exact',
            action: 'proxy',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
      }
    }
    flushRoute();
    return rules;
  }

  if (base === 'wrangler.jsonc' || base === 'wrangler.json') {
    try {
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      if (typeof parsed === 'object' && parsed !== null) {
        const obj = parsed as Record<string, unknown>;
        const rawRoutes = Array.isArray(obj.routes)
          ? obj.routes
          : typeof obj.route === 'string'
            ? [obj.route]
            : [];
        for (const entry of rawRoutes) {
          const pat =
            typeof entry === 'string'
              ? entry
              : typeof entry === 'object' &&
                  entry !== null &&
                  typeof (entry as Record<string, unknown>).pattern === 'string'
                ? ((entry as Record<string, unknown>).pattern as string)
                : null;
          if (pat === null || pat === '') continue;
          const norm = normalizeProxyPattern(pat);
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: 1,
            rawPath: pat,
            normalizedPath: norm,
            matchKind: norm === '/' ? 'catch_all' : pat.includes('*') ? 'glob' : 'exact',
            action: 'proxy',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
      }
    } catch {
      // Ignore malformed JSONC
    }
    return rules;
  }

  // Cloudflare Access declarative policy JSON (`cloudflare-access*.json`)
  if (lower.includes('cloudflare') && lower.includes('access') && base.endsWith('.json')) {
    try {
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      const apps = Array.isArray(parsed)
        ? parsed
        : typeof parsed === 'object' &&
            parsed !== null &&
            Array.isArray((parsed as Record<string, unknown>).applications)
          ? ((parsed as Record<string, unknown>).applications as unknown[])
          : [parsed];
      for (const app of apps) {
        if (typeof app !== 'object' || app === null) continue;
        const rec = app as Record<string, unknown>;
        const domainOrPath =
          typeof rec.path === 'string'
            ? rec.path
            : typeof rec.domain === 'string'
              ? rec.domain
              : null;
        if (domainOrPath === null) continue;
        const decision = typeof rec.decision === 'string' ? rec.decision.toLowerCase() : 'allow';
        const isBypass = decision === 'bypass';
        const isDeny = decision === 'deny' || decision === 'block';
        const norm = normalizeProxyPattern(domainOrPath);
        rules.push({
          proxy: 'cloudflare',
          file: file.path,
          line: 1,
          rawPath: domainOrPath,
          normalizedPath: norm,
          matchKind: norm === '/' ? 'catch_all' : 'prefix',
          action: isDeny ? 'deny' : isBypass ? 'allow' : 'auth_protect',
          authGuards: isBypass || isDeny ? [] : ['cloudflare:access'],
          deniesAccess: isDeny,
          caseSensitiveMatcher: true,
        });
      }
    } catch {
      // Ignore malformed JSON
    }
  }

  return rules;
}

// ---------------------------------------------------------------------------
// Unified Proxy Extractor Entrypoint
// ---------------------------------------------------------------------------

export function isProxyConfigPath(filePath: string): boolean {
  const lower = filePath.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  if (
    base === 'nginx.conf' ||
    base.endsWith('.conf') ||
    base === 'caddyfile' ||
    base.endsWith('.caddy') ||
    base.endsWith('.caddyfile') ||
    base === 'netlify.toml' ||
    base === '_redirects' ||
    base === 'wrangler.toml' ||
    base === 'wrangler.jsonc' ||
    base === 'wrangler.json' ||
    base === '_routes.json'
  ) {
    return true;
  }
  if (
    (lower.includes('traefik') ||
      lower.includes('nginx') ||
      lower.includes('caddy') ||
      lower.includes('proxy') ||
      lower.includes('gateway') ||
      lower.includes('cloudflare')) &&
    /\.(?:ya?ml|toml|json|jsonc|conf)$/.test(lower)
  ) {
    return true;
  }
  return false;
}

export function extractProxyRules(files: readonly SourceFile[]): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];

  for (const file of files) {
    const lower = file.path.toLowerCase();
    const base = lower.slice(lower.lastIndexOf('/') + 1);

    if (base === 'netlify.toml') {
      rules.push(...extractNetlifyTomlRules(file));
    } else if (base === '_redirects') {
      rules.push(...extractNetlifyRedirectsFile(file));
    } else if (
      base === 'wrangler.toml' ||
      base === 'wrangler.jsonc' ||
      base === 'wrangler.json' ||
      base === '_routes.json' ||
      (lower.includes('cloudflare') && lower.includes('access') && base.endsWith('.json'))
    ) {
      rules.push(...extractCloudflareRules(file));
    } else if (isCaddyCandidate(file)) {
      rules.push(...extractCaddyRules(file));
    } else if (isTraefikCandidate(file)) {
      rules.push(...extractTraefikRules(file));
    } else if (isNginxCandidate(file)) {
      rules.push(...extractNginxRules(file));
    }
  }

  rules.sort(
    (a, b) =>
      a.file.localeCompare(b.file) ||
      a.line - b.line ||
      a.normalizedPath.localeCompare(b.normalizedPath)
  );

  return rules;
}
