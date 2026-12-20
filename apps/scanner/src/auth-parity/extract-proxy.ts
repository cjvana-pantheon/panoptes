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
  /** Optional server-block scope identifier (e.g. Nginx `server#0`) for precedence isolation. */
  serverScope?: string;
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
  // Strip regex anchors `^`, `$` and common regex suffixes like `(/|$)`, `(/.*)?`, `.*`, `$`
  if (s.startsWith('^')) s = s.slice(1);
  s = s.replace(/\(\?:\/\|\$\)$/, '');
  s = s.replace(/\(\/\|\$\)$/, '');
  s = s.replace(/\(\?:\/\.\*\)\??\$?$/, '');
  s = s.replace(/\(\/\.?\*\)\??\$?$/, '');
  if (s.endsWith('$')) s = s.slice(0, -1);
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
  } else if (!s.startsWith('/') && /^[A-Za-z0-9*_-]+(?:\.[A-Za-z0-9_-]+)+(?::\d+)?$/.test(s)) {
    // Bare hostname/domain (e.g. Cloudflare Access `"admin.example.com"` or `"*.example.com"`)
    s = '/';
  }
  if (s === '' || s === '/') return '/';
  return normalizeRoutePath(s);
}

function buildLineStarts(content: string): number[] {
  const starts = [0];
  for (let i = 0; i < content.length; i += 1) {
    if (content.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineForOffset(starts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = starts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    if ((starts[mid] ?? 0) <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, lo);
}

function findJsonNeedleLine(
  blankedJson: string,
  rawJson: string,
  lineStarts: readonly number[],
  needle: string,
  fromOffset = 0
): { line: number; nextOffset: number } {
  const quoted = JSON.stringify(needle);
  let idx = rawJson.indexOf(quoted, fromOffset);
  while (idx >= 0) {
    // Confirm this occurrence is not inside a JSONC comment (blankedJson keeps `"` at string start).
    if (blankedJson[idx] === '"') {
      return {
        line: lineForOffset(lineStarts, idx),
        nextOffset: idx + quoted.length,
      };
    }
    idx = rawJson.indexOf(quoted, idx + 1);
  }
  return { line: 1, nextOffset: fromOffset };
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
  // Exempt Nginx Unix domain sockets (`http://unix:/tmp/app.sock;`) unless a URI follows a second `:`.
  const unixMatch = /^(?:https?:\/\/)?unix:([^:]+)(?::(.*))?$/i.exec(clean);
  if (unixMatch !== null) {
    const uriPart = unixMatch[2] ?? '';
    return uriPart.includes('/');
  }
  const protoIdx = clean.indexOf('://');
  if (protoIdx < 0) return clean.includes('/');
  const afterHost = clean.indexOf('/', protoIdx + 3);
  return afterHost >= 0;
}

type NginxBlockKind = 'root' | 'http' | 'server' | 'location' | 'if' | 'limit_except' | 'other';

interface NginxBlockNode {
  kind: NginxBlockKind;
  line: number;
  modifier: string;
  rawPath: string;
  /** Direct statements inside this block only (excludes child blocks). */
  directives: string[];
  children: NginxBlockNode[];
}

function parseNginxTree(content: string): NginxBlockNode {
  const root: NginxBlockNode = {
    kind: 'root',
    line: 1,
    modifier: '',
    rawPath: '',
    directives: [],
    children: [],
  };
  const stack: NginxBlockNode[] = [root];

  let token = '';
  let tokenStartLine = 1;
  let line = 1;
  let quote: string | null = null;
  let inComment = false;

  const pushDirective = (raw: string): void => {
    const stmt = raw.trim();
    if (stmt !== '') {
      const top = stack[stack.length - 1];
      if (top !== undefined) top.directives.push(stmt);
    }
  };

  for (let i = 0; i < content.length; i += 1) {
    const ch = content[i] ?? '';

    if (inComment) {
      if (ch === '\n') {
        inComment = false;
        line += 1;
      }
      continue;
    }

    if (quote !== null) {
      token += ch;
      if (ch === '\\' && i + 1 < content.length) {
        const nextCh = content[i + 1] ?? '';
        token += nextCh;
        if (nextCh === '\n') line += 1;
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      if (ch === '\n') line += 1;
      continue;
    }

    if (ch === '#') {
      inComment = true;
      continue;
    }
    if (ch === '"' || ch === "'") {
      if (token.trim() === '') tokenStartLine = line;
      quote = ch;
      token += ch;
      continue;
    }
    if (ch === '\n') {
      token += ' ';
      line += 1;
      continue;
    }
    if (ch === ';') {
      pushDirective(token);
      token = '';
      tokenStartLine = line;
      continue;
    }
    if (ch === '{') {
      const header = token.trim();
      const hdrLine = tokenStartLine;
      token = '';
      tokenStartLine = line;

      let kind: NginxBlockKind = 'other';
      let modifier = '';
      let rawPath = '';

      if (/^http\b/.test(header)) {
        kind = 'http';
      } else if (/^server\b/.test(header)) {
        kind = 'server';
      } else if (/^if\b/.test(header)) {
        kind = 'if';
      } else if (/^limit_except\b/.test(header)) {
        kind = 'limit_except';
      } else {
        const locM = /^location\s+(?:(=|\^~|~\*|~)\s+)?("[^"]+"|'[^']+'|[^\s{]+)$/.exec(header);
        if (locM !== null) {
          kind = 'location';
          modifier = locM[1] ?? '';
          rawPath = unquote(locM[2] ?? '');
        }
      }

      const node: NginxBlockNode = {
        kind,
        line: hdrLine,
        modifier,
        rawPath,
        directives: [],
        children: [],
      };
      const parent = stack[stack.length - 1];
      if (parent !== undefined) parent.children.push(node);
      stack.push(node);
      continue;
    }
    if (ch === '}') {
      pushDirective(token);
      token = '';
      tokenStartLine = line;
      if (stack.length > 1) stack.pop();
      continue;
    }

    if (token.trim() === '' && !/\s/.test(ch)) {
      tokenStartLine = line;
    }
    token += ch;
  }

  return root;
}

function applyNginxAuthDirectives(
  directives: readonly string[],
  baseAuth: readonly string[]
): string[] {
  const authGuards = [...baseAuth];
  for (const stmt of directives) {
    const ar = /^auth_request\s+([^\s]+)/.exec(stmt);
    if (ar?.[1] !== undefined) {
      if (ar[1] === 'off') {
        const idx = authGuards.indexOf('nginx:auth_request');
        if (idx >= 0) authGuards.splice(idx, 1);
      } else {
        addUnique(authGuards, 'nginx:auth_request');
      }
    }

    const ab = /^auth_basic\s+(.+)$/.exec(stmt);
    if (ab?.[1] !== undefined) {
      if (unquote(ab[1]) === 'off') {
        const idx = authGuards.indexOf('nginx:auth_basic');
        if (idx >= 0) authGuards.splice(idx, 1);
      } else {
        addUnique(authGuards, 'nginx:auth_basic');
      }
    }

    const aj = /^auth_jwt\s+(.+)$/.exec(stmt);
    if (aj?.[1] !== undefined) {
      if (unquote(aj[1]) === 'off') {
        const idx = authGuards.indexOf('nginx:auth_jwt');
        if (idx >= 0) authGuards.splice(idx, 1);
      } else {
        addUnique(authGuards, 'nginx:auth_jwt');
      }
    }
  }
  return authGuards;
}

function extractNginxRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const tree = parseNginxTree(file.content);
  let serverCounter = 0;

  const visit = (
    node: NginxBlockNode,
    inheritedAuth: readonly string[],
    serverScope: string
  ): void => {
    // Never inherit unconditional auth/deny from conditional `if` or verb-scoped `limit_except`.
    if (node.kind === 'if' || node.kind === 'limit_except') return;

    let scope = serverScope;
    if (node.kind === 'server') {
      scope = `server#${serverCounter}`;
      serverCounter += 1;
    }

    // 2-pass inheritance: apply ALL direct auth directives on this block (even those written after child blocks).
    const effectiveAuth =
      node.kind === 'root' ||
      node.kind === 'http' ||
      node.kind === 'server' ||
      node.kind === 'location'
        ? applyNginxAuthDirectives(node.directives, inheritedAuth)
        : [...inheritedAuth];

    if (node.kind === 'location' && node.rawPath !== '') {
      const authGuards = [...effectiveAuth];
      let deniesAccess = false;
      let target: string | undefined;
      let statusCode: number | undefined;
      let hasAllowIp = false;
      let hasAllowAll = false;
      let aliasTarget: string | undefined;

      for (const stmt of node.directives) {
        if (/^deny\s+all\b/.test(stmt)) {
          deniesAccess = true;
        }
        const allowM = /^allow\s+([^\s]+)/.exec(stmt);
        if (allowM?.[1] !== undefined) {
          if (allowM[1] === 'all') hasAllowAll = true;
          else hasAllowIp = true;
        }
        const retM = /^return\s+(\d{3})\b/.exec(stmt);
        if (retM?.[1] !== undefined) {
          statusCode = Number(retM[1]);
          if (
            statusCode === 401 ||
            statusCode === 403 ||
            statusCode === 404 ||
            statusCode === 444
          ) {
            deniesAccess = true;
          }
        }
        const ppM = /^proxy_pass\s+([^\s]+)/.exec(stmt);
        if (ppM?.[1] !== undefined) {
          target = ppM[1];
        }
        const aliasM = /^alias\s+([^\s]+)/.exec(stmt);
        if (aliasM?.[1] !== undefined) {
          aliasTarget = aliasM[1];
        }
      }

      if (hasAllowIp && deniesAccess && !hasAllowAll) {
        addUnique(authGuards, 'nginx:ip-allowlist');
      }

      let matchKind: ProxyMatchKind;
      let caseSensitiveMatcher = true;
      if (node.modifier === '=') {
        matchKind = 'exact';
      } else if (node.modifier === '^~') {
        matchKind = 'prefix_priority';
      } else if (node.modifier === '~') {
        matchKind = 'regex_cs';
        caseSensitiveMatcher = true;
      } else if (node.modifier === '~*') {
        matchKind = 'regex_ci';
        caseSensitiveMatcher = false;
      } else if (node.rawPath === '/') {
        matchKind = 'catch_all';
      } else {
        matchKind = 'prefix';
      }

      // Detect Nginx off-by-slash / path-normalization rewrite mismatch:
      // 1. Prefix location without trailing slash (e.g. `location /public`) + `proxy_pass http://app/;`
      //    (target ends with `/` or includes URI path), enabling `..;/` or prefix boundary confusion.
      const isPrefixWithoutSlash =
        (matchKind === 'prefix' || matchKind === 'prefix_priority') &&
        node.rawPath !== '/' &&
        !node.rawPath.endsWith('/');
      const offBySlashRisk =
        isPrefixWithoutSlash && target !== undefined && proxyPassHasUriPath(target);

      // 2. Classic Nginx alias traversal: `location /static` (no trailing `/`) + `alias /var/www/static/;`
      const aliasTraversalRisk =
        isPrefixWithoutSlash && aliasTarget !== undefined && aliasTarget.endsWith('/');

      let action: ProxyAction = 'allow';
      if (deniesAccess && target === undefined) action = 'deny';
      else if (target !== undefined) action = 'proxy';
      else if (statusCode !== undefined && statusCode >= 300 && statusCode < 400)
        action = 'redirect';
      else if (authGuards.length > 0) action = 'auth_protect';

      rules.push({
        proxy: 'nginx',
        file: file.path,
        line: node.line,
        rawPath: node.rawPath,
        normalizedPath: normalizeProxyPattern(node.rawPath),
        matchKind,
        action,
        authGuards,
        deniesAccess,
        caseSensitiveMatcher,
        serverScope: scope,
        ...(target === undefined ? {} : { target }),
        ...(offBySlashRisk ? { offBySlashRisk: true } : {}),
        ...(aliasTraversalRisk ? { aliasTraversalRisk: true } : {}),
        ...(statusCode === undefined ? {} : { statusCode }),
      });
    }

    for (const child of node.children) {
      visit(child, effectiveAuth, scope);
    }
  };

  visit(tree, [], 'root');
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

interface CaddyMatcherPath {
  rawPath: string;
  isRegex: boolean;
}

interface CaddyBlockNode {
  header: string;
  line: number;
  /** Direct non-block lines inside this block (with line numbers). */
  lines: { text: string; line: number }[];
  children: CaddyBlockNode[];
}

function parseCaddyTree(content: string): CaddyBlockNode {
  const root: CaddyBlockNode = { header: '', line: 1, lines: [], children: [] };
  const stack: CaddyBlockNode[] = [root];
  const rawLines = content.split('\n');

  for (let i = 0; i < rawLines.length; i += 1) {
    const clean = stripHashComment(rawLines[i] ?? '').trim();
    if (clean === '') continue;

    if (clean === '}') {
      if (stack.length > 1) stack.pop();
      continue;
    }

    if (clean.endsWith('{')) {
      const header = clean.slice(0, -1).trim();
      const node: CaddyBlockNode = {
        header,
        line: i + 1,
        lines: [],
        children: [],
      };
      const parent = stack[stack.length - 1];
      if (parent !== undefined) parent.children.push(node);
      stack.push(node);
      continue;
    }

    // Handle single-line block `{ ... }` on one line
    const openIdx = clean.indexOf('{');
    const closeIdx = clean.lastIndexOf('}');
    if (openIdx >= 0 && closeIdx > openIdx) {
      const header = clean.slice(0, openIdx).trim();
      const inner = clean.slice(openIdx + 1, closeIdx).trim();
      const node: CaddyBlockNode = {
        header,
        line: i + 1,
        lines: inner === '' ? [] : [{ text: inner, line: i + 1 }],
        children: [],
      };
      const parent = stack[stack.length - 1];
      if (parent !== undefined) parent.children.push(node);
      continue;
    }

    const top = stack[stack.length - 1];
    if (top !== undefined) top.lines.push({ text: clean, line: i + 1 });
  }

  return root;
}

function parseCaddyPathMatcherArgs(kind: 'path' | 'path_regexp', rest: string): CaddyMatcherPath[] {
  const tokens = rest
    .split(/\s+/)
    .map((p) => unquote(p))
    .filter((p) => p !== '');
  if (kind === 'path_regexp') {
    if (tokens.length === 0) return [];
    // `path_regexp [name] <pattern>`: skip optional identifier name when 2+ args are present.
    const pattern =
      tokens.length >= 2 && /^[A-Za-z_][A-Za-z0-9_-]*$/.test(tokens[0] ?? '')
        ? (tokens[1] ?? '')
        : (tokens[0] ?? '');
    return pattern === '' ? [] : [{ rawPath: pattern, isRegex: true }];
  }
  return tokens.map((rawPath) => ({ rawPath, isRegex: false }));
}

function isCaddyMatcherToken(tok: string | undefined): boolean {
  if (tok === undefined || tok === '') return false;
  return tok === '*' || tok.startsWith('/') || tok.startsWith('@');
}

function extractCaddyRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const tree = parseCaddyTree(file.content);

  // Collect named matchers across the file (`@admin path /api/admin*`, `@api path_regexp api ^/api/.*`, `@admin { ... }`).
  // Non-path named matchers (e.g. `@bot remote_ip ...`) are NOT added so they never fall back to `/`.
  const namedMatchers = new Map<string, CaddyMatcherPath[]>();
  const collectNamedMatchers = (node: CaddyBlockNode): void => {
    for (const entry of node.lines) {
      const m = /^(@[A-Za-z0-9_-]+)\s+(path_regexp|path)\s+(.+)$/.exec(entry.text);
      if (m?.[1] !== undefined && m[2] !== undefined && m[3] !== undefined) {
        const parsed = parseCaddyPathMatcherArgs(m[2] as 'path' | 'path_regexp', m[3]);
        if (parsed.length > 0) namedMatchers.set(m[1], parsed);
      }
    }
    for (const child of node.children) {
      const blockM = /^(@[A-Za-z0-9_-]+)$/.exec(child.header);
      if (blockM?.[1] !== undefined) {
        const paths: CaddyMatcherPath[] = [];
        for (const inner of child.lines) {
          const pm = /^(path_regexp|path)\s+(.+)$/.exec(inner.text);
          if (pm?.[1] !== undefined && pm[2] !== undefined) {
            paths.push(...parseCaddyPathMatcherArgs(pm[1] as 'path' | 'path_regexp', pm[2]));
          }
        }
        if (paths.length > 0) namedMatchers.set(blockM[1], paths);
        continue;
      }
      collectNamedMatchers(child);
    }
  };
  collectNamedMatchers(tree);

  const resolveMatcherPaths = (token: string | undefined): CaddyMatcherPath[] => {
    if (token === undefined || token === '' || token === '*') {
      return [{ rawPath: '/', isRegex: false }];
    }
    if (token.startsWith('@')) {
      // Skip non-path named matchers instead of falling back to '/'.
      return namedMatchers.get(token) ?? [];
    }
    if (token.startsWith('/')) return [{ rawPath: token, isRegex: false }];
    return [];
  };

  const matchKindForCaddy = (spec: CaddyMatcherPath): ProxyMatchKind => {
    if (spec.isRegex) return 'regex_cs';
    if (spec.rawPath === '/' || spec.rawPath === '*' || spec.rawPath === '/*') return 'catch_all';
    if (spec.rawPath.includes('*')) return 'glob';
    return 'prefix';
  };

  const analyzeCaddyDirectAuth = (
    node: CaddyBlockNode
  ): { siteWideGuards: string[]; siteWideAuthLines: { guard: string; line: number }[] } => {
    const siteWideGuards: string[] = [];
    const siteWideAuthLines: { guard: string; line: number }[] = [];

    const inspectAuthHeader = (text: string, line: number): void => {
      const m = /^(forward_auth|basic_?auth)(?:\s+([^\s{]+))?/.exec(text);
      if (m?.[1] === undefined) return;
      const guard = m[1] === 'forward_auth' ? 'caddy:forward_auth' : 'caddy:basic_auth';
      const firstArg = m[2];
      if (!isCaddyMatcherToken(firstArg) || firstArg === '*') {
        addUnique(siteWideGuards, guard);
        siteWideAuthLines.push({ guard, line });
      }
    };

    for (const entry of node.lines) {
      inspectAuthHeader(entry.text, entry.line);
    }
    for (const child of node.children) {
      inspectAuthHeader(child.header, child.line);
    }
    return { siteWideGuards, siteWideAuthLines };
  };

  const processScope = (node: CaddyBlockNode, inheritedAuth: readonly string[]): void => {
    const isRouteBlock = /^(handle_path|handle|route)\b/.test(node.header);

    // For site blocks (or root), collect site-wide `forward_auth` / `basic_auth` (no path matcher).
    const { siteWideGuards, siteWideAuthLines } = !isRouteBlock
      ? analyzeCaddyDirectAuth(node)
      : { siteWideGuards: [], siteWideAuthLines: [] };

    const scopeAuth = [...inheritedAuth];
    for (const g of siteWideGuards) addUnique(scopeAuth, g);

    // Emit site-wide auth_protect rules so site-wide `forward_auth` / `basic_auth` is visible in proxyRules.
    for (const sw of siteWideAuthLines) {
      rules.push({
        proxy: 'caddy',
        file: file.path,
        line: sw.line,
        rawPath: '/',
        normalizedPath: '/',
        matchKind: 'catch_all',
        action: 'auth_protect',
        authGuards: [sw.guard],
        deniesAccess: false,
        caseSensitiveMatcher: true,
      });
    }

    if (isRouteBlock) {
      const blockMatch = /^(handle_path|handle|route)(?:\s+([^\s{]+))?$/.exec(node.header);
      const matcherToken = blockMatch?.[2];
      const authGuards = [...inheritedAuth];
      let deniesAccess = false;
      let target: string | undefined;
      let statusCode: number | undefined;

      // Inspect ONLY direct directives of this handle/route block (never nested handle/route blocks!).
      const directStatements: string[] = [
        ...node.lines.map((l) => l.text),
        ...node.children
          .filter((c) => !/^(?:handle_path|handle|route|@[A-Za-z0-9_-]+)\b/.test(c.header))
          .map((c) => c.header),
      ];

      for (const stmt of directStatements) {
        if (/^forward_auth\b/.test(stmt)) addUnique(authGuards, 'caddy:forward_auth');
        if (/^basic_?auth\b/.test(stmt)) addUnique(authGuards, 'caddy:basic_auth');
        if (/^(?:jwtauth|authorize)\b/.test(stmt)) addUnique(authGuards, 'caddy:auth');
        if (/^abort\b/.test(stmt)) deniesAccess = true;
        const respM = /^respond\b[^\n]*\b(401|403|404)\b/.exec(stmt);
        if (respM?.[1] !== undefined) {
          deniesAccess = true;
          statusCode = Number(respM[1]);
        }
        const rpM = /^reverse_proxy\s+(?:[/@*][^\s{]*\s+)?([^\s{]+)/.exec(stmt);
        if (rpM?.[1] !== undefined && !isCaddyMatcherToken(rpM[1])) {
          target = rpM[1];
        }
      }

      const paths = resolveMatcherPaths(matcherToken);
      const hasDirectRouting =
        target !== undefined || deniesAccess || authGuards.length > inheritedAuth.length;
      if (hasDirectRouting || node.children.length === 0) {
        for (const spec of paths) {
          const norm = normalizeProxyPattern(spec.rawPath);
          const matchKind = matchKindForCaddy(spec);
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
            line: node.line,
            rawPath: spec.rawPath,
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
      }

      // Recurse into nested `handle`/`handle_path`/`route` blocks cleanly (isolated from outer block!).
      for (const child of node.children) {
        if (/^(handle_path|handle|route)\b/.test(child.header)) {
          processScope(child, authGuards);
        }
      }
      return;
    }

    // Site-level or root-level standalone directives:
    const standaloneEntries: { text: string; line: number }[] = [
      ...node.lines,
      ...node.children
        .filter((c) => /^(?:forward_auth|basic_?auth|reverse_proxy|respond)\b/.test(c.header))
        .map((c) => ({ text: c.header, line: c.line })),
    ];

    for (const entry of standaloneEntries) {
      const clean = entry.text;

      // Path-scoped `forward_auth /admin/* auth:9000` or `basic_auth /admin/* { ... }`
      const scopedAuth = /^(forward_auth|basic_?auth)\s+([/@][^\s{]+)/.exec(clean);
      if (scopedAuth?.[1] !== undefined && scopedAuth[2] !== undefined) {
        const guard = scopedAuth[1] === 'forward_auth' ? 'caddy:forward_auth' : 'caddy:basic_auth';
        for (const spec of resolveMatcherPaths(scopedAuth[2])) {
          rules.push({
            proxy: 'caddy',
            file: file.path,
            line: entry.line,
            rawPath: spec.rawPath,
            normalizedPath: normalizeProxyPattern(spec.rawPath),
            matchKind: matchKindForCaddy(spec),
            action: 'auth_protect',
            authGuards: [guard],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
        continue;
      }

      const standaloneRespond = /^respond\s+([/@][^\s]+)\s+[^\n]*\b(401|403|404)\b/.exec(clean);
      if (standaloneRespond?.[1] !== undefined && standaloneRespond[2] !== undefined) {
        const code = Number(standaloneRespond[2]);
        for (const spec of resolveMatcherPaths(standaloneRespond[1])) {
          rules.push({
            proxy: 'caddy',
            file: file.path,
            line: entry.line,
            rawPath: spec.rawPath,
            normalizedPath: normalizeProxyPattern(spec.rawPath),
            matchKind: matchKindForCaddy(spec),
            action: 'deny',
            authGuards: [],
            deniesAccess: true,
            caseSensitiveMatcher: true,
            statusCode: code,
          });
        }
        continue;
      }

      const standaloneProxy = /^reverse_proxy\s+(?:([/@*][^\s{]*)\s+)?([^\s{]+)/.exec(clean);
      if (standaloneProxy?.[2] !== undefined) {
        const matcher = standaloneProxy[1];
        const upstream = standaloneProxy[2];
        if (upstream.startsWith('{') || upstream === '}') continue;
        for (const spec of resolveMatcherPaths(matcher)) {
          const isCatchAll =
            matcher === undefined ||
            matcher === '*' ||
            spec.rawPath === '/' ||
            spec.rawPath === '/*';
          rules.push({
            proxy: 'caddy',
            file: file.path,
            line: entry.line,
            rawPath: spec.rawPath,
            normalizedPath: normalizeProxyPattern(spec.rawPath),
            matchKind: isCatchAll ? 'catch_all' : matchKindForCaddy(spec),
            action: 'proxy',
            authGuards: [...scopeAuth],
            deniesAccess: false,
            target: upstream,
            caseSensitiveMatcher: true,
          });
        }
      }
    }

    // Recurse into child site blocks and route blocks (`handle`, `handle_path`, `route`).
    for (const child of node.children) {
      if (child.header === '') continue; // Skip global options `{ ... }` block
      if (/^@[A-Za-z0-9_-]+$/.test(child.header)) continue;
      if (
        /^(?:forward_auth|basic_?auth|reverse_proxy|respond|tls|log|header|encode|file_server|php_fastcgi|redir|rewrite|uri|try_files|templates|request_body|map|vars)\b/.test(
          child.header
        )
      ) {
        continue;
      }
      processScope(child, scopeAuth);
    }
  };

  processScope(tree, []);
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
    const idx = m.index ?? 0;
    // Skip negated Traefik matchers (`!PathPrefix(...)` or `!(PathPrefix(...))`).
    const before = ruleExpr.slice(0, idx);
    if (/!\s*(?:\(\s*)?$/.test(before)) continue;

    const kind = m[1];
    const inner = m[2] ?? '';
    for (const q of inner.matchAll(/[`'"]([^`'"\n]{1,200})[`'"]/g)) {
      const rawPath = q[1] ?? '';
      if (rawPath === '') continue;
      const matchKind: ProxyMatchKind =
        kind === 'Path'
          ? 'exact'
          : kind === 'PathRegexp'
            ? rawPath.startsWith('(?i)')
              ? 'regex_ci'
              : 'regex_cs'
            : rawPath === '/'
              ? 'catch_all'
              : 'prefix';
      out.push({ rawPath, matchKind });
    }
  }
  // Host-only rule without positive Path/PathPrefix acts as a catch-all `/` proxy.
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
        caseSensitiveMatcher: pathSpec.matchKind !== 'regex_ci',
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
  let subTable: 'none' | 'conditions' | 'other' = 'none';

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
    subTable = 'none';
  };

  for (let i = 0; i < lines.length; i += 1) {
    const clean = stripHashComment(lines[i] ?? '').trim();
    if (clean === '') continue;

    if (clean === '[[redirects]]') {
      flush();
      current = { line: i + 1, from: '', to: '', status: 301, force: false, roles: [] };
      subTable = 'none';
      continue;
    }

    if (clean.startsWith('[') && clean.endsWith(']')) {
      const hdr = clean.slice(1, -1).trim();
      if (current !== null && hdr === 'redirects.conditions') {
        subTable = 'conditions';
      } else if (current !== null && hdr.startsWith('redirects.')) {
        // Keep `[[redirects]]` open across `[redirects.headers]`, `[redirects.query]`, etc.
        subTable = 'other';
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

    if (subTable === 'conditions') {
      if (key === 'Role' || key === 'role') {
        for (const rm of val.matchAll(/['"]([^'"]+)['"]/g)) {
          if (rm[1] !== undefined) current.roles.push(rm[1]);
        }
      }
      continue;
    }
    if (subTable === 'other') {
      // Allow redirect fields written after a `[redirects.headers]` subtable? In TOML they belong to
      // the subtable unless another `[[redirects]]` starts; ignore non-redirect header keys cleanly.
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

/** Blanks JSONC comments while preserving exact offsets and newlines (for accurate line lookups). */
function blankJsoncPreserveOffsets(text: string): string {
  const out: string[] = new Array<string>(text.length);
  let i = 0;
  let inString = false;
  while (i < text.length) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';
    if (inString) {
      out[i] = ch;
      if (ch === '\\' && i + 1 < text.length) {
        out[i + 1] = next;
        i += 2;
        continue;
      }
      if (ch === '"') inString = false;
      i += 1;
      continue;
    }
    if (ch === '"') {
      inString = true;
      out[i] = ch;
      i += 1;
      continue;
    }
    if (ch === '/' && next === '/') {
      while (i < text.length && text[i] !== '\n') {
        out[i] = ' ';
        i += 1;
      }
      continue;
    }
    if (ch === '/' && next === '*') {
      out[i] = ' ';
      out[i + 1] = ' ';
      i += 2;
      while (i < text.length) {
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
    out[i] = ch;
    i += 1;
  }
  return out.join('');
}

function extractCloudflareRules(file: SourceFile): ExtractedProxyRule[] {
  const rules: ExtractedProxyRule[] = [];
  const lower = file.path.toLowerCase();
  const base = lower.slice(lower.lastIndexOf('/') + 1);
  const lineStarts = buildLineStarts(file.content);

  if (base === '_routes.json') {
    try {
      const blankedJson = blankJsoncPreserveOffsets(file.content);
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      if (typeof parsed === 'object' && parsed !== null) {
        const obj = parsed as Record<string, unknown>;
        const includes = Array.isArray(obj.include) ? obj.include : [];
        const excludes = Array.isArray(obj.exclude) ? obj.exclude : [];
        const incKeyIdx = blankedJson.indexOf('"include"');
        let incCursor = incKeyIdx >= 0 ? incKeyIdx : 0;
        for (const inc of includes) {
          if (typeof inc !== 'string' || !inc.startsWith('/')) continue;
          const loc = findJsonNeedleLine(blankedJson, file.content, lineStarts, inc, incCursor);
          incCursor = loc.nextOffset;
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: loc.line,
            rawPath: inc,
            normalizedPath: normalizeProxyPattern(inc),
            matchKind: inc === '/*' ? 'catch_all' : inc.includes('*') ? 'glob' : 'exact',
            action: 'proxy',
            authGuards: [],
            deniesAccess: false,
            caseSensitiveMatcher: true,
          });
        }
        const excKeyIdx = blankedJson.indexOf('"exclude"');
        let excCursor = excKeyIdx >= 0 ? excKeyIdx : 0;
        for (const exc of excludes) {
          if (typeof exc !== 'string' || !exc.startsWith('/')) continue;
          const loc = findJsonNeedleLine(blankedJson, file.content, lineStarts, exc, excCursor);
          excCursor = loc.nextOffset;
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: loc.line,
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
    const pushWranglerRoute = (pat: string, lineNum: number): void => {
      if (pat === '') return;
      const norm = normalizeProxyPattern(pat);
      rules.push({
        proxy: 'cloudflare',
        file: file.path,
        line: lineNum,
        rawPath: pat,
        normalizedPath: norm,
        matchKind: norm === '/' ? 'catch_all' : pat.includes('*') ? 'glob' : 'exact',
        action: 'proxy',
        authGuards: [],
        deniesAccess: false,
        caseSensitiveMatcher: true,
      });
    };
    const flushRoute = (): void => {
      if (routePattern === '') return;
      pushWranglerRoute(routePattern, routeLine);
      routePattern = '';
    };

    for (let i = 0; i < lines.length; i += 1) {
      const clean = stripHashComment(lines[i] ?? '').trim();
      if (clean === '') continue;
      if (/^\[\[(?:env\.[^.\]]+\.)?routes\]\]$/.test(clean)) {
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
      // Single-line `route = "example.com/api/*"` or `route = { pattern = "..." }`
      const single = /^route\s*=\s*(.+)$/.exec(clean);
      if (single?.[1] !== undefined) {
        const val = single[1].trim();
        if (val.startsWith('{')) {
          const pm = /\bpattern\s*=\s*(['"][^'"\n]+['"])/.exec(val);
          if (pm?.[1] !== undefined) pushWranglerRoute(unquote(pm[1]), i + 1);
        } else {
          pushWranglerRoute(unquote(val), i + 1);
        }
        continue;
      }
      // Single-line or multi-line `routes = [ ... ]` (strings or `{ pattern = "..." }` inline tables)
      const arrStart = /^routes\s*=\s*\[(.*)$/.exec(clean);
      if (arrStart?.[1] !== undefined) {
        const chunkLines: { text: string; line: number }[] = [{ text: arrStart[1], line: i + 1 }];
        let depth = 1;
        let quote: string | null = null;
        const scanDepth = (s: string): void => {
          for (let k = 0; k < s.length; k += 1) {
            const c = s[k] ?? '';
            if (quote !== null) {
              if (c === '\\') {
                k += 1;
                continue;
              }
              if (c === quote) quote = null;
              continue;
            }
            if (c === '"' || c === "'") quote = c;
            else if (c === '[') depth += 1;
            else if (c === ']') {
              depth -= 1;
              if (depth === 0) break;
            }
          }
        };
        scanDepth(arrStart[1]);
        while (depth > 0 && i + 1 < lines.length) {
          i += 1;
          const nextClean = stripHashComment(lines[i] ?? '').trim();
          chunkLines.push({ text: nextClean, line: i + 1 });
          scanDepth(nextClean);
        }

        // Parse `{ pattern = "..." }` tables and bare string elements across chunkLines.
        let braceDepth = 0;
        for (const chunk of chunkLines) {
          const t = chunk.text;
          let pos = 0;
          while (pos < t.length) {
            const c = t[pos] ?? '';
            if (c === '{') {
              braceDepth += 1;
              const closeBrace = t.indexOf('}', pos);
              const tableSlice = closeBrace > pos ? t.slice(pos, closeBrace + 1) : t.slice(pos);
              const pm = /\bpattern\s*=\s*(['"][^'"\n]+['"])/.exec(tableSlice);
              if (pm?.[1] !== undefined) {
                pushWranglerRoute(unquote(pm[1]), chunk.line);
              }
              if (closeBrace > pos) {
                braceDepth = Math.max(0, braceDepth - 1);
                pos = closeBrace + 1;
                continue;
              }
              pos += 1;
              continue;
            }
            if (c === '}') {
              braceDepth = Math.max(0, braceDepth - 1);
              pos += 1;
              continue;
            }
            if (braceDepth > 0) {
              const pm = /^pattern\s*=\s*(['"][^'"\n]+['"])/.exec(t.slice(pos));
              if (pm?.[1] !== undefined) {
                pushWranglerRoute(unquote(pm[1]), chunk.line);
                pos += pm[0].length;
                continue;
              }
              pos += 1;
              continue;
            }
            if (c === '"' || c === "'") {
              const endQ = t.indexOf(c, pos + 1);
              if (endQ > pos) {
                const pat = t.slice(pos + 1, endQ);
                pushWranglerRoute(pat, chunk.line);
                pos = endQ + 1;
                continue;
              }
            }
            pos += 1;
          }
        }
      }
    }
    flushRoute();
    return rules;
  }

  if (base === 'wrangler.jsonc' || base === 'wrangler.json') {
    try {
      const blankedJson = blankJsoncPreserveOffsets(file.content);
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      if (typeof parsed === 'object' && parsed !== null) {
        const obj = parsed as Record<string, unknown>;
        const rawRoutes: unknown[] = [];
        const collectRoutesField = (container: Record<string, unknown>): void => {
          if (Array.isArray(container.routes)) {
            for (const item of container.routes as unknown[]) rawRoutes.push(item);
          } else if (typeof container.route === 'string') rawRoutes.push(container.route);
          else if (typeof container.route === 'object' && container.route !== null) {
            rawRoutes.push(container.route);
          }
        };
        collectRoutesField(obj);
        if (typeof obj.env === 'object' && obj.env !== null) {
          for (const envVal of Object.values(obj.env as Record<string, unknown>)) {
            if (typeof envVal === 'object' && envVal !== null) {
              collectRoutesField(envVal as Record<string, unknown>);
            }
          }
        }
        let cursor = 0;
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
          const loc = findJsonNeedleLine(blankedJson, file.content, lineStarts, pat, cursor);
          cursor = loc.nextOffset;
          const norm = normalizeProxyPattern(pat);
          rules.push({
            proxy: 'cloudflare',
            file: file.path,
            line: loc.line,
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
      const blankedJson = blankJsoncPreserveOffsets(file.content);
      const parsed: unknown = JSON.parse(stripJsoncComments(file.content));
      const apps = Array.isArray(parsed)
        ? parsed
        : typeof parsed === 'object' &&
            parsed !== null &&
            Array.isArray((parsed as Record<string, unknown>).applications)
          ? ((parsed as Record<string, unknown>).applications as unknown[])
          : [parsed];
      let cursor = 0;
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
        const loc = findJsonNeedleLine(blankedJson, file.content, lineStarts, domainOrPath, cursor);
        cursor = loc.nextOffset;

        let isBypass = false;
        let isDeny = false;
        if (typeof rec.decision === 'string') {
          const decision = rec.decision.toLowerCase();
          isBypass = decision === 'bypass';
          isDeny = decision === 'deny' || decision === 'block';
        } else if (Array.isArray(rec.policies) && rec.policies.length > 0) {
          const decisions: string[] = [];
          for (const pol of rec.policies) {
            if (
              typeof pol === 'object' &&
              pol !== null &&
              typeof (pol as Record<string, unknown>).decision === 'string'
            ) {
              decisions.push(((pol as Record<string, unknown>).decision as string).toLowerCase());
            }
          }
          if (decisions.some((d) => d === 'bypass')) {
            isBypass = true;
          } else if (
            decisions.length > 0 &&
            decisions.every((d) => d === 'deny' || d === 'block')
          ) {
            isDeny = true;
          }
        }

        const norm = normalizeProxyPattern(domainOrPath);
        rules.push({
          proxy: 'cloudflare',
          file: file.path,
          line: loc.line,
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
  // Extensionless Nginx site configs in `sites-available/*`, `sites-enabled/*`, or `conf.d/*`
  if (
    /(?:^|\/)(?:sites-available|sites-enabled|conf\.d)\/[^/]+$/.test(lower) &&
    !/\.(?:md|txt|png|jpe?g|gif|svg|pdf|zip|gz|tar|lock|map)$/.test(lower)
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
