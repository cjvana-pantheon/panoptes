/**
 * Deterministic, zero-dependency, zero-ReDoS Diff-to-Graph-Patch extractor for Panoptes.
 * Parses explicit GraphPatch objects, unified git diffs, or structured file diffs across:
 *   1. Terraform (.tf, .tf.json)
 *   2. Kubernetes manifests (Ingress, Service, ClusterRoleBinding, RoleBinding, Workloads)
 *   3. Docker Compose / Container configs (ports, privileged, host network, secret mounts)
 *   4. GitHub Actions workflows (pull_request_target, write-all, OIDC cloud role, prod secrets)
 *   5. IAM JSON policies (per-statement Effect: Allow, wildcard Action/Resource/Principal)
 *   6. Nginx / Caddy / Netlify / CORS & ingress rules (CORS * + Credentials: true, auth bypass)
 *   7. Supabase RLS SQL migrations & supabase/config.toml (verify_jwt = false, USING (true))
 *   8. Application route auth middleware diffs (per-hunk, strengthening-aware)
 */

import { isStaticAnalysisRulePath, isTestOrFixturePath } from '../code/classification.js';
import type {
  AttackEdgeKind,
  AttackEdgeRemoval,
  AttackGraphEdge,
  AttackGraphNode,
  AttackNodeAttributes,
  AttackNodeUpdate,
  DiffOrPatchInput,
  DiffPatchEvidence,
  ExtractedGraphPatch,
  FileDiffInput,
  GraphPatch,
  SensitivityLevel,
  SourceLocation,
} from './attack-delta-types.js';

interface NumberedLine {
  line: number;
  text: string;
}

interface DiffHunk {
  added: NumberedLine[];
  removed: NumberedLine[];
  context: NumberedLine[];
}

interface ParsedFileChange {
  path: string;
  status: 'added' | 'modified' | 'deleted' | 'renamed';
  added: NumberedLine[];
  removed: NumberedLine[];
  postImageLines: NumberedLine[];
  hunks: DiffHunk[];
  fullContent?: string;
}

const SENSITIVE_CRITICAL_TERMS = [
  'prod',
  'production',
  'billing',
  'ledger',
  'payment',
  'payroll',
  'secret',
  'vault',
  'signing',
  'private_key',
  'master_key',
  'root',
  'credential',
  'api_key',
  'apikey',
  'service_role',
  'database_url',
  'db_password',
  'stripe',
  'deploy',
  'release_token',
  'aws_secret',
  'aws_access',
] as const;

const SENSITIVE_HIGH_TERMS = [
  'customer',
  'pii',
  'user',
  'account',
  'session',
  'token',
  'auth',
  'admin',
  'invoice',
  'backup',
  'audit',
  'share',
  'member',
  'role',
  'invite',
  'key',
  'finance',
] as const;

const MAX_DIFF_BYTES = 4 * 1024 * 1024;
const MAX_LINES_PER_FILE = 25_000;
const MAX_LCS_CELLS = 1_000_000;

const COMPOSE_BENIGN_VAR_RE =
  /\b(?:NEXT_PUBLIC_|VITE_|REACT_APP_|PUBLIC_|NUXT_PUBLIC_|MAX_TOKENS|MIN_TOKENS|TOKEN_TTL|TOKEN_EXPIRY|TOKEN_LIMIT|ANON_KEY|PUBLISHABLE_KEY|KEY_PREFIX|CACHE_KEY|SORT_KEY|PRIMARY_KEY|FOREIGN_KEY)/i;

const COMPOSE_REAL_SECRET_RE =
  /\/run\/secrets\/|\/\.aws\b|\/\.ssh\b|\/\.kube\b|^\s+secrets:\s*$|\b(?:DATABASE_URL|DB_PASSWORD|POSTGRES_PASSWORD|MYSQL_ROOT_PASSWORD|REDIS_PASSWORD|PRIVATE_KEY|SIGNING_KEY|MASTER_KEY|SECRET_KEY|API_SECRET|CLIENT_SECRET|SERVICE_ROLE_KEY|SUPABASE_SERVICE_ROLE_KEY|AWS_SECRET_ACCESS_KEY|STRIPE_SECRET_KEY|AUTH_TOKEN|ACCESS_TOKEN|REFRESH_TOKEN|DEPLOY_TOKEN|NPM_TOKEN|JWT_SECRET|ENCRYPTION_KEY|WEBHOOK_SECRET)\b/;

const AUTH_GUARD_RE =
  /\b(?:requireAuth|requireAdmin|requireRole|requireRoles|requirePermission|requirePermissions|requireSession|requireUser|requireLogin|requireMfa|requireStaff|requireOwner|authenticate|authenticateUser|authenticateRequest|verifyJwt|verifyToken|verifySession|ensureAuthenticated|ensureAuth|ensureAdmin|authMiddleware|authGuard|withAuth|withAdmin|isAuthenticated|isAdmin|checkAuth|protect|clerkMiddleware|getServerSession|getSession|auth\.getUser)\b/i;

const ROUTE_REGISTRATION_RE =
  /\b(?:app|router|fastify|server)\.(?:get|post|put|patch|delete|all|route)\s*\(|@(?:app|router|bp)\.(?:route|get|post|put|patch|delete)\s*\(/i;

const SQL_RESERVED_IDENTIFIERS = new Set([
  'all',
  'schema',
  'database',
  'function',
  'functions',
  'sequence',
  'sequences',
  'tables',
  'table',
  'public',
  'anon',
  'authenticated',
  'service_role',
]);

function sanitizePath(raw: string): string {
  const normalized = raw.trim().replaceAll('\\', '/').replace(/^\.\//, '');
  const parts = normalized
    .split('/')
    .map((segment) => segment.trim())
    .filter((segment) => segment !== '' && segment !== '.' && segment !== '..');
  return parts.length > 0 ? parts.join('/').slice(0, 500) : 'repository';
}

function slug(raw: string): string {
  const clean = raw
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._:/-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 96);
  return clean || 'unnamed';
}

function inferSensitivity(name: string, fallback: SensitivityLevel = 'medium'): SensitivityLevel {
  const lower = name.toLowerCase();
  for (const term of SENSITIVE_CRITICAL_TERMS) {
    if (lower.includes(term)) return 'critical';
  }
  for (const term of SENSITIVE_HIGH_TERMS) {
    if (lower.includes(term)) return 'high';
  }
  return fallback;
}

function basenameOf(filePath: string): string {
  const idx = filePath.lastIndexOf('/');
  return idx >= 0 ? filePath.slice(idx + 1) : filePath;
}

function stemOf(filePath: string): string {
  const base = basenameOf(filePath);
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(0, dot) : base;
}

/* -------------------------------------------------------------------------- */
/* Comment Stripping Utilities (Line-Preserving, Zero-ReDoS)                  */
/* -------------------------------------------------------------------------- */

function stripHashCommentLine(line: string): string {
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (quote !== null) {
      if (ch === '\\' && quote === '"') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '#') {
      return line.slice(0, i);
    }
  }
  return line;
}

function stripHashComments(lines: readonly NumberedLine[]): NumberedLine[] {
  return lines.map((entry) => ({
    line: entry.line,
    text: stripHashCommentLine(entry.text),
  }));
}

function stripSlashAndHashComments(
  lines: readonly NumberedLine[],
  stripHash: boolean
): NumberedLine[] {
  const out: NumberedLine[] = [];
  let inBlock = false;
  for (const entry of lines) {
    const src = entry.text;
    let buf = '';
    let quote: '"' | "'" | '`' | null = null;
    let i = 0;
    while (i < src.length) {
      const ch = src[i] ?? '';
      const next = src[i + 1] ?? '';
      if (inBlock) {
        if (ch === '*' && next === '/') {
          inBlock = false;
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (quote !== null) {
        buf += ch;
        if (ch === '\\' && quote !== "'") {
          if (i + 1 < src.length) buf += src[i + 1] ?? '';
          i += 2;
          continue;
        }
        if (ch === quote) quote = null;
        i += 1;
        continue;
      }
      if (ch === '"' || ch === "'" || ch === '`') {
        quote = ch;
        buf += ch;
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlock = true;
        i += 2;
        continue;
      }
      if (ch === '/' && next === '/') {
        break;
      }
      if (stripHash && ch === '#') {
        break;
      }
      buf += ch;
      i += 1;
    }
    out.push({ line: entry.line, text: buf });
  }
  return out;
}

function stripSqlComments(lines: readonly NumberedLine[]): NumberedLine[] {
  const out: NumberedLine[] = [];
  let inBlock = false;
  for (const entry of lines) {
    const src = entry.text;
    let buf = '';
    let inSingleQuote = false;
    let i = 0;
    while (i < src.length) {
      const ch = src[i] ?? '';
      const next = src[i + 1] ?? '';
      if (inBlock) {
        if (ch === '*' && next === '/') {
          inBlock = false;
          i += 2;
        } else {
          i += 1;
        }
        continue;
      }
      if (inSingleQuote) {
        buf += ch;
        if (ch === "'" && next === "'") {
          buf += next;
          i += 2;
          continue;
        }
        if (ch === "'") inSingleQuote = false;
        i += 1;
        continue;
      }
      if (ch === "'") {
        inSingleQuote = true;
        buf += ch;
        i += 1;
        continue;
      }
      if (ch === '/' && next === '*') {
        inBlock = true;
        i += 2;
        continue;
      }
      if (ch === '-' && next === '-') {
        break;
      }
      buf += ch;
      i += 1;
    }
    out.push({ line: entry.line, text: buf });
  }
  return out;
}

class PatchBuilder {
  private readonly addedNodes = new Map<string, AttackGraphNode>();
  private readonly removedNodes = new Set<string>();
  private readonly updatedNodes = new Map<string, AttackNodeUpdate>();
  private readonly addedEdges = new Map<string, AttackGraphEdge>();
  private readonly removedEdges: AttackEdgeRemoval[] = [];
  private readonly removedEdgeKeys = new Set<string>();
  readonly sources: DiffPatchEvidence[] = [];
  readonly parsers = new Set<string>();

  addNode(node: AttackGraphNode): void {
    const existing = this.addedNodes.get(node.id);
    if (!existing) {
      this.addedNodes.set(node.id, {
        ...node,
        attrs: { ...node.attrs },
      });
      return;
    }
    this.addedNodes.set(node.id, {
      ...existing,
      label: node.label || existing.label,
      attrs: { ...existing.attrs, ...node.attrs },
      ...(node.source
        ? { source: node.source }
        : existing.source
          ? { source: existing.source }
          : {}),
    });
  }

  removeNode(id: string): void {
    this.removedNodes.add(id);
  }

  updateNode(update: AttackNodeUpdate): void {
    const existing = this.updatedNodes.get(update.id);
    if (!existing) {
      this.updatedNodes.set(update.id, {
        ...update,
        ...(update.attrs ? { attrs: { ...update.attrs } } : {}),
      });
      return;
    }
    const mergedAttrs: Partial<AttackNodeAttributes> | undefined =
      existing.attrs || update.attrs ? { ...existing.attrs, ...update.attrs } : undefined;
    this.updatedNodes.set(update.id, {
      id: update.id,
      ...(update.label !== undefined
        ? { label: update.label }
        : existing.label !== undefined
          ? { label: existing.label }
          : {}),
      ...(update.kind !== undefined
        ? { kind: update.kind }
        : existing.kind !== undefined
          ? { kind: existing.kind }
          : {}),
      ...(mergedAttrs ? { attrs: mergedAttrs } : {}),
      ...(update.source
        ? { source: update.source }
        : existing.source
          ? { source: existing.source }
          : {}),
    });
  }

  addEdge(edge: AttackGraphEdge): void {
    const id = edge.id ?? `${edge.from}|${edge.kind}|${edge.to}`;
    const key = `${id}|${edge.from}|${edge.kind}|${edge.to}`;
    this.addedEdges.set(key, {
      ...edge,
      id,
      ...(edge.attrs ? { attrs: { ...edge.attrs } } : {}),
    });
  }

  removeEdge(rem: AttackEdgeRemoval): void {
    const key = `${rem.id ?? ''}|${rem.from ?? ''}|${rem.kind ?? ''}|${rem.to ?? ''}`;
    if (this.removedEdgeKeys.has(key)) return;
    this.removedEdgeKeys.add(key);
    this.removedEdges.push(rem);
  }

  record(parser: DiffPatchEvidence['parser'], path: string, line: number, summary: string): void {
    this.parsers.add(parser);
    this.sources.push({ parser, path, line: Math.max(1, line), summary });
  }

  ensureInternet(source?: SourceLocation): string {
    const id = 'entrypoint:internet';
    this.addNode({
      id,
      kind: 'entrypoint',
      label: 'Internet',
      attrs: {
        internetExposed: true,
        authRequired: false,
      },
      ...(source ? { source } : {}),
    });
    return id;
  }

  ensureAuthenticatedEntry(source?: SourceLocation): string {
    const id = 'entrypoint:authenticated';
    this.addNode({
      id,
      kind: 'entrypoint',
      label: 'Authenticated User',
      attrs: {
        internetExposed: true,
        authRequired: true,
      },
      ...(source ? { source } : {}),
    });
    return id;
  }

  mergeExplicitPatch(patch: GraphPatch): void {
    if (patch.addNodes) {
      for (const node of patch.addNodes) this.addNode(node);
    }
    if (patch.removeNodes) {
      for (const id of patch.removeNodes) this.removeNode(id);
    }
    if (patch.updateNodes) {
      for (const upd of patch.updateNodes) this.updateNode(upd);
    }
    if (patch.addEdges) {
      for (const edge of patch.addEdges) this.addEdge(edge);
    }
    if (patch.removeEdges) {
      for (const rem of patch.removeEdges) this.removeEdge(rem);
    }
    if (
      (patch.addNodes && patch.addNodes.length > 0) ||
      (patch.removeNodes && patch.removeNodes.length > 0) ||
      (patch.updateNodes && patch.updateNodes.length > 0) ||
      (patch.addEdges && patch.addEdges.length > 0) ||
      (patch.removeEdges && patch.removeEdges.length > 0)
    ) {
      this.record('explicit', 'graph-patch', 1, 'Applied explicit GraphPatch directives.');
    }
  }

  build(): ExtractedGraphPatch {
    const addNodes = [...this.addedNodes.values()].sort((a, b) => a.id.localeCompare(b.id));
    const removeNodes = [...this.removedNodes].sort((a, b) => a.localeCompare(b));
    const updateNodes = [...this.updatedNodes.values()].sort((a, b) => a.id.localeCompare(b.id));
    const addEdges = [...this.addedEdges.values()].sort((a, b) => {
      const aKey = `${a.from}|${a.kind}|${a.to}|${a.id ?? ''}`;
      const bKey = `${b.from}|${b.kind}|${b.to}|${b.id ?? ''}`;
      return aKey.localeCompare(bKey);
    });
    const removeEdges = [...this.removedEdges];

    return {
      patch: {
        ...(addNodes.length > 0 ? { addNodes } : {}),
        ...(removeNodes.length > 0 ? { removeNodes } : {}),
        ...(updateNodes.length > 0 ? { updateNodes } : {}),
        ...(addEdges.length > 0 ? { addEdges } : {}),
        ...(removeEdges.length > 0 ? { removeEdges } : {}),
      },
      sources: this.sources,
      parsersTriggered: [...this.parsers].sort(),
    };
  }
}

/**
 * Parse a standard unified git diff string (`diff --git a/... b/...`) into file changes
 * with accurate 1-based line numbers for added and removed lines. Linear time, zero ReDoS.
 */
export function parseUnifiedDiff(unifiedDiff: string): FileDiffInput[] {
  const bounded =
    unifiedDiff.length > MAX_DIFF_BYTES ? unifiedDiff.slice(0, MAX_DIFF_BYTES) : unifiedDiff;
  const lines = bounded.replace(/\r\n?/g, '\n').split('\n');
  const results: FileDiffInput[] = [];

  let currentPath = '';
  let currentStatus: 'added' | 'modified' | 'deleted' | 'renamed' = 'modified';
  let currentDiffLines: string[] = [];

  const flush = (): void => {
    if (!currentPath) return;
    results.push({
      path: sanitizePath(currentPath),
      status: currentStatus,
      diff: currentDiffLines.join('\n'),
    });
    currentPath = '';
    currentStatus = 'modified';
    currentDiffLines = [];
  };

  for (const line of lines) {
    if (line.startsWith('diff --git ')) {
      flush();
      const markerIdx = line.indexOf(' b/');
      if (markerIdx > 0) {
        currentPath = line.slice(markerIdx + 3).trim();
      } else {
        const parts = line.split(' ');
        const last = parts[parts.length - 1] ?? '';
        currentPath = last.startsWith('b/') ? last.slice(2) : last;
      }
      currentDiffLines.push(line);
      continue;
    }
    if (!currentPath && line.startsWith('+++ b/')) {
      currentPath = line.slice('+++ b/'.length).trim();
      currentDiffLines.push(line);
      continue;
    }
    if (line.startsWith('new file mode')) {
      currentStatus = 'added';
    } else if (line.startsWith('deleted file mode')) {
      currentStatus = 'deleted';
    } else if (line.startsWith('rename to ')) {
      currentStatus = 'renamed';
      currentPath = line.slice('rename to '.length).trim();
    }
    if (currentPath) {
      currentDiffLines.push(line);
    }
  }
  flush();
  return results;
}

interface LineDiffOp {
  type: 'equal' | 'add' | 'remove';
  oldLine: number;
  newLine: number;
  text: string;
}

/**
 * Deterministic bounded LCS line diff between `prevLines` and `nextLines`,
 * producing accurate 1-based line numbers and grouped diff hunks.
 */
function computeLineDiff(
  prevLines: readonly string[],
  nextLines: readonly string[]
): {
  added: NumberedLine[];
  removed: NumberedLine[];
  hunks: DiffHunk[];
} {
  const prevLen = Math.min(prevLines.length, MAX_LINES_PER_FILE);
  const nextLen = Math.min(nextLines.length, MAX_LINES_PER_FILE);

  let prefix = 0;
  while (prefix < prevLen && prefix < nextLen && prevLines[prefix] === nextLines[prefix]) {
    prefix += 1;
  }

  let prevEnd = prevLen;
  let nextEnd = nextLen;
  while (
    prevEnd > prefix &&
    nextEnd > prefix &&
    prevLines[prevEnd - 1] === nextLines[nextEnd - 1]
  ) {
    prevEnd -= 1;
    nextEnd -= 1;
  }

  const ops: LineDiffOp[] = [];
  for (let i = 0; i < prefix; i += 1) {
    ops.push({ type: 'equal', oldLine: i + 1, newLine: i + 1, text: nextLines[i] ?? '' });
  }

  const m = prevEnd - prefix;
  const n = nextEnd - prefix;
  if (m === 0) {
    for (let j = 0; j < n; j += 1) {
      ops.push({
        type: 'add',
        oldLine: prefix + 1,
        newLine: prefix + j + 1,
        text: nextLines[prefix + j] ?? '',
      });
    }
  } else if (n === 0) {
    for (let i = 0; i < m; i += 1) {
      ops.push({
        type: 'remove',
        oldLine: prefix + i + 1,
        newLine: prefix + 1,
        text: prevLines[prefix + i] ?? '',
      });
    }
  } else if (m * n <= MAX_LCS_CELLS) {
    const stride = n + 1;
    const dp = new Int32Array((m + 1) * stride);
    for (let i = m - 1; i >= 0; i -= 1) {
      const a = prevLines[prefix + i];
      const row = i * stride;
      const nextRow = (i + 1) * stride;
      for (let j = n - 1; j >= 0; j -= 1) {
        if (a === nextLines[prefix + j]) {
          dp[row + j] = (dp[nextRow + j + 1] ?? 0) + 1;
        } else {
          const down = dp[nextRow + j] ?? 0;
          const right = dp[row + j + 1] ?? 0;
          dp[row + j] = down >= right ? down : right;
        }
      }
    }
    let i = 0;
    let j = 0;
    while (i < m && j < n) {
      if (prevLines[prefix + i] === nextLines[prefix + j]) {
        ops.push({
          type: 'equal',
          oldLine: prefix + i + 1,
          newLine: prefix + j + 1,
          text: nextLines[prefix + j] ?? '',
        });
        i += 1;
        j += 1;
      } else {
        const down = dp[(i + 1) * stride + j] ?? 0;
        const right = dp[i * stride + j + 1] ?? 0;
        if (down >= right) {
          ops.push({
            type: 'remove',
            oldLine: prefix + i + 1,
            newLine: prefix + j + 1,
            text: prevLines[prefix + i] ?? '',
          });
          i += 1;
        } else {
          ops.push({
            type: 'add',
            oldLine: prefix + i + 1,
            newLine: prefix + j + 1,
            text: nextLines[prefix + j] ?? '',
          });
          j += 1;
        }
      }
    }
    while (i < m) {
      ops.push({
        type: 'remove',
        oldLine: prefix + i + 1,
        newLine: prefix + n + 1,
        text: prevLines[prefix + i] ?? '',
      });
      i += 1;
    }
    while (j < n) {
      ops.push({
        type: 'add',
        oldLine: prefix + m + 1,
        newLine: prefix + j + 1,
        text: nextLines[prefix + j] ?? '',
      });
      j += 1;
    }
  } else {
    for (let i = 0; i < m; i += 1) {
      ops.push({
        type: 'remove',
        oldLine: prefix + i + 1,
        newLine: prefix + 1,
        text: prevLines[prefix + i] ?? '',
      });
    }
    for (let j = 0; j < n; j += 1) {
      ops.push({
        type: 'add',
        oldLine: prefix + m + 1,
        newLine: prefix + j + 1,
        text: nextLines[prefix + j] ?? '',
      });
    }
  }

  const suffixLen = prevLen - prevEnd;
  for (let k = 0; k < suffixLen; k += 1) {
    ops.push({
      type: 'equal',
      oldLine: prevEnd + k + 1,
      newLine: nextEnd + k + 1,
      text: nextLines[nextEnd + k] ?? '',
    });
  }

  const added: NumberedLine[] = [];
  const removed: NumberedLine[] = [];
  for (const op of ops) {
    if (op.type === 'add') added.push({ line: op.newLine, text: op.text });
    else if (op.type === 'remove') removed.push({ line: op.oldLine, text: op.text });
  }

  // Group changes separated by <= 6 unchanged lines into unified-style hunks with 3 lines of context
  const CONTEXT = 3;
  const hunks: DiffHunk[] = [];
  const changeIndices: number[] = [];
  for (let idx = 0; idx < ops.length; idx += 1) {
    if (ops[idx]?.type !== 'equal') changeIndices.push(idx);
  }
  let groupStart = 0;
  while (groupStart < changeIndices.length) {
    let groupEnd = groupStart;
    while (
      groupEnd + 1 < changeIndices.length &&
      (changeIndices[groupEnd + 1] ?? 0) - (changeIndices[groupEnd] ?? 0) <= CONTEXT * 2 + 1
    ) {
      groupEnd += 1;
    }
    const startIdx = Math.max(0, (changeIndices[groupStart] ?? 0) - CONTEXT);
    const endIdx = Math.min(ops.length - 1, (changeIndices[groupEnd] ?? 0) + CONTEXT);
    const hunk: DiffHunk = { added: [], removed: [], context: [] };
    for (let k = startIdx; k <= endIdx; k += 1) {
      const op = ops[k];
      if (!op) continue;
      if (op.type === 'add') hunk.added.push({ line: op.newLine, text: op.text });
      else if (op.type === 'remove') hunk.removed.push({ line: op.oldLine, text: op.text });
      else hunk.context.push({ line: op.newLine, text: op.text });
    }
    hunks.push(hunk);
    groupStart = groupEnd + 1;
  }

  return { added, removed, hunks };
}

function extractNumberedLines(file: FileDiffInput): ParsedFileChange {
  const path = sanitizePath(file.path);
  const status = file.status ?? 'modified';
  const added: NumberedLine[] = [];
  const removed: NumberedLine[] = [];
  let postImageLines: NumberedLine[] = [];
  let hunks: DiffHunk[] = [];

  if (typeof file.diff === 'string' && file.diff.length > 0) {
    const rawLines = file.diff.replace(/\r\n?/g, '\n').split('\n');
    let oldLine = 1;
    let newLine = 1;
    let inHunk = false;
    let currentHunk: DiffHunk | null = null;
    const flushHunk = (): void => {
      if (currentHunk && (currentHunk.added.length > 0 || currentHunk.removed.length > 0)) {
        hunks.push(currentHunk);
      }
      currentHunk = null;
    };

    for (let i = 0; i < rawLines.length && i < MAX_LINES_PER_FILE; i += 1) {
      const line = rawLines[i] ?? '';
      if (line.startsWith('diff --git ')) {
        flushHunk();
        inHunk = false;
        continue;
      }
      if (line.startsWith('@@ ')) {
        flushHunk();
        const match = /^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,\d+)? @@/.exec(line);
        if (match) {
          oldLine = Number.parseInt(match[1] ?? '1', 10) || 1;
          newLine = Number.parseInt(match[2] ?? '1', 10) || 1;
        }
        inHunk = true;
        currentHunk = { added: [], removed: [], context: [] };
        continue;
      }
      if (!inHunk) continue;
      // Inside a hunk, NEVER skip lines starting with '+++' or '---' (e.g. removed SQL '--' or
      // YAML '---' lines appear as '---...' and added '++' lines appear as '+++...').
      if (line.startsWith('+')) {
        const text = line.slice(1);
        const numbered: NumberedLine = { line: newLine, text };
        added.push(numbered);
        postImageLines.push(numbered);
        currentHunk?.added.push(numbered);
        newLine += 1;
      } else if (line.startsWith('-')) {
        const numbered: NumberedLine = { line: oldLine, text: line.slice(1) };
        removed.push(numbered);
        currentHunk?.removed.push(numbered);
        oldLine += 1;
      } else if (line.startsWith('\\')) {
        continue;
      } else {
        const text = line.startsWith(' ') ? line.slice(1) : line;
        const numbered: NumberedLine = { line: newLine, text };
        postImageLines.push(numbered);
        currentHunk?.context.push(numbered);
        oldLine += 1;
        newLine += 1;
      }
    }
    flushHunk();
    if (typeof file.content === 'string') {
      const contentLines = file.content.replace(/\r\n?/g, '\n').split('\n');
      postImageLines = contentLines
        .slice(0, MAX_LINES_PER_FILE)
        .map((text, idx) => ({ line: idx + 1, text }));
    }
  } else if (
    !file.addedLines &&
    !file.removedLines &&
    typeof file.previousContent === 'string' &&
    typeof file.content === 'string'
  ) {
    const prevLines = file.previousContent.replace(/\r\n?/g, '\n').split('\n');
    const nextLines = file.content.replace(/\r\n?/g, '\n').split('\n');
    const diffed = computeLineDiff(prevLines, nextLines);
    added.push(...diffed.added);
    removed.push(...diffed.removed);
    hunks = diffed.hunks;
    postImageLines = nextLines
      .slice(0, MAX_LINES_PER_FILE)
      .map((text, idx) => ({ line: idx + 1, text }));
  } else {
    if (file.addedLines) {
      for (let i = 0; i < file.addedLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        added.push({ line: i + 1, text: file.addedLines[i] ?? '' });
      }
    } else if (typeof file.content === 'string') {
      const contentLines = file.content.replace(/\r\n?/g, '\n').split('\n');
      for (let i = 0; i < contentLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        added.push({ line: i + 1, text: contentLines[i] ?? '' });
      }
    }
    if (file.removedLines) {
      for (let i = 0; i < file.removedLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        removed.push({ line: i + 1, text: file.removedLines[i] ?? '' });
      }
    } else if (typeof file.previousContent === 'string' && typeof file.content !== 'string') {
      const prevLines = file.previousContent.replace(/\r\n?/g, '\n').split('\n');
      for (let i = 0; i < prevLines.length && i < MAX_LINES_PER_FILE; i += 1) {
        removed.push({ line: i + 1, text: prevLines[i] ?? '' });
      }
    }
    if (typeof file.content === 'string') {
      const contentLines = file.content.replace(/\r\n?/g, '\n').split('\n');
      postImageLines = contentLines
        .slice(0, MAX_LINES_PER_FILE)
        .map((text, idx) => ({ line: idx + 1, text }));
    } else {
      postImageLines = [...added];
    }
    if (added.length > 0 || removed.length > 0) {
      hunks = [{ added: [...added], removed: [...removed], context: [] }];
    }
  }

  const derivedFullContent =
    typeof file.content === 'string'
      ? file.content
      : postImageLines.length > 0
        ? postImageLines.map((l) => l.text).join('\n')
        : undefined;

  return {
    path,
    status,
    added,
    removed,
    postImageLines,
    hunks,
    ...(derivedFullContent !== undefined ? { fullContent: derivedFullContent } : {}),
  };
}

function lineText(lines: readonly NumberedLine[]): string {
  return lines.map((l) => l.text).join('\n');
}

function findFirstLine(lines: readonly NumberedLine[], needle: string): number {
  const lowerNeedle = needle.toLowerCase();
  for (const entry of lines) {
    if (entry.text.toLowerCase().includes(lowerNeedle)) return entry.line;
  }
  return lines[0]?.line ?? 1;
}

function findFirstMatchLine(lines: readonly NumberedLine[], pattern: RegExp): number | null {
  for (const entry of lines) {
    if (pattern.test(entry.text)) return entry.line;
  }
  return null;
}

function countBraceDelta(line: string): { open: number; close: number } {
  let open = 0;
  let close = 0;
  let quote: '"' | "'" | null = null;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i] ?? '';
    if (quote !== null) {
      if (ch === '\\' && quote === '"') {
        i += 1;
        continue;
      }
      if (ch === quote) quote = null;
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === '{') open += 1;
    else if (ch === '}') close += 1;
  }
  return { open, close };
}

/* -------------------------------------------------------------------------- */
/* 1. Terraform (.tf, .tf.json) Parser                                        */
/* -------------------------------------------------------------------------- */
interface TfBlockMeta {
  kind: 'resource' | 'data' | 'sub';
  type: string;
  name: string;
  startDepth: number;
  startLine: number;
  endLine: number;
  lines: NumberedLine[];
}

function parseTerraformBlocks(lines: readonly NumberedLine[]): {
  resources: TfBlockMeta[];
  statements: TfBlockMeta[];
  lineBlockStack: Map<number, string[]>;
  lineResource: Map<number, TfBlockMeta>;
} {
  const resources: TfBlockMeta[] = [];
  const statements: TfBlockMeta[] = [];
  const lineBlockStack = new Map<number, string[]>();
  const lineResource = new Map<number, TfBlockMeta>();

  const stack: Array<{ label: string; depth: number; meta?: TfBlockMeta }> = [];
  let depth = 0;

  for (const entry of lines) {
    const text = entry.text;
    const { open, close } = countBraceDelta(text);

    const resMatch = /^\s*(resource|data)\s+"([a-z0-9_]+)"\s+"([a-zA-Z0-9_-]+)"/.exec(text);
    const subMatch = /^\s*([a-zA-Z0-9_-]+)\s*\{/.exec(text);

    if (resMatch && resMatch[1] && resMatch[2] && resMatch[3] && open > close) {
      const meta: TfBlockMeta = {
        kind: resMatch[1] === 'data' ? 'data' : 'resource',
        type: resMatch[2],
        name: resMatch[3],
        startDepth: depth,
        startLine: entry.line,
        endLine: entry.line,
        lines: [],
      };
      resources.push(meta);
      stack.push({ label: `${meta.kind}:${meta.type}:${meta.name}`, depth, meta });
    } else if (subMatch && subMatch[1] && open > close) {
      const subName = subMatch[1].toLowerCase();
      let stmtMeta: TfBlockMeta | undefined;
      if (subName === 'statement') {
        stmtMeta = {
          kind: 'sub',
          type: 'statement',
          name: 'statement',
          startDepth: depth,
          startLine: entry.line,
          endLine: entry.line,
          lines: [],
        };
        statements.push(stmtMeta);
      }
      stack.push({ label: subName, depth, ...(stmtMeta ? { meta: stmtMeta } : {}) });
    }

    lineBlockStack.set(
      entry.line,
      stack.map((s) => s.label)
    );
    let activeRes: TfBlockMeta | undefined;
    for (const s of stack) {
      if (s.meta) {
        s.meta.lines.push(entry);
        s.meta.endLine = entry.line;
        if (s.meta.kind === 'resource' || s.meta.kind === 'data') {
          activeRes = s.meta;
        }
      }
    }
    if (activeRes) {
      lineResource.set(entry.line, activeRes);
    }

    depth = Math.max(0, depth + open - close);
    while (stack.length > 0 && depth <= (stack[stack.length - 1]?.depth ?? 0)) {
      stack.pop();
    }
  }

  return { resources, statements, lineBlockStack, lineResource };
}

function extractJsonStatements(
  lines: readonly NumberedLine[]
): Array<{ startLine: number; endLine: number; text: string }> {
  const joined = lines.map((l) => l.text).join('\n');
  const lineAtOffset = (offset: number): number => {
    let cur = 0;
    for (let i = 0; i < lines.length; i += 1) {
      const len = (lines[i]?.text.length ?? 0) + 1;
      if (offset < cur + len) return lines[i]?.line ?? i + 1;
      cur += len;
    }
    return lines[lines.length - 1]?.line ?? 1;
  };

  // Scan all balanced `{ ... }` objects that contain an "Effect" or "Action" or "Principal" field
  const objects: Array<{ start: number; end: number; depth: number; text: string }> = [];
  const braceStack: Array<{ pos: number; depth: number }> = [];
  let inString = false;
  for (let i = 0; i < joined.length; i += 1) {
    const ch = joined[i] ?? '';
    if (inString) {
      if (ch === '\\') {
        i += 1;
        continue;
      }
      if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') {
      inString = true;
      continue;
    }
    if (ch === '{') {
      braceStack.push({ pos: i, depth: braceStack.length });
    } else if (ch === '}' && braceStack.length > 0) {
      const opened = braceStack.pop()!;
      const text = joined.slice(opened.pos, i + 1);
      if (
        /(?:"Effect"|\bEffect)\s*[:=]/i.test(text) &&
        !/(?:"Statement"|\bStatement)\s*[:=]/i.test(text)
      ) {
        objects.push({ start: opened.pos, end: i, depth: opened.depth, text });
      }
    }
  }

  // Keep only innermost statement objects (exclude outer wrappers that contain child Effect objects)
  const leafObjects = objects.filter(
    (obj) =>
      !objects.some((other) => other !== obj && other.start >= obj.start && other.end <= obj.end)
  );

  return leafObjects.map((obj) => ({
    startLine: lineAtOffset(obj.start),
    endLine: lineAtOffset(obj.end),
    text: obj.text,
  }));
}

const TF_HIGH_RISK_PORTS: ReadonlyMap<number, { kind: 'datastore' | 'host'; label: string }> =
  new Map([
    [22, { kind: 'host', label: 'SSH (22)' }],
    [23, { kind: 'host', label: 'Telnet (23)' }],
    [3389, { kind: 'host', label: 'RDP (3389)' }],
    [5432, { kind: 'datastore', label: 'PostgreSQL (5432)' }],
    [3306, { kind: 'datastore', label: 'MySQL (3306)' }],
    [1433, { kind: 'datastore', label: 'MSSQL (1433)' }],
    [6379, { kind: 'datastore', label: 'Redis (6379)' }],
    [27017, { kind: 'datastore', label: 'MongoDB (27017)' }],
    [9200, { kind: 'datastore', label: 'Elasticsearch (9200)' }],
    [2379, { kind: 'datastore', label: 'etcd (2379)' }],
    [6443, { kind: 'host', label: 'Kubernetes API (6443)' }],
    [5984, { kind: 'datastore', label: 'CouchDB (5984)' }],
    [11211, { kind: 'datastore', label: 'Memcached (11211)' }],
  ]);

function extractTerraformIngressPortContext(
  lines: readonly NumberedLine[],
  hitLine: number,
  enclosingRes: TfBlockMeta | undefined
): { fromPort?: number; toPort?: number; protocol?: string; allPorts: boolean } {
  // Inspect enclosing ingress block lines around `hitLine` (prefer nearest 25 lines within resource)
  const sourceLines = enclosingRes
    ? enclosingRes.lines.filter((l) => Math.abs(l.line - hitLine) <= 20)
    : lines.filter((l) => Math.abs(l.line - hitLine) <= 15);
  const text = lineText(sourceLines);
  const fromMatch = /\bfrom_port\s*=\s*(-?\d+)/i.exec(text);
  const toMatch = /\bto_port\s*=\s*(-?\d+)/i.exec(text);
  const gcpPortsMatch = /\bports\s*=\s*\[\s*["'](\d+)(?:-(\d+))?["']/i.exec(text);
  const azurePortMatch = /\bdestination_port_range\s*=\s*["'](\*|\d+)(?:-(\d+))?["']/i.exec(text);
  const protoMatch = /\b(?:ip_)?protocol\s*=\s*["']([^"']+)["']/i.exec(text);

  let fromPort: number | undefined;
  let toPort: number | undefined;
  if (fromMatch?.[1] !== undefined) fromPort = Number.parseInt(fromMatch[1], 10);
  if (toMatch?.[1] !== undefined) toPort = Number.parseInt(toMatch[1], 10);
  if (fromPort === undefined && gcpPortsMatch?.[1] !== undefined) {
    fromPort = Number.parseInt(gcpPortsMatch[1], 10);
    toPort = gcpPortsMatch[2] !== undefined ? Number.parseInt(gcpPortsMatch[2], 10) : fromPort;
  }
  if (fromPort === undefined && azurePortMatch?.[1] !== undefined) {
    if (azurePortMatch[1] === '*') {
      fromPort = 0;
      toPort = 65535;
    } else {
      fromPort = Number.parseInt(azurePortMatch[1], 10);
      toPort = azurePortMatch[2] !== undefined ? Number.parseInt(azurePortMatch[2], 10) : fromPort;
    }
  }
  const protocol = protoMatch?.[1];
  const allPorts =
    protocol === '-1' ||
    protocol?.toLowerCase() === 'all' ||
    (fromPort === 0 && (toPort === 0 || toPort === 65535));
  return {
    ...(fromPort === undefined ? {} : { fromPort }),
    ...(toPort === undefined ? {} : { toPort }),
    ...(protocol === undefined ? {} : { protocol }),
    allPorts,
  };
}

function parseTerraformChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const cleanPost = stripSlashAndHashComments(change.postImageLines, true);
  const cleanAdded = stripSlashAndHashComments(change.added, true);
  const cleanRemoved = stripSlashAndHashComments(change.removed, true);
  const addedLineSet = new Set(cleanAdded.map((l) => l.line));
  const full = lineText(cleanPost) || lineText(cleanAdded);
  const targetStem = slug(stemOf(change.path));

  const { resources, statements, lineBlockStack, lineResource } = parseTerraformBlocks(cleanPost);
  const primaryResourceName = resources[0]?.name ?? targetStem;

  // (a) Public CIDR 0.0.0.0/0 or ::/0 INGRESS ONLY (never flag egress { cidr_blocks = ["0.0.0.0/0"] })
  const isIngressCidrLine = (entry: NumberedLine): { ok: boolean; sgName: string } => {
    if (!/["'](?:0\.0\.0\.0\/0|::\/0)["']/.test(entry.text)) {
      return { ok: false, sgName: primaryResourceName };
    }
    const stack = lineBlockStack.get(entry.line) ?? [];
    if (stack.includes('egress')) {
      return { ok: false, sgName: primaryResourceName };
    }
    const res = lineResource.get(entry.line);
    if (res) {
      const resBody = lineText(res.lines);
      if (res.type.includes('egress_rule')) {
        return { ok: false, sgName: res.name };
      }
      if (
        /\btype\s*=\s*"egress"/i.test(resBody) ||
        /\bdirection\s*=\s*"(?:EGRESS|Outbound)"/i.test(resBody)
      ) {
        return { ok: false, sgName: res.name };
      }
      const isIngressBlock = stack.includes('ingress');
      const isIngressRuleRes =
        res.type.includes('ingress_rule') ||
        (res.type.includes('security_group_rule') && /\btype\s*=\s*"ingress"/i.test(resBody)) ||
        (res.type.includes('google_compute_firewall') &&
          !/\bdirection\s*=\s*"EGRESS"/i.test(resBody)) ||
        (res.type.includes('azurerm_network_security_rule') &&
          !/\bdirection\s*=\s*"Outbound"/i.test(resBody));
      return { ok: isIngressBlock || isIngressRuleRes, sgName: res.name };
    }

    // Partial hunk fallback when enclosing resource header is outside the diff context
    const hasEgressMarker =
      /\begress\s*\{|\btype\s*=\s*"egress"|\bdirection\s*=\s*"(?:EGRESS|Outbound)"/i.test(full);
    const hasIngressMarker =
      stack.includes('ingress') ||
      /\bingress\s*\{|\btype\s*=\s*"ingress"|\bgoogle_compute_firewall\b|\bazurerm_network_security_rule\b/i.test(
        full
      );
    if (hasEgressMarker && !hasIngressMarker) {
      return { ok: false, sgName: primaryResourceName };
    }
    const sgName =
      resources.find((r) => r.type.includes('security_group') || r.type.includes('firewall'))
        ?.name ?? primaryResourceName;
    return { ok: hasIngressMarker, sgName };
  };

  let matchedPublicIngress: { line: number; sgName: string } | null = null;
  for (const entry of cleanAdded) {
    const check = isIngressCidrLine(entry);
    if (check.ok) {
      matchedPublicIngress = { line: entry.line, sgName: check.sgName };
      break;
    }
  }

  if (matchedPublicIngress !== null) {
    const { line: publicCidrLine, sgName } = matchedPublicIngress;
    const src: SourceLocation = { path: change.path, line: publicCidrLine };
    const internetId = builder.ensureInternet(src);
    const svcId = `service:tf:${slug(sgName)}`;
    const portCtx = extractTerraformIngressPortContext(
      cleanPost,
      publicCidrLine,
      lineResource.get(publicCidrLine)
    );
    const primaryPort = portCtx.fromPort;
    const isNonWebPort =
      portCtx.allPorts || (primaryPort !== undefined && primaryPort !== 80 && primaryPort !== 443);
    const highRiskPortInfo =
      primaryPort !== undefined ? TF_HIGH_RISK_PORTS.get(primaryPort) : undefined;
    const portLabel = portCtx.allPorts
      ? 'all ports (protocol=-1 / 0-65535)'
      : primaryPort !== undefined
        ? `port ${primaryPort}`
        : 'unspecified port';

    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `Terraform ${sgName}`,
      attrs: {
        internetExposed: true,
        authRequired: false,
        ...(isNonWebPort && primaryPort !== undefined ? { exposedSensitivePort: primaryPort } : {}),
        ...(portCtx.allPorts ? { exposedSensitivePort: 0 } : {}),
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-ingress:${slug(sgName)}`,
      from: internetId,
      to: svcId,
      kind: 'network_allows',
      barrier: 'unauthenticated',
      attrs: {
        note: `Public CIDR ingress (0.0.0.0/0 or ::/0) on ${portLabel}`,
        ...(primaryPort !== undefined ? { port: primaryPort } : {}),
        ...(portCtx.protocol !== undefined ? { protocol: portCtx.protocol } : {}),
      },
      source: src,
    });

    // When 0.0.0.0/0 exposes a non-80/443 management, database, or all-ports boundary,
    // materialize the exposed backend target so pre-merge delta scores the full attack path!
    if (portCtx.allPorts || highRiskPortInfo !== undefined || isNonWebPort) {
      const targetKind = highRiskPortInfo?.kind ?? (portCtx.allPorts ? 'host' : 'datastore');
      const targetPortSlug = portCtx.allPorts ? 'all-ports' : `port-${primaryPort ?? 'custom'}`;
      const targetId = `${targetKind}:tf:${slug(sgName)}-${targetPortSlug}`;
      const targetLabel =
        highRiskPortInfo !== undefined
          ? `${sgName} ${highRiskPortInfo.label}`
          : portCtx.allPorts
            ? `${sgName} All Ports`
            : `${sgName} Port ${primaryPort}`;
      builder.addNode({
        id: targetId,
        kind: targetKind,
        label: targetLabel,
        attrs: {
          internetExposed: true,
          publicAccess: true,
          authRequired: false,
          sensitivity: highRiskPortInfo !== undefined || portCtx.allPorts ? 'critical' : 'high',
          ...(primaryPort !== undefined ? { exposedSensitivePort: primaryPort } : {}),
        },
        source: src,
      });
      builder.addEdge({
        id: `edge:tf-ingress-target:${slug(sgName)}:${targetPortSlug}`,
        from: svcId,
        to: targetId,
        kind: targetKind === 'host' ? 'can_exec' : 'network_allows',
        barrier: 'unauthenticated',
        attrs: {
          note: `Non-HTTP/HTTPS public ingress on ${portLabel}`,
          ...(primaryPort !== undefined ? { port: primaryPort } : {}),
          ...(portCtx.protocol !== undefined ? { protocol: portCtx.protocol } : {}),
        },
        source: src,
      });
    }

    builder.record(
      'terraform',
      change.path,
      publicCidrLine,
      `Public ingress CIDR added for ${sgName} (${portLabel})`
    );
  } else {
    const removedCidrLine = findFirstMatchLine(cleanRemoved, /["'](?:0\.0\.0\.0\/0|::\/0)["']/);
    const removedStack =
      removedCidrLine !== null ? (lineBlockStack.get(removedCidrLine) ?? []) : [];
    const removedInEgressOnly =
      removedStack.includes('egress') ||
      (/\begress\s*\{/.test(full) && !/\bingress\s*\{/.test(full));
    if (removedCidrLine !== null && !removedInEgressOnly) {
      const sgName =
        resources.find((r) => r.type.includes('security_group') || r.type.includes('firewall'))
          ?.name ?? primaryResourceName;
      builder.removeEdge({
        id: `edge:tf-ingress:${slug(sgName)}`,
        from: 'entrypoint:internet',
        to: `service:tf:${slug(sgName)}`,
        kind: 'network_allows',
      });
      builder.updateNode({
        id: `service:tf:${slug(sgName)}`,
        attrs: { internetExposed: false },
        source: { path: change.path, line: removedCidrLine },
      });
      builder.record(
        'terraform',
        change.path,
        removedCidrLine,
        `Removed public ingress CIDR on ${sgName}`
      );
    }
  }

  // (b) Public S3 / GCS / Azure storage bucket
  const publicBucketLine = findFirstMatchLine(
    cleanAdded,
    /acl\s*=\s*"public-read(?:-write)?"|block_public_acls\s*=\s*false|block_public_policy\s*=\s*false|restrict_public_buckets\s*=\s*false|allUsers|allAuthenticatedUsers|allow_nested_items_to_be_public\s*=\s*true|container_access_type\s*=\s*"(?:blob|container)"/i
  );
  if (publicBucketLine !== null) {
    const src: SourceLocation = { path: change.path, line: publicBucketLine };
    const internetId = builder.ensureInternet(src);
    const enclosing = lineResource.get(publicBucketLine);
    const bucketBody = enclosing ? lineText(enclosing.lines) : full;
    const bucketRes =
      enclosing?.name ??
      resources.find((r) => r.type.includes('bucket'))?.name ??
      primaryResourceName;
    const bucketMatch = /bucket\s*=\s*"([a-zA-Z0-9._-]+)"/.exec(bucketBody);
    const bucketName = bucketMatch?.[1] ?? bucketRes;
    const sensitivity = inferSensitivity(bucketName, 'high');
    const bucketId = `bucket:${slug(bucketName)}`;
    builder.addNode({
      id: bucketId,
      kind: 'bucket',
      label: `Bucket ${bucketName}`,
      attrs: {
        publicAccess: true,
        internetExposed: true,
        authRequired: false,
        sensitivity,
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-public-bucket:${slug(bucketName)}`,
      from: internetId,
      to: bucketId,
      kind: 'reads_data',
      barrier: 'unauthenticated',
      attrs: { note: 'Public bucket ACL or disabled public access block' },
      source: src,
    });
    builder.record(
      'terraform',
      change.path,
      publicBucketLine,
      `Public storage access enabled on bucket ${bucketName}`
    );
  } else if (
    findFirstMatchLine(
      cleanAdded,
      /block_public_acls\s*=\s*true|block_public_policy\s*=\s*true|restrict_public_buckets\s*=\s*true/i
    ) !== null &&
    findFirstMatchLine(
      cleanRemoved,
      /block_public_acls\s*=\s*false|block_public_policy\s*=\s*false|acl\s*=\s*"public-read/i
    ) !== null
  ) {
    const line = findFirstLine(cleanAdded, 'block_public');
    const enclosing = lineResource.get(line);
    const bucketBody = enclosing ? lineText(enclosing.lines) : full;
    const bucketMatch = /bucket\s*=\s*"([a-zA-Z0-9._-]+)"/.exec(bucketBody);
    const bucketName =
      bucketMatch?.[1] ??
      enclosing?.name ??
      resources.find((r) => r.type.includes('bucket'))?.name ??
      primaryResourceName;
    const bucketId = `bucket:${slug(bucketName)}`;
    builder.updateNode({
      id: bucketId,
      attrs: { publicAccess: false, internetExposed: false },
      source: { path: change.path, line },
    });
    builder.removeEdge({
      id: `edge:tf-public-bucket:${slug(bucketName)}`,
      from: 'entrypoint:internet',
      to: bucketId,
      kind: 'reads_data',
    });
    builder.record('terraform', change.path, line, `Hardened public access block on ${bucketName}`);
  }

  // (c) Public RDS / database instance
  const publicDbLine = findFirstMatchLine(cleanAdded, /publicly_accessible\s*=\s*true/i);
  if (publicDbLine !== null) {
    const src: SourceLocation = { path: change.path, line: publicDbLine };
    const internetId = builder.ensureInternet(src);
    const enclosing = lineResource.get(publicDbLine);
    const dbBody = enclosing ? lineText(enclosing.lines) : full;
    const dbRes =
      enclosing?.name ??
      resources.find((r) => r.type.includes('db_') || r.type.includes('rds'))?.name ??
      primaryResourceName;
    const unencrypted = /storage_encrypted\s*=\s*false/i.test(dbBody);
    const dbId = `datastore:${slug(dbRes)}`;
    builder.addNode({
      id: dbId,
      kind: 'datastore',
      label: `Datastore ${dbRes}`,
      attrs: {
        internetExposed: true,
        publicAccess: true,
        sensitivity: inferSensitivity(dbRes, 'critical'),
        ...(unencrypted ? { encryptionAtRest: false } : {}),
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:tf-public-db:${slug(dbRes)}`,
      from: internetId,
      to: dbId,
      kind: 'network_allows',
      barrier: 'unauthenticated',
      attrs: { note: 'publicly_accessible = true on database resource' },
      source: src,
    });
    builder.record(
      'terraform',
      change.path,
      publicDbLine,
      `Public database accessibility enabled on ${dbRes}`
    );
  }

  // (d) Terraform IAM wildcard policy / AdministratorAccess / Principal "*"
  // Parse per-statement so `effect = "Deny"` / `"Effect": "Deny"` (e.g. AWS enforce-TLS
  // policies with `identifiers = ["*"]`) never trigger wildcard trust/action FPs.
  let hasWildcardPrincipal = false;
  let hasWildcardAction = false;
  let hasWildcardResource = false;
  let iamLine: number | null = null;
  let iamRoleRes: string | null = null;

  const adminPolicyLine = findFirstMatchLine(cleanAdded, /AdministratorAccess/);
  if (adminPolicyLine !== null) {
    hasWildcardAction = true;
    iamLine = adminPolicyLine;
    iamRoleRes =
      lineResource.get(adminPolicyLine)?.name ??
      resources.find((r) => r.type.includes('iam'))?.name ??
      primaryResourceName;
  }

  // Check HCL `statement { ... }` blocks (e.g. `data "aws_iam_policy_document"`)
  const hclStmtLineSet = new Set<number>();
  for (const stmt of statements) {
    for (const l of stmt.lines) hclStmtLineSet.add(l.line);
    const stmtText = lineText(stmt.lines);
    if (/\beffect\s*=\s*"deny"/i.test(stmtText)) continue;
    const stmtAdded = stmt.lines.filter((l) => addedLineSet.has(l.line));
    if (stmtAdded.length === 0) continue;
    const stmtAddedText = lineText(stmtAdded);
    const stmtWp =
      /identifiers\s*=\s*\[\s*"\*"\s*\]/.test(stmtText) &&
      (/identifiers\s*=\s*\[\s*"\*"\s*\]/.test(stmtAddedText) ||
        /\bstatement\s*\{/.test(stmtAddedText) ||
        /\beffect\s*=\s*"allow"/i.test(stmtAddedText));
    const stmtWa =
      /actions\s*=\s*\[\s*"\*"\s*\]/.test(stmtText) &&
      (/actions\s*=\s*\[\s*"\*"\s*\]/.test(stmtAddedText) ||
        /\bstatement\s*\{/.test(stmtAddedText) ||
        /\beffect\s*=\s*"allow"/i.test(stmtAddedText));
    const stmtWr = /resources\s*=\s*\[\s*"\*"\s*\]/.test(stmtText);
    if (stmtWp || stmtWa) {
      if (stmtWp) hasWildcardPrincipal = true;
      if (stmtWa) hasWildcardAction = true;
      if (stmtWr) hasWildcardResource = true;
      const hitLine =
        findFirstMatchLine(
          stmtAdded,
          /identifiers\s*=\s*\[\s*"\*"\s*\]|actions\s*=\s*\[\s*"\*"\s*\]/
        ) ??
        stmtAdded[0]?.line ??
        stmt.startLine;
      if (iamLine === null) iamLine = hitLine;
      if (iamRoleRes === null) {
        iamRoleRes =
          lineResource.get(stmt.startLine)?.name ??
          resources.find((r) => r.type.includes('iam'))?.name ??
          primaryResourceName;
      }
    }
  }

  // Check inline JSON / HCL `jsonencode` IAM statements inside Terraform
  const jsonStmts = extractJsonStatements(cleanPost);
  const jsonStmtLineSet = new Set<number>();
  for (const stmt of jsonStmts) {
    for (let ln = stmt.startLine; ln <= stmt.endLine; ln += 1) jsonStmtLineSet.add(ln);
    if (/(?:"Effect"|\bEffect)\s*[:=]\s*"Deny"/i.test(stmt.text)) continue;
    if (!/(?:"Effect"|\bEffect)\s*[:=]\s*"Allow"/i.test(stmt.text)) continue;
    const stmtAdded = cleanAdded.filter((l) => l.line >= stmt.startLine && l.line <= stmt.endLine);
    if (stmtAdded.length === 0) continue;
    const stmtWp =
      /(?:"Principal"|\bPrincipal)\s*[:=]\s*(?:"\*"|\{\s*(?:"AWS"|\bAWS)\s*[:=]\s*"\*")|(?:"AWS"|\bAWS)\s*[:=]\s*"\*"/i.test(
        stmt.text
      );
    const stmtWa = /(?:"Action"|\bAction)\s*[:=]\s*(?:"\*"|\[\s*"\*")/i.test(stmt.text);
    const stmtWr = /(?:"Resource"|\bResource)\s*[:=]\s*(?:"\*"|\[\s*"\*")/i.test(stmt.text);
    if (stmtWp || stmtWa) {
      if (stmtWp) hasWildcardPrincipal = true;
      if (stmtWa) hasWildcardAction = true;
      if (stmtWr) hasWildcardResource = true;
      const hitLine =
        findFirstMatchLine(
          stmtAdded,
          /(?:"Action"|\bAction)\s*[:=]\s*(?:"\*"|\[\s*"\*")|(?:"Principal"|\bPrincipal)\s*[:=]\s*(?:"\*"|\{\s*(?:"AWS"|\bAWS)\s*[:=]\s*"\*")|(?:"AWS"|\bAWS)\s*[:=]\s*"\*"/i
        ) ??
        stmtAdded[0]?.line ??
        stmt.startLine;
      if (iamLine === null) iamLine = hitLine;
      if (iamRoleRes === null) {
        iamRoleRes =
          lineResource.get(stmt.startLine)?.name ??
          resources.find((r) => r.type.includes('iam'))?.name ??
          primaryResourceName;
      }
    }
  }

  // Fallback for partial diff hunks outside structured statement blocks (still respecting Deny)
  const unblockedAdded = cleanAdded.filter(
    (l) => !hclStmtLineSet.has(l.line) && !jsonStmtLineSet.has(l.line)
  );
  if (unblockedAdded.length > 0 && statements.length === 0 && jsonStmts.length === 0) {
    const fileHasDenyWithoutAllow =
      (/\beffect\s*=\s*"deny"/i.test(full) || /"Effect"\s*:\s*"Deny"/i.test(full)) &&
      !/\beffect\s*=\s*"allow"/i.test(full) &&
      !/"Effect"\s*:\s*"Allow"/i.test(full);
    if (!fileHasDenyWithoutAllow) {
      const fallbackText = lineText(unblockedAdded);
      const fallbackLine = findFirstMatchLine(
        unblockedAdded,
        /"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]|identifiers\s*=\s*\[\s*"\*"\s*\]|"Principal"\s*:\s*"\*"/i
      );
      if (fallbackLine !== null) {
        if (
          /identifiers\s*=\s*\[\s*"\*"\s*\]|"Principal"\s*:\s*"\*"|"AWS"\s*:\s*"\*"/i.test(
            fallbackText
          )
        ) {
          hasWildcardPrincipal = true;
        }
        if (/"Action"\s*:\s*"\*"|actions\s*=\s*\[\s*"\*"\s*\]/i.test(fallbackText)) {
          hasWildcardAction = true;
        }
        if (iamLine === null) iamLine = fallbackLine;
        if (iamRoleRes === null) {
          iamRoleRes =
            lineResource.get(fallbackLine)?.name ??
            resources.find((r) => r.type.includes('iam'))?.name ??
            primaryResourceName;
        }
      }
    }
  }

  if (iamLine !== null && (hasWildcardPrincipal || hasWildcardAction)) {
    const src: SourceLocation = { path: change.path, line: iamLine };
    const roleRes =
      iamRoleRes ?? resources.find((r) => r.type.includes('iam'))?.name ?? primaryResourceName;
    const roleId = `role:tf:${slug(roleRes)}`;

    builder.addNode({
      id: roleId,
      kind: 'role',
      label: `IAM ${roleRes}`,
      attrs: {
        privilegeLevel:
          hasWildcardAction && hasWildcardResource
            ? 'root'
            : hasWildcardAction
              ? 'admin'
              : 'elevated',
        wildcardActions: hasWildcardAction,
        wildcardResource: hasWildcardResource,
        wildcardPrincipal: hasWildcardPrincipal,
        mfaRequired: /MultiFactorAuthPresent/i.test(full),
      },
      source: src,
    });

    if (hasWildcardPrincipal) {
      const internetId = builder.ensureInternet(src);
      builder.addEdge({
        id: `edge:tf-wildcard-trust:${slug(roleRes)}`,
        from: internetId,
        to: roleId,
        kind: 'cross_account_trust',
        barrier: 'unauthenticated',
        attrs: { wildcardPrincipal: true, principal: '*' },
        source: src,
      });
    }

    if (hasWildcardAction) {
      const secretId = `secret:tf:${slug(roleRes)}-account-secrets`;
      builder.addNode({
        id: secretId,
        kind: 'secret',
        label: `${roleRes} account secrets`,
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:tf-admin-secrets:${slug(roleRes)}`,
        from: roleId,
        to: secretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        attrs: { actions: ['*'] },
        source: src,
      });
    }

    builder.record(
      'terraform',
      change.path,
      iamLine,
      `Privileged or wildcard IAM grant added for ${roleRes}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 2. Kubernetes Manifest Parser                                              */
/* -------------------------------------------------------------------------- */
interface YamlDocSlice {
  lines: NumberedLine[];
  startLine: number;
  endLine: number;
}

function splitYamlDocuments(lines: readonly NumberedLine[]): YamlDocSlice[] {
  const docs: YamlDocSlice[] = [];
  let current: NumberedLine[] = [];
  const flush = (): void => {
    if (current.length === 0) return;
    docs.push({
      lines: current,
      startLine: current[0]?.line ?? 1,
      endLine: current[current.length - 1]?.line ?? 1,
    });
    current = [];
  };
  for (const entry of lines) {
    if (/^\s*---\s*$/.test(entry.text)) {
      flush();
      continue;
    }
    current.push(entry);
  }
  flush();
  return docs.length > 0 ? docs : [{ lines: [...lines], startLine: 1, endLine: 1 }];
}

function extractK8sMetadataName(docText: string, fallback: string): string {
  const metaMatch = /\bmetadata:\s*\n([\s\S]{0,400})/.exec(docText);
  if (metaMatch && metaMatch[1]) {
    const nameMatch = /^\s+name:\s*["']?([a-zA-Z0-9._-]+)["']?/m.exec(metaMatch[1]);
    if (nameMatch?.[1]) return nameMatch[1];
  }
  const fallbackMatch = /^\s*name:\s*["']?([a-zA-Z0-9._-]+)["']?/m.exec(docText);
  return fallbackMatch?.[1] ?? fallback;
}

function parseKubernetesChange(change: ParsedFileChange, builder: PatchBuilder): void {
  const cleanPost = stripHashComments(change.postImageLines);
  const cleanAdded = stripHashComments(change.added);
  const cleanRemoved = stripHashComments(change.removed);

  // (0) Removed or weakened Kubernetes NetworkPolicy (removes lateral/ingress network segmentation!)
  const removedTextAll = lineText(cleanRemoved);
  const addedTextAll = lineText(cleanAdded);
  const postTextAll = lineText(cleanPost);
  const deletedNetworkPolicy =
    /\bkind:\s*NetworkPolicy\b/.test(removedTextAll) &&
    !/\bkind:\s*NetworkPolicy\b/.test(postTextAll);
  const weakenedNetworkPolicy =
    /\bkind:\s*NetworkPolicy\b/.test(postTextAll) &&
    (/(?:ingress|egress):\s*\[\s*\{\s*\}\s*\]|^\s*-\s*\{\s*\}\s*$/m.test(addedTextAll) ||
      /\bcidr:\s*["']?(?:0\.0\.0\.0\/0|::\/0)["']?/.test(addedTextAll));

  if (deletedNetworkPolicy || weakenedNetworkPolicy) {
    const refLines = deletedNetworkPolicy ? cleanRemoved : cleanAdded;
    const npLine =
      findFirstMatchLine(
        refLines,
        /\bkind:\s*NetworkPolicy\b|(?:ingress|egress):\s*\[\s*\{\s*\}\s*\]|0\.0\.0\.0\/0|::\/0/
      ) ??
      refLines[0]?.line ??
      1;
    const refText = deletedNetworkPolicy ? removedTextAll : postTextAll;
    const npName = extractK8sMetadataName(refText, stemOf(change.path));
    const npSlug = slug(npName);
    const appLabelMatch = /\b(?:app|app\.kubernetes\.io\/name):\s*["']?([a-zA-Z0-9._-]+)["']?/.exec(
      refText
    );
    const targetSvcName = appLabelMatch?.[1] ?? npName;
    const targetSlug = slug(targetSvcName);
    const src: SourceLocation = { path: change.path, line: npLine };
    const internetId = builder.ensureInternet(src);
    const svcId = `service:k8s:${targetSlug}`;
    const clusterSecretId = `secret:k8s:${targetSlug}-pod-lateral`;

    builder.addNode({
      id: svcId,
      kind: 'service',
      label: `K8s workload ${targetSvcName}`,
      attrs: {
        internetExposed: true,
        authRequired: false,
        egressRestricted: false,
        networkPolicyRemoved: true,
      },
      source: src,
    });
    builder.addNode({
      id: clusterSecretId,
      kind: 'secret',
      label: `Unsegmented pod data (${targetSvcName})`,
      attrs: { sensitivity: inferSensitivity(targetSvcName, 'high') },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-netpol-removed:${npSlug}`,
      from: internetId,
      to: svcId,
      kind: 'network_allows',
      barrier: 'unauthenticated',
      attrs: {
        note: deletedNetworkPolicy
          ? `Kubernetes NetworkPolicy '${npName}' deleted`
          : `Kubernetes NetworkPolicy '${npName}' weakened to allow-all`,
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:k8s-netpol-lateral:${npSlug}`,
      from: svcId,
      to: clusterSecretId,
      kind: 'reads_secret',
      barrier: 'unauthenticated',
      source: src,
    });
    builder.record(
      'kubernetes',
      change.path,
      npLine,
      deletedNetworkPolicy
        ? `Kubernetes NetworkPolicy '${npName}' removed for ${targetSvcName}`
        : `Kubernetes NetworkPolicy '${npName}' weakened to allow-all for ${targetSvcName}`
    );
  }

  if (change.status === 'deleted') return;

  const docs = splitYamlDocuments(cleanPost.length > 0 ? cleanPost : cleanAdded);

  for (const doc of docs) {
    const docText = lineText(doc.lines);
    const docAdded =
      docs.length === 1
        ? cleanAdded
        : cleanAdded.filter((l) => l.line >= doc.startLine && l.line <= doc.endLine);
    const docRemoved =
      docs.length === 1
        ? cleanRemoved
        : cleanRemoved.filter((l) => l.line >= doc.startLine && l.line <= doc.endLine);
    if (docAdded.length === 0 && docRemoved.length === 0) continue;

    const addedText = lineText(docAdded);
    const removedText = lineText(docRemoved);
    const resourceName = extractK8sMetadataName(docText, stemOf(change.path));
    const resourceSlug = slug(resourceName);

    // (a) ClusterRoleBinding / RoleBinding to cluster-admin or ClusterRole/Role with wildcard rules
    // Must use AND (`&&`) so benign least-privilege RoleBindings are never flagged as cluster-admin.
    const isRoleBinding = /\bkind:\s*(?:ClusterRoleBinding|RoleBinding)\b/.test(docText);
    const isRbacRole = /\bkind:\s*(?:ClusterRole|Role)\b/.test(docText);
    const docBindsAdmin =
      /\broleRef:[\s\S]{0,200}?\bname:\s*["']?(?:cluster-admin|system:masters)["']?/.test(
        docText
      ) || /\bname:\s*["']?cluster-admin["']?/.test(docText);
    const docHasWildcardRule =
      /(?:verbs|resources):\s*(?:\[\s*["']\*["']\s*\]|\r?\n\s*-\s*["']\*["'])/.test(docText);
    const docHasUnauthSubject = /\b(?:system:unauthenticated|system:anonymous)\b/.test(docText);

    const adminRefAddedLine = findFirstMatchLine(
      docAdded,
      /\bname:\s*["']?(?:cluster-admin|system:masters)["']?|\b(?:system:unauthenticated|system:anonymous)\b/
    );
    const wildcardRuleAddedLine = findFirstMatchLine(
      docAdded,
      /(?:verbs|resources):\s*\[\s*["']\*["']\s*\]|^\s*-\s*["']\*["']\s*$/
    );
    const rbacKindAddedLine = findFirstMatchLine(
      docAdded,
      /\bkind:\s*(?:ClusterRoleBinding|RoleBinding|ClusterRole|Role)\b/
    );

    const triggersPrivilegedBinding =
      isRoleBinding &&
      (docBindsAdmin || docHasUnauthSubject) &&
      (adminRefAddedLine !== null || rbacKindAddedLine !== null);
    const triggersWildcardRole =
      isRbacRole &&
      docHasWildcardRule &&
      (wildcardRuleAddedLine !== null || rbacKindAddedLine !== null);

    if (triggersPrivilegedBinding || triggersWildcardRole) {
      const line =
        adminRefAddedLine ??
        wildcardRuleAddedLine ??
        rbacKindAddedLine ??
        findFirstLine(docAdded, 'Role');
      const src: SourceLocation = { path: change.path, line };
      const isUnauthSubject = docHasUnauthSubject;
      const subjectMatch = /kind:\s*ServiceAccount[\s\S]{0,120}?name:\s*([a-zA-Z0-9._-]+)/.exec(
        docText
      );
      const subjectName =
        subjectMatch?.[1] ?? (isUnauthSubject ? 'system-unauthenticated' : resourceName);
      const identityId = isUnauthSubject
        ? builder.ensureInternet(src)
        : `identity:k8s:${slug(subjectName)}`;
      if (!isUnauthSubject) {
        builder.addNode({
          id: identityId,
          kind: 'identity',
          label: `K8s SA ${subjectName}`,
          attrs: { privilegeLevel: 'elevated' },
          source: src,
        });
      }
      const roleId = `role:k8s:${resourceSlug}-cluster-admin`;
      const secretId = 'secret:k8s:cluster-secrets';
      builder.addNode({
        id: roleId,
        kind: 'role',
        label: `K8s cluster-admin (${resourceName})`,
        attrs: {
          privilegeLevel: 'cluster_admin',
          clusterAdmin: true,
          wildcardActions: true,
        },
        source: src,
      });
      builder.addNode({
        id: secretId,
        kind: 'secret',
        label: 'Cluster Secrets',
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-crb:${resourceSlug}`,
        from: identityId,
        to: roleId,
        kind: 'assumes_role',
        barrier: isUnauthSubject ? 'unauthenticated' : 'authenticated',
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-admin-secrets:${resourceSlug}`,
        from: roleId,
        to: secretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.record(
        'kubernetes',
        change.path,
        line,
        `Privileged Kubernetes RBAC binding added for ${resourceName}`
      );
    }

    // (b) Ingress or LoadBalancer/NodePort Service
    // Require exposure-relevant additions (or auth-annotation removal) so benign edits to an
    // existing Ingress (labels, comments, annotations) do not falsely fire.
    const isIngress = /\bkind:\s*Ingress\b/.test(docText);
    const lbLine = findFirstMatchLine(docAdded, /\btype:\s*["']?(?:LoadBalancer|NodePort)["']?/);
    const ingressExposureAddedLine = isIngress
      ? (findFirstMatchLine(
          docAdded,
          /\bkind:\s*Ingress\b|^\s*-?\s*(?:path|host|serviceName):\s|^\s*(?:backend|service):\s*$/
        ) ??
        (findFirstMatchLine(docRemoved, /auth-url|auth-signin|auth-tls-secret|oauth2/i) !== null &&
        findFirstMatchLine(docAdded, /auth-url|auth-signin|auth-tls-secret|oauth2/i) === null
          ? findFirstLine(docRemoved, 'auth')
          : null))
      : null;

    if (ingressExposureAddedLine !== null || lbLine !== null) {
      const line = lbLine ?? ingressExposureAddedLine ?? 1;
      const src: SourceLocation = { path: change.path, line };
      const internetId = builder.ensureInternet(src);
      const hasAuthAnnotation = /auth-url|auth-signin|auth-tls-secret|oauth2/i.test(docText);
      const routePathMatch = /^\s*-?\s*path:\s*["']?(\/[^\s"']*)["']?/m.exec(docText);
      const routePath = routePathMatch?.[1] ?? `/${resourceName}`;
      const routeId = `route:k8s:${resourceSlug}`;
      const svcMatch = /service:\s*\n\s*name:\s*([a-zA-Z0-9._-]+)/.exec(docText);
      const targetSvcName = svcMatch?.[1] ?? resourceName;
      const svcId = `service:k8s:${slug(targetSvcName)}`;

      builder.addNode({
        id: routeId,
        kind: 'route',
        label: `Ingress ${routePath}`,
        attrs: {
          internetExposed: true,
          authRequired: hasAuthAnnotation,
        },
        source: src,
      });
      builder.addNode({
        id: svcId,
        kind: 'service',
        label: `Service ${targetSvcName}`,
        attrs: { internetExposed: true, authRequired: hasAuthAnnotation },
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-expose:${resourceSlug}`,
        from: internetId,
        to: routeId,
        kind: 'exposes',
        barrier: hasAuthAnnotation ? 'authenticated' : 'unauthenticated',
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-route:${resourceSlug}`,
        from: routeId,
        to: svcId,
        kind: 'routes_to',
        barrier: hasAuthAnnotation ? 'authenticated' : 'unauthenticated',
        source: src,
      });
      builder.record(
        'kubernetes',
        change.path,
        line,
        `Public Kubernetes ${isIngress ? 'Ingress' : 'LoadBalancer/NodePort'} exposed for ${targetSvcName}`
      );
    }

    // (c) Container escape posture: privileged: true, hostNetwork: true, hostPID: true, docker.sock mount
    const escapeLine = findFirstMatchLine(
      docAdded,
      /\b(?:privileged|hostNetwork|hostPID|hostIPC):\s*true\b|\/var\/run\/docker\.sock/
    );
    if (escapeLine !== null) {
      const src: SourceLocation = { path: change.path, line: escapeLine };
      const isPriv = /\bprivileged:\s*true\b/.test(addedText);
      const isHostNet = /\bhostNetwork:\s*true\b/.test(addedText);
      const isHostPid = /\bhostPID:\s*true\b/.test(addedText);
      const hasDockerSock = addedText.includes('/var/run/docker.sock');

      const workloadId = `service:k8s:${resourceSlug}`;
      const hostId = `host:k8s-node:${resourceSlug}`;
      const hostSecretId = `secret:k8s-host:${resourceSlug}-node-creds`;

      builder.addNode({
        id: workloadId,
        kind: 'service',
        label: `K8s workload ${resourceName}`,
        attrs: {
          privileged: isPriv,
          hostNetwork: isHostNet,
          hostPid: isHostPid,
          dockerSocketMounted: hasDockerSock,
        },
        source: src,
      });
      builder.addNode({
        id: hostId,
        kind: 'host',
        label: `Kubernetes Node (${resourceName})`,
        attrs: { privilegeLevel: 'root' },
        source: src,
      });
      builder.addNode({
        id: hostSecretId,
        kind: 'secret',
        label: 'Kubelet & Host Credentials',
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-escape:${resourceSlug}`,
        from: workloadId,
        to: hostId,
        kind: 'can_exec',
        barrier: 'unauthenticated',
        attrs: { note: 'Privileged/hostNetwork container escape vector' },
        source: src,
      });
      builder.addEdge({
        id: `edge:k8s-host-secret:${resourceSlug}`,
        from: hostId,
        to: hostSecretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.record(
        'kubernetes',
        change.path,
        escapeLine,
        `Privileged/host-level container escape posture added on ${resourceName}`
      );
    } else if (
      /\b(?:privileged|hostNetwork|hostPID):\s*true\b/.test(removedText) &&
      /\b(?:privileged|hostNetwork|hostPID):\s*false\b/.test(addedText)
    ) {
      const line = findFirstLine(docAdded, 'false');
      const workloadId = `service:k8s:${resourceSlug}`;
      builder.updateNode({
        id: workloadId,
        attrs: { privileged: false, hostNetwork: false, hostPid: false },
        source: { path: change.path, line },
      });
      builder.removeEdge({
        id: `edge:k8s-escape:${resourceSlug}`,
        from: workloadId,
        to: `host:k8s-node:${resourceSlug}`,
        kind: 'can_exec',
      });
      builder.record(
        'kubernetes',
        change.path,
        line,
        `Hardened container privilege settings on ${resourceName}`
      );
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 3. Docker Compose Parser                                                   */
/* -------------------------------------------------------------------------- */
function mapComposeServicesByLine(lines: readonly NumberedLine[]): {
  serviceByLine: Map<number, string | null>;
  sawServicesHeader: boolean;
} {
  const serviceByLine = new Map<number, string | null>();
  let sawServicesHeader = false;
  let inServices = false;
  let servicesIndent = 0;
  let serviceKeyIndent: number | null = null;
  let currentService: string | null = null;

  for (const entry of lines) {
    const clean = entry.text;
    if (clean.trim().length === 0) {
      serviceByLine.set(entry.line, currentService);
      continue;
    }
    const indentMatch = /^(\s*)/.exec(clean);
    const indent = indentMatch?.[1]?.length ?? 0;

    if (/^\s*services:\s*$/.test(clean)) {
      sawServicesHeader = true;
      inServices = true;
      servicesIndent = indent;
      serviceKeyIndent = null;
      currentService = null;
      serviceByLine.set(entry.line, null);
      continue;
    }

    if (inServices && indent <= servicesIndent) {
      // Entered another top-level section such as `volumes:`, `networks:`, or top-level `secrets:`
      inServices = false;
      currentService = null;
      serviceByLine.set(entry.line, null);
      continue;
    }

    if (inServices) {
      const keyMatch = /^(\s*)([a-zA-Z0-9._-]+):\s*$/.exec(clean);
      if (keyMatch && keyMatch[2]) {
        if (serviceKeyIndent === null && indent > servicesIndent) {
          serviceKeyIndent = indent;
        }
        if (serviceKeyIndent !== null && indent === serviceKeyIndent) {
          currentService = keyMatch[2];
        }
      }
      serviceByLine.set(entry.line, currentService);
    } else {
      serviceByLine.set(entry.line, null);
    }
  }

  return { serviceByLine, sawServicesHeader };
}

function parseDockerComposeChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const cleanPost = stripHashComments(change.postImageLines);
  const cleanAdded = stripHashComments(change.added);
  const fallbackSlug = slug(stemOf(change.path));
  const { serviceByLine, sawServicesHeader } = mapComposeServicesByLine(
    cleanPost.length > 0 ? cleanPost : cleanAdded
  );

  const linesByService = new Map<string, NumberedLine[]>();
  for (const entry of cleanAdded) {
    if (entry.text.trim().length === 0) continue;
    let svcName: string | null;
    if (sawServicesHeader) {
      svcName = serviceByLine.get(entry.line) ?? null;
      if (svcName === null) continue; // Outside `services:` (e.g. top-level `secrets:` / `volumes:`)
    } else {
      svcName = serviceByLine.get(entry.line) ?? fallbackSlug;
    }
    const list = linesByService.get(svcName);
    if (list) list.push(entry);
    else linesByService.set(svcName, [entry]);
  }

  for (const [serviceName, svcAdded] of [...linesByService.entries()].sort((a, b) =>
    a[0].localeCompare(b[0])
  )) {
    const serviceSlug = slug(serviceName);
    const svcId = `service:compose:${serviceSlug}`;
    const addedText = lineText(svcAdded);

    // Detect 0.0.0.0:port:port or bare "8080:8080" public port bindings (excluding 127.0.0.1:/localhost:)
    let exposedPortLine: number | null = null;
    for (const entry of svcAdded) {
      const trimmed = entry.text.trim();
      if (trimmed.length === 0) continue;
      if (
        /0\.0\.0\.0:\d+:\d+/.test(trimmed) ||
        (/^-\s*["']?\d{2,5}:\d{2,5}["']?/.test(trimmed) &&
          !trimmed.includes('127.0.0.1') &&
          !trimmed.includes('localhost'))
      ) {
        exposedPortLine = entry.line;
        break;
      }
    }

    if (exposedPortLine !== null) {
      const src: SourceLocation = { path: change.path, line: exposedPortLine };
      const internetId = builder.ensureInternet(src);
      builder.addNode({
        id: svcId,
        kind: 'service',
        label: `Compose service (${serviceSlug})`,
        attrs: { internetExposed: true, authRequired: false },
        source: src,
      });
      builder.addEdge({
        id: `edge:compose-port:${serviceSlug}`,
        from: internetId,
        to: svcId,
        kind: 'exposes',
        barrier: 'unauthenticated',
        attrs: { note: 'Public host port binding in Docker Compose' },
        source: src,
      });
      builder.record(
        'docker-compose',
        change.path,
        exposedPortLine,
        `Public port binding exposed on ${serviceSlug}`
      );
    }

    // Detect privileged: true, network_mode: host, docker.sock mount
    const privLine = findFirstMatchLine(
      svcAdded,
      /\bprivileged:\s*true\b|\bnetwork_mode:\s*["']?host["']?\b|\/var\/run\/docker\.sock/
    );
    if (privLine !== null) {
      const src: SourceLocation = { path: change.path, line: privLine };
      const hostId = `host:docker:${serviceSlug}`;
      const secretId = `secret:docker-host:${serviceSlug}-creds`;
      builder.addNode({
        id: svcId,
        kind: 'service',
        label: `Compose service (${serviceSlug})`,
        attrs: {
          privileged: /\bprivileged:\s*true\b/.test(addedText),
          hostNetwork: /\bnetwork_mode:\s*["']?host["']?\b/.test(addedText),
          dockerSocketMounted: addedText.includes('/var/run/docker.sock'),
        },
        source: src,
      });
      builder.addNode({
        id: hostId,
        kind: 'host',
        label: `Docker Host (${serviceSlug})`,
        attrs: { privilegeLevel: 'root' },
        source: src,
      });
      builder.addNode({
        id: secretId,
        kind: 'secret',
        label: 'Host Docker Daemon & Secrets',
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:compose-escape:${serviceSlug}`,
        from: svcId,
        to: hostId,
        kind: 'can_exec',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.addEdge({
        id: `edge:compose-host-secret:${serviceSlug}`,
        from: hostId,
        to: secretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.record(
        'docker-compose',
        change.path,
        privLine,
        `Privileged or host-socket Docker Compose configuration on ${serviceSlug}`
      );
    }

    // Detect genuine mounted secrets or sensitive credential env vars (excluding public/benign vars)
    let secretMountLine: number | null = null;
    for (const entry of svcAdded) {
      if (COMPOSE_BENIGN_VAR_RE.test(entry.text)) continue;
      if (COMPOSE_REAL_SECRET_RE.test(entry.text)) {
        secretMountLine = entry.line;
        break;
      }
    }
    if (secretMountLine !== null) {
      const src: SourceLocation = { path: change.path, line: secretMountLine };
      const secretId = `secret:compose:${serviceSlug}-mounted`;
      builder.addNode({
        id: svcId,
        kind: 'service',
        label: `Compose service (${serviceSlug})`,
        attrs: {},
        source: src,
      });
      builder.addNode({
        id: secretId,
        kind: 'secret',
        label: `Mounted Secret (${serviceSlug})`,
        attrs: { sensitivity: 'critical' },
        source: src,
      });
      builder.addEdge({
        id: `edge:compose-secret:${serviceSlug}`,
        from: svcId,
        to: secretId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: src,
      });
      builder.record(
        'docker-compose',
        change.path,
        secretMountLine,
        `Secret mount detected on ${serviceSlug}`
      );
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 4. GitHub Actions Workflow Parser                                          */
/* -------------------------------------------------------------------------- */
function findUntrustedGhaTrigger(
  lines: readonly NumberedLine[]
): { trigger: string; line: number } | null {
  for (const entry of lines) {
    const text = entry.text;
    const mapMatch = /^\s*(pull_request_target|workflow_run|issue_comment)\s*:/.exec(text);
    if (mapMatch?.[1]) return { trigger: mapMatch[1], line: entry.line };
    const inlineListMatch =
      /^\s*on\s*:\s*\[[^\]]*\b(pull_request_target|workflow_run|issue_comment)\b[^\]]*\]/.exec(
        text
      );
    if (inlineListMatch?.[1]) return { trigger: inlineListMatch[1], line: entry.line };
    const scalarMatch =
      /^\s*on\s*:\s*["']?(pull_request_target|workflow_run|issue_comment)["']?\s*$/.exec(text);
    if (scalarMatch?.[1]) return { trigger: scalarMatch[1], line: entry.line };
    const seqMatch = /^\s*-\s*["']?(pull_request_target|workflow_run|issue_comment)["']?\s*$/.exec(
      text
    );
    if (seqMatch?.[1]) return { trigger: seqMatch[1], line: entry.line };
  }
  return null;
}

function parseGitHubActionsChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const cleanPost = stripHashComments(change.postImageLines);
  const cleanAdded = stripHashComments(change.added);
  const cleanRemoved = stripHashComments(change.removed);
  const wfSlug = slug(stemOf(change.path));
  const wfId = `service:gha:${wfSlug}`;

  const addedTrigger = findUntrustedGhaTrigger(cleanAdded);
  const postTrigger = addedTrigger ?? findUntrustedGhaTrigger(cleanPost);
  const hasUntrustedTrigger = postTrigger !== null;

  const writeAllLine = findFirstMatchLine(cleanAdded, /\bpermissions:\s*write-all\b/);
  const oidcLine = findFirstMatchLine(
    cleanAdded,
    /\bid-token:\s*write\b|configure-aws-credentials|google-github-actions\/auth|azure\/login/
  );
  const postText = lineText(cleanPost);
  const addedText = lineText(cleanAdded);

  // Detect `pull_request_target` / untrusted trigger + checkout of untrusted PR head ref ("pwn request")
  const headCheckoutLine =
    hasUntrustedTrigger &&
    /actions\/checkout/i.test(postText) &&
    /ref:\s*["']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}["']?/i.test(
      postText
    ) &&
    (addedTrigger !== null ||
      /actions\/checkout|github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)/i.test(
        addedText
      ))
      ? (findFirstMatchLine(
          cleanAdded,
          /github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)|actions\/checkout/i
        ) ??
        addedTrigger?.line ??
        cleanAdded[0]?.line ??
        1)
      : null;

  // Detect newly added unpinned third-party GitHub Actions (`uses: owner/repo@tag` without 40-hex SHA)
  const unpinnedActions: Array<{ action: string; ref: string; line: number }> = [];
  const seenUnpinned = new Set<string>();
  const usesRe =
    /^\s*(?:-\s+)?uses:\s*["']?([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+(?:\/[A-Za-z0-9_.-]+)?)@([^\s"']+)["']?/;
  const sha40Re = /^[0-9a-f]{40}$/i;
  for (const entry of cleanAdded) {
    const um = usesRe.exec(entry.text);
    if (!um || !um[1] || !um[2]) continue;
    const actionName = um[1];
    const ref = um[2];
    if (sha40Re.test(ref)) continue;
    const owner = (actionName.split('/')[0] ?? '').toLowerCase();
    const isMutableBranch = /^(?:main|master|head|latest|dev|nightly)$/i.test(ref);
    // Skip official actions/* & github/* on version tags (e.g. actions/checkout@v4) to stay low-noise,
    // while flagging all unpinned third-party actions AND any floating branch refs.
    if ((owner === 'actions' || owner === 'github') && !isMutableBranch) continue;
    const key = `${actionName}@${ref}`;
    if (seenUnpinned.has(key)) continue;
    seenUnpinned.add(key);
    unpinnedActions.push({ action: actionName, ref, line: entry.line });
  }

  // Extract referenced secrets (`secrets.NAME` / `secrets['NAME']`), excluding `GITHUB_TOKEN`
  const secretRefs: Array<{ name: string; line: number }> = [];
  const seenSecrets = new Set<string>();
  const secretRegex =
    /\bsecrets\s*(?:\.\s*([A-Za-z_][A-Za-z0-9_]{1,79})|\[\s*['"]([A-Za-z_][A-Za-z0-9_]{1,79})['"]\s*\])/g;
  for (const entry of cleanAdded) {
    secretRegex.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = secretRegex.exec(entry.text)) !== null) {
      const name = m[1] ?? m[2];
      if (!name || name === 'GITHUB_TOKEN' || seenSecrets.has(name)) continue;
      seenSecrets.add(name);
      secretRefs.push({ name, line: entry.line });
    }
  }

  if (
    addedTrigger !== null ||
    writeAllLine !== null ||
    oidcLine !== null ||
    headCheckoutLine !== null ||
    unpinnedActions.length > 0 ||
    secretRefs.length > 0
  ) {
    const firstLine =
      addedTrigger?.line ??
      headCheckoutLine ??
      writeAllLine ??
      oidcLine ??
      unpinnedActions[0]?.line ??
      secretRefs[0]?.line ??
      1;
    const src: SourceLocation = { path: change.path, line: firstLine };
    const triggerName = postTrigger?.trigger;

    builder.addNode({
      id: wfId,
      kind: 'service',
      label: `Workflow ${basenameOf(change.path)}`,
      attrs: {
        internetExposed: hasUntrustedTrigger || unpinnedActions.length > 0,
        authRequired: !hasUntrustedTrigger && unpinnedActions.length === 0,
        ciUntrustedTrigger: hasUntrustedTrigger,
        ...(triggerName ? { trigger: triggerName } : {}),
        ...(writeAllLine !== null || headCheckoutLine !== null ? { privilegeLevel: 'admin' } : {}),
        ...(headCheckoutLine !== null ? { ciHeadCheckout: true } : {}),
        ...(unpinnedActions.length > 0 ? { unpinnedAction: true } : {}),
      },
      source: src,
    });

    if (hasUntrustedTrigger) {
      const prEntryId = `entrypoint:pr:${wfSlug}`;
      builder.addNode({
        id: prEntryId,
        kind: 'entrypoint',
        label: `Untrusted PR (${triggerName ?? 'pull_request_target'})`,
        attrs: {
          internetExposed: true,
          authRequired: false,
          ciUntrustedTrigger: true,
          ...(triggerName ? { trigger: triggerName } : {}),
          ...(headCheckoutLine !== null ? { ciHeadCheckout: true } : {}),
        },
        source: src,
      });
      builder.addEdge({
        id: `edge:gha-trigger:${wfSlug}`,
        from: prEntryId,
        to: wfId,
        kind: headCheckoutLine !== null ? 'can_exec' : 'exposes',
        barrier: 'unauthenticated',
        ...(headCheckoutLine !== null
          ? { attrs: { note: 'pull_request_target with untrusted PR head checkout (RCE)' } }
          : {}),
        source: src,
      });
      builder.record(
        'github-actions',
        change.path,
        headCheckoutLine ?? addedTrigger?.line ?? firstLine,
        headCheckoutLine !== null
          ? `Untrusted CI trigger (${triggerName ?? 'pull_request_target'}) with PR head checkout in ${basenameOf(change.path)}`
          : `Untrusted CI trigger (${triggerName ?? 'pull_request_target'}) on ${basenameOf(change.path)}`
      );

      if (headCheckoutLine !== null) {
        const repoSecretId = `secret:gha:${wfSlug}-base-repo-token`;
        const checkoutSrc: SourceLocation = { path: change.path, line: headCheckoutLine };
        builder.addNode({
          id: repoSecretId,
          kind: 'secret',
          label: `Base-repo secrets & write token (${wfSlug})`,
          attrs: { sensitivity: 'critical', environment: 'production' },
          source: checkoutSrc,
        });
        builder.addEdge({
          id: `edge:gha-pwn-secret:${wfSlug}`,
          from: wfId,
          to: repoSecretId,
          kind: 'reads_secret',
          barrier: 'unauthenticated',
          source: checkoutSrc,
        });
      }
    }

    if (writeAllLine !== null || oidcLine !== null) {
      const roleLine = oidcLine ?? writeAllLine ?? firstLine;
      const roleSrc: SourceLocation = { path: change.path, line: roleLine };
      const roleId = `role:gha:${wfSlug}-deploy`;
      builder.addNode({
        id: roleId,
        kind: 'role',
        label: oidcLine !== null ? `Cloud OIDC Role (${wfSlug})` : `GitHub write-all (${wfSlug})`,
        attrs: {
          privilegeLevel: 'admin',
          environment: 'production',
          wildcardActions: writeAllLine !== null,
        },
        source: roleSrc,
      });
      builder.addEdge({
        id: `edge:gha-role:${wfSlug}`,
        from: wfId,
        to: roleId,
        kind: 'assumes_role',
        barrier: hasUntrustedTrigger ? 'unauthenticated' : 'authenticated',
        source: roleSrc,
      });
      // Connect OIDC / write-all deploy role directly to a production cloud/repo secret target
      // so untrusted PR + id-token: write or write-all always materializes a concrete crown-jewel path!
      if (hasUntrustedTrigger || unpinnedActions.length > 0) {
        const cloudSecretId = `secret:gha:${wfSlug}-oidc-deploy-creds`;
        builder.addNode({
          id: cloudSecretId,
          kind: 'secret',
          label:
            oidcLine !== null
              ? `Cloud OIDC Credentials (${wfSlug})`
              : `Repository Write-All Token (${wfSlug})`,
          attrs: { sensitivity: 'critical', environment: 'production' },
          source: roleSrc,
        });
        builder.addEdge({
          id: `edge:gha-role-secret:${wfSlug}`,
          from: roleId,
          to: cloudSecretId,
          kind: 'reads_secret',
          barrier: 'unauthenticated',
          source: roleSrc,
        });
      }
      builder.record(
        'github-actions',
        change.path,
        roleLine,
        `Privileged CI role/permissions (${oidcLine !== null ? 'OIDC cloud role' : 'write-all'}) in ${basenameOf(change.path)}`
      );
    }

    for (const unpinned of unpinnedActions) {
      const actSrc: SourceLocation = { path: change.path, line: unpinned.line };
      const actSlug = slug(unpinned.action);
      const pkgId = `package:gha:${actSlug}`;
      builder.addNode({
        id: pkgId,
        kind: 'entrypoint',
        label: `Unpinned Action ${unpinned.action}@${unpinned.ref}`,
        attrs: {
          internetExposed: true,
          authRequired: false,
          unpinnedAction: true,
        },
        source: actSrc,
      });
      builder.addEdge({
        id: `edge:gha-unpinned-action:${wfSlug}:${actSlug}`,
        from: pkgId,
        to: wfId,
        kind: 'can_exec',
        barrier: 'unauthenticated',
        attrs: { note: `Unpinned third-party action ${unpinned.action}@${unpinned.ref}` },
        source: actSrc,
      });
      builder.record(
        'github-actions',
        change.path,
        unpinned.line,
        `Unpinned third-party GitHub Action ${unpinned.action}@${unpinned.ref} in ${basenameOf(change.path)}`
      );
    }

    for (const ref of secretRefs) {
      const secSrc: SourceLocation = { path: change.path, line: ref.line };
      const secId = `secret:gha:${slug(ref.name)}`;
      const sensitivity = inferSensitivity(ref.name, 'high');
      builder.addNode({
        id: secId,
        kind: 'secret',
        label: `Secret ${ref.name}`,
        attrs: { sensitivity },
        source: secSrc,
      });
      builder.addEdge({
        id: `edge:gha-secret:${wfSlug}:${slug(ref.name)}`,
        from: wfId,
        to: secId,
        kind: 'reads_secret',
        barrier: 'unauthenticated',
        source: secSrc,
      });
      builder.record(
        'github-actions',
        change.path,
        ref.line,
        `Workflow ${basenameOf(change.path)} reads secret ${ref.name}`
      );
    }
  } else if (findUntrustedGhaTrigger(cleanRemoved) !== null && !hasUntrustedTrigger) {
    const line =
      findFirstMatchLine(cleanAdded, /\bpull_request\b|\bpush\b|\bworkflow_dispatch\b/) ??
      cleanAdded[0]?.line ??
      cleanRemoved[0]?.line ??
      1;
    builder.removeEdge({
      id: `edge:gha-trigger:${wfSlug}`,
      from: `entrypoint:pr:${wfSlug}`,
      to: wfId,
      kind: 'exposes',
    });
    builder.updateNode({
      id: wfId,
      attrs: { ciUntrustedTrigger: false, internetExposed: false, trigger: 'pull_request' },
      source: { path: change.path, line },
    });
    builder.record(
      'github-actions',
      change.path,
      line,
      `Replaced untrusted CI trigger with pull_request in ${basenameOf(change.path)}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 5. IAM JSON Policy Parser (Per-Statement)                                  */
/* -------------------------------------------------------------------------- */
function parseIamJsonChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const postLines = change.postImageLines.length > 0 ? change.postImageLines : change.added;
  const policySlug = slug(stemOf(change.path));
  const statements = extractJsonStatements(postLines);

  // If the diff is a partial JSON hunk without complete statement braces, fall back to a single
  // pseudo-statement ONLY if it does not carry `"Effect": "Deny"`.
  const effectiveStatements =
    statements.length > 0
      ? statements
      : [
          {
            startLine: postLines[0]?.line ?? 1,
            endLine: postLines[postLines.length - 1]?.line ?? 1,
            text: lineText(postLines),
          },
        ];

  let anyWildcardAction = false;
  let anyWildcardPrincipal = false;
  let anyWildcardResource = false;
  let anySensitiveTarget = false;
  let anyReadsSecret = false;
  let hasMfaOnAllMatches = true;
  let firstLine: number | null = null;

  for (const stmt of effectiveStatements) {
    if (/"Effect"\s*:\s*"Deny"/i.test(stmt.text)) continue;
    if (!/"Effect"\s*:\s*"Allow"/i.test(stmt.text)) continue;

    const stmtAdded = change.added.filter(
      (l) => l.line >= stmt.startLine && l.line <= stmt.endLine
    );
    if (stmtAdded.length === 0) continue;

    const isWildcardAction = /"Action"\s*:\s*(?:"(?:\*|[^"]*:\*)"|\[[^\]]*"(?:\*|[^"]*:\*)")/s.test(
      stmt.text
    );
    const isWildcardPrincipal =
      /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*(?:"\*"|\[[^\]]*"\*"))|"AWS"\s*:\s*(?:"\*"|\[[^\]]*"\*")/s.test(
        stmt.text
      );
    const isWildcardResource = /"Resource"\s*:\s*(?:"\*"|\[[^\]]*"\*")/s.test(stmt.text);

    if (!isWildcardAction && !isWildcardPrincipal && !isWildcardResource) continue;

    // Require that the risky attribute (or the Allow statement itself) was actually introduced
    const stmtAddedText = lineText(stmtAdded);
    const touchedRiskyAttr =
      /"Effect"\s*:\s*"Allow"/i.test(stmtAddedText) ||
      /"Action"\s*:\s*(?:"(?:\*|[^"]*:\*)"|\[[^\]]*"(?:\*|[^"]*:\*)")/s.test(stmtAddedText) ||
      /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*(?:"\*"|\[[^\]]*"\*"))|"AWS"\s*:\s*(?:"\*"|\[[^\]]*"\*")/s.test(
        stmtAddedText
      ) ||
      /"Resource"\s*:\s*(?:"\*"|\[[^\]]*"\*")/s.test(stmtAddedText);
    if (!touchedRiskyAttr) continue;

    if (isWildcardAction) anyWildcardAction = true;
    if (isWildcardPrincipal) anyWildcardPrincipal = true;
    if (isWildcardResource) anyWildcardResource = true;
    if (isWildcardAction || /secretsmanager|kms|s3|rds|dynamodb|sts:AssumeRole/i.test(stmt.text)) {
      anySensitiveTarget = true;
    }
    if (/secretsmanager|kms/i.test(stmt.text)) {
      anyReadsSecret = true;
    }
    if (!/MultiFactorAuthPresent["']?\s*:\s*["']?true/i.test(stmt.text)) {
      hasMfaOnAllMatches = false;
    }

    const matchLine =
      findFirstMatchLine(
        stmtAdded,
        /"Principal"\s*:\s*(?:"\*"|\{\s*"AWS"\s*:\s*"\*")|"AWS"\s*:\s*"\*"|"Action"\s*:\s*(?:"\*"|\[\s*"\*"|"[^"]*:\*")|"Resource"\s*:\s*(?:"\*"|\[\s*"\*")/
      ) ??
      stmtAdded[0]?.line ??
      stmt.startLine;
    if (firstLine === null || matchLine < firstLine) {
      firstLine = matchLine;
    }
  }

  if (firstLine === null || (!anyWildcardAction && !anyWildcardPrincipal && !anyWildcardResource)) {
    return;
  }

  const src: SourceLocation = { path: change.path, line: firstLine };
  const roleId = `role:iam:${policySlug}`;

  builder.addNode({
    id: roleId,
    kind: 'role',
    label: `IAM Policy ${policySlug}`,
    attrs: {
      privilegeLevel: anyWildcardAction ? 'admin' : 'elevated',
      wildcardActions: anyWildcardAction,
      wildcardPrincipal: anyWildcardPrincipal,
      mfaRequired: hasMfaOnAllMatches,
    },
    source: src,
  });

  if (anyWildcardPrincipal) {
    const internetId = builder.ensureInternet(src);
    builder.addEdge({
      id: `edge:iam-wildcard-principal:${policySlug}`,
      from: internetId,
      to: roleId,
      kind: 'cross_account_trust',
      barrier: 'unauthenticated',
      attrs: { wildcardPrincipal: true, principal: '*' },
      source: src,
    });
  }

  if (anySensitiveTarget) {
    const jewelId = `crown_jewel:iam:${policySlug}-wildcard-target`;
    builder.addNode({
      id: jewelId,
      kind: 'crown_jewel',
      label: `Wildcard Resource Target (${policySlug})`,
      attrs: { sensitivity: 'critical' },
      source: src,
    });
    const edgeKind: AttackEdgeKind = anyReadsSecret ? 'reads_secret' : 'writes_data';
    builder.addEdge({
      id: `edge:iam-allow:${policySlug}`,
      from: roleId,
      to: jewelId,
      kind: edgeKind,
      barrier: hasMfaOnAllMatches ? 'authenticated' : 'unauthenticated',
      attrs: { actions: anyWildcardAction ? ['*'] : ['elevated'] },
      source: src,
    });
  }

  builder.record(
    'iam-json',
    change.path,
    firstLine,
    `Permissive IAM JSON statement added in ${basenameOf(change.path)}`
  );
}

/* -------------------------------------------------------------------------- */
/* 6. Nginx / Caddy / Netlify CORS & Ingress Parser                           */
/* -------------------------------------------------------------------------- */
function parseCorsIngressChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const cleanPost = stripSlashAndHashComments(change.postImageLines, true);
  const cleanAdded = stripSlashAndHashComments(change.added, true);
  const full = lineText(cleanPost) || lineText(cleanAdded);
  const routeSlug = slug(stemOf(change.path));
  const routeId = `route:ingress:${routeSlug}`;

  const corsOriginLine = findFirstMatchLine(
    cleanAdded,
    /Access-Control-Allow-Origin\s*[:= ]+\s*["']?\*["']?/i
  );
  const corsCredsLine = findFirstMatchLine(
    cleanAdded,
    /Access-Control-Allow-Credentials\s*[:= ]+\s*["']?true["']?/i
  );

  const hasWildcardCors =
    corsOriginLine !== null || /Access-Control-Allow-Origin\s*[:= ]+\s*["']?\*["']?/i.test(full);
  const hasCredsCors =
    corsCredsLine !== null ||
    /Access-Control-Allow-Credentials\s*[:= ]+\s*["']?true["']?/i.test(full);

  if (hasWildcardCors && (corsOriginLine !== null || corsCredsLine !== null)) {
    const line = corsOriginLine ?? corsCredsLine ?? 1;
    const src: SourceLocation = { path: change.path, line };
    const internetId = builder.ensureInternet(src);
    const hasAuthHints =
      /Authorization|Cookie|auth_request|jwt|session|\/api\/|\/admin\//i.test(full) || hasCredsCors;

    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Ingress CORS (${basenameOf(change.path)})`,
      attrs: {
        internetExposed: true,
        authRequired: hasAuthHints,
        corsWildcard: true,
        corsAllowCredentials: hasCredsCors,
        usesCredentials: hasCredsCors,
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:cors-expose:${routeSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: hasAuthHints ? 'authenticated' : 'unauthenticated',
      source: src,
    });
    builder.record(
      'cors-ingress',
      change.path,
      line,
      `Wildcard CORS${hasCredsCors ? ' with credentials' : ''} configured in ${basenameOf(change.path)}`
    );
  }

  // Detect auth_request off (disabling ingress authentication)
  const authOffLine = findFirstMatchLine(cleanAdded, /\bauth_request\s+off\b/i);
  if (authOffLine !== null) {
    const src: SourceLocation = { path: change.path, line: authOffLine };
    const internetId = builder.ensureInternet(src);
    builder.addNode({
      id: routeId,
      kind: 'route',
      label: `Ingress (${basenameOf(change.path)})`,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:ingress-noauth:${routeSlug}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: 'unauthenticated',
      attrs: { note: 'auth_request off disables ingress auth' },
      source: src,
    });
    builder.record(
      'cors-ingress',
      change.path,
      authOffLine,
      `Ingress auth disabled in ${basenameOf(change.path)}`
    );
  }
}

/* -------------------------------------------------------------------------- */
/* 7. Supabase RLS SQL & config.toml Parser                                   */
/* -------------------------------------------------------------------------- */
interface SqlStatement {
  text: string;
  startLine: number;
  endLine: number;
  lines: NumberedLine[];
  addedLines: NumberedLine[];
}

function splitSqlStatements(
  cleanPost: readonly NumberedLine[],
  addedLineSet: ReadonlySet<number>
): SqlStatement[] {
  const statements: SqlStatement[] = [];
  let curLines: NumberedLine[] = [];
  let curAdded: NumberedLine[] = [];
  let curTextParts: string[] = [];
  let inSingleQuote = false;
  let dollarTag: string | null = null;

  const flush = (): void => {
    const text = curTextParts.join('\n').trim();
    if (text.length > 0 && curLines.length > 0) {
      statements.push({
        text,
        startLine: curLines[0]?.line ?? 1,
        endLine: curLines[curLines.length - 1]?.line ?? 1,
        lines: curLines,
        addedLines: curAdded,
      });
    }
    curLines = [];
    curAdded = [];
    curTextParts = [];
  };

  for (const entry of cleanPost) {
    const src = entry.text;
    let segStart = 0;
    for (let i = 0; i < src.length; i += 1) {
      const ch = src[i] ?? '';
      if (dollarTag !== null) {
        if (src.startsWith(dollarTag, i)) {
          i += dollarTag.length - 1;
          dollarTag = null;
        }
        continue;
      }
      if (inSingleQuote) {
        if (ch === "'" && src[i + 1] === "'") {
          i += 1;
          continue;
        }
        if (ch === "'") inSingleQuote = false;
        continue;
      }
      if (ch === "'") {
        inSingleQuote = true;
        continue;
      }
      if (ch === '$') {
        const tagMatch = /^\$[a-zA-Z0-9_]*\$/.exec(src.slice(i));
        if (tagMatch?.[0]) {
          dollarTag = tagMatch[0];
          i += dollarTag.length - 1;
          continue;
        }
      }
      if (ch === ';') {
        const piece = src.slice(segStart, i);
        if (piece.trim().length > 0 || curLines.length > 0) {
          const numbered: NumberedLine = { line: entry.line, text: piece };
          curLines.push(numbered);
          curTextParts.push(piece);
          if (addedLineSet.has(entry.line) && piece.trim().length > 0) {
            curAdded.push(numbered);
          }
        }
        flush();
        segStart = i + 1;
      }
    }
    const tail = src.slice(segStart);
    if (tail.trim().length > 0 || curLines.length > 0) {
      const numbered: NumberedLine = { line: entry.line, text: tail };
      curLines.push(numbered);
      curTextParts.push(tail);
      if (addedLineSet.has(entry.line) && tail.trim().length > 0) {
        curAdded.push(numbered);
      }
    }
  }
  flush();
  return statements;
}

function parseSqlRoleList(raw: string): string[] {
  return raw
    .split(',')
    .map((part) => part.replace(/["']/g, '').trim().toLowerCase())
    .filter((part) => part.length > 0);
}

function extractSqlTableTarget(
  stmtText: string,
  pattern: RegExp
): { schema: string; table: string } | null {
  const m = pattern.exec(stmtText);
  if (!m) return null;
  const schema = (m[1] ?? 'public').replace(/"/g, '').trim().toLowerCase();
  const table = (m[2] ?? '').replace(/"/g, '').trim().toLowerCase();
  if (!table || SQL_RESERVED_IDENTIFIERS.has(table)) return null;
  return { schema, table };
}

function parseSupabaseChange(change: ParsedFileChange, builder: PatchBuilder): void {
  if (change.status === 'deleted') return;

  const lowerPath = change.path.toLowerCase();

  // (a) supabase/config.toml: verify_jwt = false / true
  if (lowerPath.endsWith('config.toml')) {
    const cleanPost = stripHashComments(
      change.postImageLines.length > 0 ? change.postImageLines : change.added
    );
    const cleanAdded = stripHashComments(change.added);

    // Index `fnByLine` by ACTUAL 1-based file line numbers (`postImageLines[i].line`),
    // supporting both unquoted `[functions.name]` and quoted `[functions."name"]` / `[functions.'name']`.
    let activeFn: string | null = null;
    const fnEntries: Array<{ line: number; fn: string | null }> = [];
    const fnByLine = new Map<number, string | null>();
    for (const entry of cleanPost) {
      const fnHeader = /^\s*\[functions\.(?:"([^"]+)"|'([^']+)'|([a-zA-Z0-9_-]+))\]/.exec(
        entry.text
      );
      if (fnHeader) {
        activeFn = fnHeader[1] ?? fnHeader[2] ?? fnHeader[3] ?? null;
      } else if (/^\s*\[[^\]]+\]/.test(entry.text)) {
        activeFn = null;
      }
      fnByLine.set(entry.line, activeFn);
      fnEntries.push({ line: entry.line, fn: activeFn });
    }

    const resolveFnAtLine = (line: number): string => {
      if (fnByLine.has(line)) {
        return fnByLine.get(line) ?? 'edge-function';
      }
      // Find nearest preceding header at or before `line` (never misattribute to a later header!)
      let nearest: string | null = null;
      for (const item of fnEntries) {
        if (item.line <= line) nearest = item.fn;
        else break;
      }
      return nearest ?? 'edge-function';
    };

    for (const entry of cleanAdded) {
      if (/\bverify_jwt\s*=\s*false\b/i.test(entry.text)) {
        const fnName = resolveFnAtLine(entry.line);
        const src: SourceLocation = { path: change.path, line: entry.line };
        const internetId = builder.ensureInternet(src);
        const fnId = `route:supabase-fn:${slug(fnName)}`;
        builder.addNode({
          id: fnId,
          kind: 'route',
          label: `Edge Function ${fnName}`,
          attrs: { internetExposed: true, authRequired: false },
          source: src,
        });
        builder.addEdge({
          id: `edge:supabase-fn-expose:${slug(fnName)}`,
          from: internetId,
          to: fnId,
          kind: 'exposes',
          barrier: 'unauthenticated',
          attrs: { note: 'verify_jwt = false' },
          source: src,
        });
        builder.record(
          'supabase',
          change.path,
          entry.line,
          `Supabase edge function ${fnName} disables JWT verification (verify_jwt = false)`
        );
      } else if (/\bverify_jwt\s*=\s*true\b/i.test(entry.text)) {
        const fnName = resolveFnAtLine(entry.line);
        const fnId = `route:supabase-fn:${slug(fnName)}`;
        builder.updateNode({
          id: fnId,
          attrs: { authRequired: true },
          source: { path: change.path, line: entry.line },
        });
        builder.addEdge({
          id: `edge:supabase-fn-expose:${slug(fnName)}`,
          from: 'entrypoint:internet',
          to: fnId,
          kind: 'exposes',
          barrier: 'authenticated',
          attrs: { note: 'verify_jwt = true' },
          source: { path: change.path, line: entry.line },
        });
        builder.record(
          'supabase',
          change.path,
          entry.line,
          `Supabase edge function ${fnName} enables JWT verification (verify_jwt = true)`
        );
      }
    }
    return;
  }

  // (b) SQL migrations: per-statement parsing respecting target roles (service_role / authenticated / anon / public)
  const cleanPost = stripSqlComments(
    change.postImageLines.length > 0 ? change.postImageLines : change.added
  );
  const cleanAdded = stripSqlComments(change.added);
  const cleanRemoved = stripSqlComments(change.removed);
  const addedLineSet = new Set(
    cleanAdded.filter((l) => l.text.trim().length > 0).map((l) => l.line)
  );
  const statements = splitSqlStatements(cleanPost, addedLineSet);

  const exposedTables = new Set<string>();

  const emitUnauthTableExposure = (
    tableSlug: string,
    label: string,
    sensitivityName: string,
    isWrite: boolean,
    note: string,
    line: number
  ): void => {
    const src: SourceLocation = { path: change.path, line };
    const internetId = builder.ensureInternet(src);
    const tableId = `datastore:sql:${tableSlug}`;
    const sensitivity = inferSensitivity(sensitivityName, 'high');
    exposedTables.add(tableSlug);

    builder.addNode({
      id: tableId,
      kind: 'datastore',
      label,
      attrs: {
        internetExposed: true,
        publicAccess: true,
        authRequired: false,
        sensitivity,
        ...(isWrite ? { permissiveWritePolicy: true } : {}),
      },
      source: src,
    });
    builder.addEdge({
      id: `edge:supabase-rls:${tableSlug}`,
      from: internetId,
      to: tableId,
      kind: isWrite ? 'writes_data' : 'reads_data',
      barrier: 'unauthenticated',
      attrs: { note },
      source: src,
    });
    builder.record('supabase', change.path, line, `Unauthenticated SQL/RLS exposure on ${label}`);
  };

  for (const stmt of statements) {
    if (stmt.addedLines.length === 0) continue;
    const stmtAddedText = lineText(stmt.addedLines);

    // 1. CREATE / ALTER POLICY ... USING (true) / WITH CHECK (true)
    if (
      /\b(?:CREATE|ALTER)\s+POLICY\b/i.test(stmt.text) &&
      /\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\)/i.test(stmt.text) &&
      /\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\)|\b(?:CREATE|ALTER)\s+POLICY\b|\bTO\s+/i.test(
        stmtAddedText
      )
    ) {
      const target = extractSqlTableTarget(
        stmt.text,
        /\bON\s+(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i
      );
      if (!target) continue;

      const toMatch = /\bTO\s+([a-zA-Z0-9_,\s"]+?)(?=\s+(?:USING|WITH\s+CHECK)\b|$)/i.exec(
        stmt.text
      );
      // PostgreSQL default when TO is omitted is PUBLIC (includes anon and authenticated)
      const roles = toMatch?.[1] ? parseSqlRoleList(toMatch[1]) : ['public'];
      const includesAnon = roles.includes('anon') || roles.includes('public');
      const includesAuthenticated = roles.includes('authenticated');

      // `TO service_role` / `TO postgres` does NOT expose data to client roles
      if (!includesAnon && !includesAuthenticated) continue;

      const line =
        findFirstMatchLine(
          stmt.addedLines,
          /\bUSING\s*\(\s*true\s*\)|\bWITH\s+CHECK\s*\(\s*true\s*\)/i
        ) ??
        stmt.addedLines[0]?.line ??
        stmt.startLine;
      const isWrite = /\bFOR\s+(?:INSERT|UPDATE|DELETE|ALL)\b|\bWITH\s+CHECK\b/i.test(stmt.text);
      const tableKey =
        target.schema === 'public' ? target.table : `${target.schema}.${target.table}`;
      const tableSlug = slug(tableKey);
      const label = `Table ${target.schema}.${target.table}`;

      if (includesAnon) {
        emitUnauthTableExposure(
          tableSlug,
          label,
          target.table,
          isWrite,
          'Permissive RLS policy USING (true)',
          line
        );
      } else {
        // `TO authenticated USING (true)` requires authentication (NEVER unauthenticated Internet!)
        const src: SourceLocation = { path: change.path, line };
        const authEntryId = builder.ensureAuthenticatedEntry(src);
        const tableId = `datastore:sql:${tableSlug}`;
        const sensitivity = inferSensitivity(target.table, 'high');
        builder.addNode({
          id: tableId,
          kind: 'datastore',
          label,
          attrs: {
            internetExposed: false,
            publicAccess: false,
            authRequired: true,
            sensitivity,
            ...(isWrite ? { permissiveWritePolicy: true } : {}),
          },
          source: src,
        });
        builder.addEdge({
          id: `edge:supabase-rls-auth:${tableSlug}`,
          from: authEntryId,
          to: tableId,
          kind: isWrite ? 'writes_data' : 'reads_data',
          barrier: 'authenticated',
          attrs: { note: 'Permissive authenticated RLS policy USING (true)' },
          source: src,
        });
        builder.record(
          'supabase',
          change.path,
          line,
          `Authenticated permissive SQL/RLS policy on ${label}`
        );
      }
      continue;
    }

    // 2. ALTER TABLE ... DISABLE ROW LEVEL SECURITY
    if (
      /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmt.text) &&
      /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmtAddedText)
    ) {
      const target = extractSqlTableTarget(
        stmt.text,
        /\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i
      );
      if (!target) continue;
      const line =
        findFirstMatchLine(stmt.addedLines, /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i) ??
        stmt.addedLines[0]?.line ??
        stmt.startLine;
      const tableKey =
        target.schema === 'public' ? target.table : `${target.schema}.${target.table}`;
      emitUnauthTableExposure(
        slug(tableKey),
        `Table ${target.schema}.${target.table}`,
        target.table,
        true,
        'ROW LEVEL SECURITY disabled',
        line
      );
      continue;
    }

    // 3. GRANT ... TO anon / public (never extract "ALL" from `GRANT ... ON ALL TABLES IN SCHEMA ...`)
    const grantMatch =
      /\bGRANT\s+(ALL(?:\s+PRIVILEGES)?|SELECT|INSERT|UPDATE|DELETE|EXECUTE)\b[\s\S]*?\bTO\s+([a-zA-Z0-9_,\s"]+)/i.exec(
        stmt.text
      );
    if (grantMatch && grantMatch[1] && grantMatch[2]) {
      const roles = parseSqlRoleList(grantMatch[2]);
      const includesAnon = roles.includes('anon') || roles.includes('public');
      if (!includesAnon) continue;

      const line =
        findFirstMatchLine(stmt.addedLines, /\bGRANT\b|\bTO\s+(?:anon|public)\b/i) ??
        stmt.addedLines[0]?.line ??
        stmt.startLine;
      const isWrite = /\b(?:ALL|INSERT|UPDATE|DELETE)\b/i.test(grantMatch[1]);

      const allInSchemaMatch =
        /\bON\s+ALL\s+(TABLES|SEQUENCES|FUNCTIONS)\s+IN\s+SCHEMA\s+"?([a-zA-Z0-9_]+)"?/i.exec(
          stmt.text
        );
      if (allInSchemaMatch && allInSchemaMatch[1] && allInSchemaMatch[2]) {
        const objKind = allInSchemaMatch[1].toLowerCase();
        const schemaName = allInSchemaMatch[2].toLowerCase();
        emitUnauthTableExposure(
          `schema-${slug(schemaName)}-${objKind}`,
          `All ${objKind} in schema ${schemaName}`,
          `${schemaName}_${objKind}_prod`,
          isWrite,
          `Privileges granted on all ${objKind} in schema ${schemaName} to anon/public`,
          line
        );
        continue;
      }

      const target = extractSqlTableTarget(
        stmt.text,
        /\bON\s+(?:TABLE\s+)?(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i
      );
      if (!target) continue;
      const tableKey =
        target.schema === 'public' ? target.table : `${target.schema}.${target.table}`;
      emitUnauthTableExposure(
        slug(tableKey),
        `Table ${target.schema}.${target.table}`,
        target.table,
        isWrite,
        'Privileges granted to anon/public',
        line
      );
      continue;
    }

    // 3b. SECURITY DEFINER function missing pinned `SET search_path` (search_path hijack -> privilege escalation!)
    if (
      /\b(?:CREATE(?:\s+OR\s+REPLACE)?|ALTER)\s+FUNCTION\b/i.test(stmt.text) &&
      /\bSECURITY\s+DEFINER\b/i.test(stmt.text)
    ) {
      const hasPinnedSearchPath = /\bSET\s+search_path\s*(?:=|TO)\s*/i.test(stmt.text);
      const fnMatch = /\bFUNCTION\s+(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i.exec(
        stmt.text
      );
      const fnSchema = (fnMatch?.[1] ?? 'public').toLowerCase();
      const fnName = (fnMatch?.[2] ?? 'security_definer_fn').toLowerCase();
      const fnKey = fnSchema === 'public' ? fnName : `${fnSchema}.${fnName}`;
      const fnSlug = slug(fnKey);

      if (
        !hasPinnedSearchPath &&
        (/\bSECURITY\s+DEFINER\b|\bFUNCTION\b/i.test(stmtAddedText) ||
          findFirstMatchLine(cleanRemoved, /\bSET\s+search_path\b/i) !== null)
      ) {
        const line =
          findFirstMatchLine(stmt.addedLines, /\bSECURITY\s+DEFINER\b|\bFUNCTION\b/i) ??
          stmt.addedLines[0]?.line ??
          stmt.startLine;
        const src: SourceLocation = { path: change.path, line };
        const fullPostText = lineText(cleanPost);
        const grantedToAnon = new RegExp(
          `\\bGRANT\\s+EXECUTE\\s+ON\\s+FUNCTION\\s+(?:public\\.)?${fnName}\\b[\\s\\S]{0,120}\\bTO\\s+(?:anon|public)\\b`,
          'i'
        ).test(fullPostText);
        const entryId = grantedToAnon
          ? builder.ensureInternet(src)
          : builder.ensureAuthenticatedEntry(src);
        const roleId = `role:sql-definer:${fnSlug}`;
        const dbId = `datastore:sql:${fnSlug}-owner-tables`;

        builder.addNode({
          id: roleId,
          kind: 'role',
          label: `SECURITY DEFINER ${fnSchema}.${fnName} (unpinned search_path)`,
          attrs: {
            privilegeLevel: 'admin',
            securityDefinerUnpinnedSearchPath: true,
          },
          source: src,
        });
        builder.addNode({
          id: dbId,
          kind: 'datastore',
          label: `Owner-privileged schema (${fnSchema})`,
          attrs: { sensitivity: 'critical' },
          source: src,
        });
        builder.addEdge({
          id: `edge:sql-definer-exec:${fnSlug}`,
          from: entryId,
          to: roleId,
          kind: 'can_exec',
          barrier: grantedToAnon ? 'unauthenticated' : 'authenticated',
          attrs: { note: 'SECURITY DEFINER function missing SET search_path' },
          source: src,
        });
        builder.addEdge({
          id: `edge:sql-definer-write:${fnSlug}`,
          from: roleId,
          to: dbId,
          kind: 'writes_data',
          barrier: 'unauthenticated',
          source: src,
        });
        builder.record(
          'supabase',
          change.path,
          line,
          `SECURITY DEFINER function ${fnSchema}.${fnName} missing SET search_path`
        );
        continue;
      }

      // Hardening: adding `SET search_path` to an existing SECURITY DEFINER function
      if (hasPinnedSearchPath && /\bSET\s+search_path\s*(?:=|TO)\s*/i.test(stmtAddedText)) {
        const line =
          findFirstMatchLine(stmt.addedLines, /\bSET\s+search_path\b/i) ?? stmt.startLine;
        const roleId = `role:sql-definer:${fnSlug}`;
        builder.updateNode({
          id: roleId,
          attrs: { securityDefinerUnpinnedSearchPath: false, privilegeLevel: 'read' },
          source: { path: change.path, line },
        });
        builder.removeEdge({
          id: `edge:sql-definer-exec:${fnSlug}`,
          to: roleId,
          kind: 'can_exec',
        });
        builder.record(
          'supabase',
          change.path,
          line,
          `Pinned search_path on SECURITY DEFINER function ${fnSchema}.${fnName}`
        );
        continue;
      }
    }

    // 4. Hardening: ENABLE ROW LEVEL SECURITY
    if (
      /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmt.text) &&
      /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(stmtAddedText)
    ) {
      const target = extractSqlTableTarget(
        stmt.text,
        /\bALTER\s+TABLE\s+(?:ONLY\s+)?(?:IF\s+EXISTS\s+)?(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i
      );
      if (!target) continue;
      const tableKey =
        target.schema === 'public' ? target.table : `${target.schema}.${target.table}`;
      const tableSlug = slug(tableKey);
      if (exposedTables.has(tableSlug)) continue;
      const line =
        findFirstMatchLine(stmt.addedLines, /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i) ??
        stmt.addedLines[0]?.line ??
        stmt.startLine;
      const tableId = `datastore:sql:${tableSlug}`;
      builder.updateNode({
        id: tableId,
        attrs: { publicAccess: false, internetExposed: false, authRequired: true },
        source: { path: change.path, line },
      });
      builder.removeEdge({
        id: `edge:supabase-rls:${tableSlug}`,
        from: 'entrypoint:internet',
        to: tableId,
      });
      builder.removeEdge({
        from: 'entrypoint:authenticated',
        to: tableId,
      });
      builder.record(
        'supabase',
        change.path,
        line,
        `Enabled SQL RLS on table ${target.schema}.${target.table}`
      );
      continue;
    }

    // 5. Hardening: replaced USING (true) in removed lines with auth.uid() in this statement
    if (
      /\bauth\.uid\(\)/i.test(stmtAddedText) &&
      findFirstMatchLine(cleanRemoved, /\bUSING\s*\(\s*true\s*\)/i) !== null
    ) {
      const target = extractSqlTableTarget(
        stmt.text,
        /\bON\s+(?:(?:"?([a-zA-Z0-9_]+)"?\.)?"?([a-zA-Z0-9_]+)"?)/i
      );
      if (!target) continue;
      const tableKey =
        target.schema === 'public' ? target.table : `${target.schema}.${target.table}`;
      const tableSlug = slug(tableKey);
      if (exposedTables.has(tableSlug)) continue;
      const line =
        findFirstMatchLine(stmt.addedLines, /\bauth\.uid\(\)/i) ??
        stmt.addedLines[0]?.line ??
        stmt.startLine;
      const tableId = `datastore:sql:${tableSlug}`;
      builder.updateNode({
        id: tableId,
        attrs: { publicAccess: false, internetExposed: false, authRequired: true },
        source: { path: change.path, line },
      });
      builder.removeEdge({
        id: `edge:supabase-rls:${tableSlug}`,
        from: 'entrypoint:internet',
        to: tableId,
      });
      builder.record(
        'supabase',
        change.path,
        line,
        `Hardened SQL RLS policy on table ${target.schema}.${target.table}`
      );
    }
  }
}

/* -------------------------------------------------------------------------- */
/* 8. Application Route Auth Middleware Diff Parser (Per-Hunk)                */
/* -------------------------------------------------------------------------- */
function extractRoutePathHint(lines: readonly NumberedLine[]): string | null {
  for (const entry of lines) {
    const m = /['"`](\/[a-zA-Z0-9_/:.-]{1,80})['"`]/.exec(entry.text);
    if (m?.[1]) return m[1];
  }
  return null;
}

function parseRouteAuthChange(change: ParsedFileChange, builder: PatchBuilder): void {
  // Never create exposed route nodes for deleted files
  if (change.status === 'deleted') return;

  const lower = change.path.toLowerCase();
  const isHashLang = lower.endsWith('.py') || lower.endsWith('.rb');
  const routeSlug = slug(stemOf(change.path));
  const hunksToScan: DiffHunk[] =
    change.hunks.length > 0
      ? change.hunks
      : [{ added: change.added, removed: change.removed, context: [] }];

  let exposedHunkCount = 0;

  for (const hunk of hunksToScan) {
    const cleanRemoved = isHashLang
      ? stripHashComments(hunk.removed)
      : stripSlashAndHashComments(hunk.removed, false);
    const cleanAdded = isHashLang
      ? stripHashComments(hunk.added)
      : stripSlashAndHashComments(hunk.added, false);

    const removedAuthLines = cleanRemoved.filter((l) => AUTH_GUARD_RE.test(l.text));
    if (removedAuthLines.length === 0) continue;

    // If the same hunk introduces an auth/authz guard (e.g. `requireAuth` -> `requireAdmin`),
    // it is a replacement or strengthening, not auth removal.
    const addedAuthLine = findFirstMatchLine(cleanAdded, AUTH_GUARD_RE);
    if (addedAuthLine !== null) continue;

    // If the hunk ONLY deletes entire standalone route registrations with no replacement code,
    // the route itself was deleted rather than stripped of auth.
    const hasNonEmptyAdded = cleanAdded.some((l) => l.text.trim().length > 0);
    const allRemovedAreWholeRoutes = removedAuthLines.every((l) =>
      ROUTE_REGISTRATION_RE.test(l.text)
    );
    if (!hasNonEmptyAdded && allRemovedAreWholeRoutes) continue;

    const removedLine = removedAuthLines[0]?.line ?? 1;
    const src: SourceLocation = { path: change.path, line: removedLine };
    const internetId = builder.ensureInternet(src);
    const routeHint =
      extractRoutePathHint(cleanAdded) ??
      extractRoutePathHint(removedAuthLines) ??
      extractRoutePathHint(hunk.context);

    exposedHunkCount += 1;
    const suffix =
      routeHint && exposedHunkCount > 1
        ? `:${slug(routeHint)}`
        : exposedHunkCount > 1
          ? `:hunk-${exposedHunkCount}`
          : '';
    const routeId = `route:app:${routeSlug}${suffix}`;
    const routeLabel = routeHint
      ? `Route ${basenameOf(change.path)} (${routeHint})`
      : `Route ${basenameOf(change.path)}`;

    builder.addNode({
      id: routeId,
      kind: 'route',
      label: routeLabel,
      attrs: { internetExposed: true, authRequired: false },
      source: src,
    });
    builder.addEdge({
      id: `edge:route-expose:${routeSlug}${suffix}`,
      from: internetId,
      to: routeId,
      kind: 'exposes',
      barrier: 'unauthenticated',
      attrs: { note: 'Auth middleware removed from route handler' },
      source: src,
    });
    builder.record(
      'route-auth',
      change.path,
      removedLine,
      `Authentication middleware removed in ${change.path}${routeHint ? ` (${routeHint})` : ''}`
    );
  }
}

function classifyAndParseFile(change: ParsedFileChange, builder: PatchBuilder): void {
  const lower = change.path.toLowerCase();
  const base = basenameOf(lower);
  const isWorkflowOrMigration =
    lower.startsWith('.github/workflows/') ||
    lower.includes('/.github/workflows/') ||
    lower.startsWith('migrations/') ||
    lower.includes('/migrations/') ||
    lower.endsWith('supabase/config.toml');
  if (
    !isWorkflowOrMigration &&
    (isTestOrFixturePath(change.path) || isStaticAnalysisRulePath(change.path))
  ) {
    return;
  }
  const combined = `${change.fullContent ?? ''}\n${lineText(change.added)}\n${lineText(change.removed)}`;

  if (lower.endsWith('.tf') || lower.endsWith('.tf.json')) {
    parseTerraformChange(change, builder);
    return;
  }

  if (
    lower.startsWith('.github/workflows/') &&
    (lower.endsWith('.yml') || lower.endsWith('.yaml'))
  ) {
    parseGitHubActionsChange(change, builder);
    return;
  }

  if (
    base.startsWith('docker-compose') ||
    base.startsWith('compose.') ||
    base === 'compose.yaml' ||
    base === 'compose.yml'
  ) {
    parseDockerComposeChange(change, builder);
    return;
  }

  if (lower.endsWith('.yml') || lower.endsWith('.yaml')) {
    if (
      /\bapiVersion:\s|\bkind:\s*(?:Ingress|Service|NetworkPolicy|ClusterRoleBinding|RoleBinding|ClusterRole|Role|Deployment|Pod|DaemonSet|StatefulSet|Job|CronJob)\b/.test(
        combined
      )
    ) {
      parseKubernetesChange(change, builder);
      return;
    }
  }

  if (lower.endsWith('.json')) {
    if (/"Statement"\s*:/.test(combined) || /"Effect"\s*:\s*"Allow"/.test(combined)) {
      parseIamJsonChange(change, builder);
      return;
    }
  }

  if (
    lower.endsWith('.sql') ||
    lower.endsWith('supabase/config.toml') ||
    (base === 'config.toml' && /\bverify_jwt\b/i.test(combined))
  ) {
    parseSupabaseChange(change, builder);
    return;
  }

  if (
    base === 'nginx.conf' ||
    lower.endsWith('.conf') ||
    base === 'caddyfile' ||
    base === 'netlify.toml' ||
    base === '_headers' ||
    base === 'vercel.json'
  ) {
    parseCorsIngressChange(change, builder);
    return;
  }

  if (/\.(?:[cm]?[jt]sx?|py|go|rb|java)$/.test(lower)) {
    parseRouteAuthChange(change, builder);
    if (/Access-Control-Allow-Origin/i.test(combined)) {
      parseCorsIngressChange(change, builder);
    }
    return;
  }

  if (/Access-Control-Allow-Origin/i.test(combined)) {
    parseCorsIngressChange(change, builder);
  }
}

function isGraphPatchObject(value: unknown): value is GraphPatch {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return false;
  const obj = value as Record<string, unknown>;
  return (
    'addNodes' in obj ||
    'removeNodes' in obj ||
    'updateNodes' in obj ||
    'addEdges' in obj ||
    'removeEdges' in obj
  );
}

function isFileDiffArray(value: DiffOrPatchInput): value is readonly FileDiffInput[] {
  return Array.isArray(value);
}

/**
 * Derive a deterministic `GraphPatch` from an explicit `GraphPatch`, a unified git diff string,
 * an array of `FileDiffInput` entries, or a combined wrapper object.
 */
export function extractGraphPatchFromDiff(input: DiffOrPatchInput): ExtractedGraphPatch {
  const builder = new PatchBuilder();

  if (typeof input === 'string') {
    const files = parseUnifiedDiff(input);
    for (const file of files) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
    return builder.build();
  }

  if (isFileDiffArray(input)) {
    for (const file of input) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
    return builder.build();
  }

  if (isGraphPatchObject(input)) {
    builder.mergeExplicitPatch(input);
    return builder.build();
  }

  const wrapper = input;
  if (wrapper.unifiedDiff) {
    for (const file of parseUnifiedDiff(wrapper.unifiedDiff)) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
  }
  if (wrapper.files) {
    for (const file of wrapper.files) {
      classifyAndParseFile(extractNumberedLines(file), builder);
    }
  }
  if (wrapper.patch) {
    builder.mergeExplicitPatch(wrapper.patch);
  }

  return builder.build();
}
