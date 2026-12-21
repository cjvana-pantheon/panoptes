// Bounded, symlink-safe, pure static extractor for Living Architecture Security Snapshots.
// Extracts five security-relevant architectural surfaces from production code and SQL migrations:
//   1. HTTP routes & auth-guard indicators (reusing auth-parity multi-framework extractors)
//   2. SQL tables & PostgreSQL RLS enablement / policy counts across ordered migrations
//   3. Outbound production HTTPS domains (filtering docs, standards, loopback, and test noise)
//   4. MCP tool registrations (registerTool, server.tool, defineCapability, @mcp.tool)
//   5. Sensitive environment variable NAMES only (never secret values)
//
// Zero network access, zero code execution, zero external dependencies, pure ASCII.

import { createHash } from 'node:crypto';
import { constants as fsConstants } from 'node:fs';
import { open, readdir } from 'node:fs/promises';
import path from 'node:path';
import {
  type ArchEnvSecret,
  type ArchMcpTool,
  type ArchOutboundDomain,
  type ArchRoute,
  type ArchSnapshotData,
  type ArchSnapshotSummary,
  type ArchTableRls,
  canonicalArchitectureSnapshotJson,
  canonicalizeArchitectureSnapshot,
  summarizeArchitectureSnapshot,
} from '@panoptes/core';
import {
  type ExtractedRoute,
  type SourceFile,
  extractRoutes,
} from '../auth-parity/extract-routes.js';
import { splitStatements } from '../code/checks/sql.js';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../code/classification.js';

export const ARCH_MAX_FILES = 3_000;
export const ARCH_MAX_FILE_BYTES = 512 * 1024;
export const ARCH_MAX_DEPTH = 24;

const MAX_ROUTES = 1_000;
const MAX_TABLES = 500;
const MAX_DOMAINS = 500;
const MAX_MCP_TOOLS = 500;
const MAX_ENV_SECRETS = 500;

const SKIPPED_DIRS: ReadonlySet<string> = new Set([
  '.git',
  '.hg',
  '.svn',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
  'node_modules',
  'dist',
  'build',
  'vendor',
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'coverage',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  'fixtures',
  '__fixtures__',
  'testdata',
  '__mocks__',
  '.storybook',
  '__stories__',
  'test',
  'tests',
  '__tests__',
  'e2e',
  'load-tests',
]);

const SOURCE_CODE_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
  '.java',
  '.kt',
  '.rb',
  '.php',
  '.cs',
  '.swift',
  '.ex',
  '.exs',
  '.scala',
  '.sh',
]);

const ROUTE_EXTS: ReadonlySet<string> = new Set([
  '.ts',
  '.tsx',
  '.mts',
  '.cts',
  '.js',
  '.jsx',
  '.mjs',
  '.cjs',
  '.py',
  '.go',
  '.rs',
]);

const HASH_COMMENT_EXTS: ReadonlySet<string> = new Set(['.py', '.rb', '.sh', '.ex', '.exs']);

const NOISE_DOMAIN_EXACT_OR_SUFFIX: readonly string[] = [
  'localhost',
  'local',
  'internal',
  'test',
  'invalid',
  'example',
  'example.com',
  'example.org',
  'example.net',
  'w3.org',
  'json-schema.org',
  'schemas.openxmlformats.org',
  'schemas.microsoft.com',
  'schemas.xmlsoap.org',
  'xmlns.com',
  'purl.org',
  'spdx.org',
  'cyclonedx.org',
  'openvex.dev',
  'schemastore.org',
  'oasis-open.org',
  'ietf.org',
  'rfc-editor.org',
  'mozilla.org',
  'nodejs.org',
  'typescriptlang.org',
  'reactjs.org',
  'react.dev',
  'python.org',
  'golang.org',
  'go.dev',
  'rust-lang.org',
  'docs.rs',
  'crates.io',
  'npmjs.org',
  'pypi.org',
  'owasp.org',
  'mitre.org',
  'nist.gov',
  'cve.org',
  'creativecommons.org',
  'opensource.org',
  'apache.org',
  'gnu.org',
  'wikipedia.org',
  'openapis.org',
  'swagger.io',
  'graphql.org',
  'iana.org',
  'unicode.org',
  'ecma-international.org',
  'whatwg.org',
  'docker.internal',
  'yourdomain.com',
  'your-domain.com',
  'foo.com',
  'bar.com',
  'foo.bar',
];

const GITHUB_NOISE_PATH_PREFIXES: readonly string[] = [
  '/docs',
  '/blob/',
  '/tree/',
  '/issues',
  '/pull/',
  '/wiki',
  '/discussions',
  '/releases',
];

const VALID_HOSTNAME_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const VALID_ALPHA_TLD_RE = /\.[a-z]{2,24}$/;

const SENSITIVE_ENV_NAME_RE =
  /(?:^|_)(?:KEY|KEYS|SECRET|SECRETS|TOKEN|TOKENS|PASSWORD|PASSWD|WEBHOOK|SIGNING|AUTH|CREDENTIAL|CREDENTIALS|JWT|OAUTH|ENCRYPTION|PRIVATE|HMAC|DSN)(?:_|$)|DATABASE_URL|DB_URL|API_KEY|CONNECTION_STRING|CONN_STR/;

const WRITE_TOOL_VERB_RE =
  /(?:^|_|-|\.)(?:apply|delete|remove|build|create|update|execute|exec|run|write|set|put|post|patch|send|ensure|upsert|save|publish|archive|cancel|continue|mutate|revoke|approve|deploy|import|trigger|launch|reset|rotate|modify|destroy)(?:$|_|-|\.)/i;
const READ_TOOL_VERB_RE =
  /(?:^|_|-|\.)(?:get|list|read|search|find|status|plan|preview|describe|check|whoami|inspect|fetch|query|count|summary|history|export|diff|changelog|snapshot)(?:$|_|-|\.)/i;

export interface ExtractArchitectureOptions {
  /** Optional allowlist of repo-relative POSIX paths (used by code/scan.ts). */
  allowedPaths?: ReadonlySet<string>;
  /** Optional async file reader paired with `allowedPaths`. */
  read?: (relPath: string) => Promise<string | undefined>;
  /** Optional pre-loaded files (skips disk traversal; useful for unit tests). */
  files?: readonly SourceFile[];
  /** Optional pre-extracted auth-parity routes to avoid re-scanning route handlers. */
  preExtractedRoutes?: readonly ExtractedRoute[];
  /** Maximum number of files to inspect. Default: 3,000. */
  maxFiles?: number;
  /** Maximum bytes per file. Default: 512 KiB. */
  maxFileBytes?: number;
  /** Maximum directory traversal depth. Default: 24. */
  maxDepth?: number;
  /** Optional abort signal. */
  signal?: AbortSignal;
}

export interface ExtractedArchitectureSnapshot extends ArchSnapshotData {
  snapshot_hash: string;
  summary: ArchSnapshotSummary;
  files_scanned: number;
  files_skipped: number;
  truncated: boolean;
}

function isSafeRelativePosixPath(relPath: string): boolean {
  if (relPath.length === 0 || relPath.length > 1_000 || !relPath.isWellFormed()) return false;
  if (relPath.startsWith('/') || relPath.includes(String.fromCharCode(0))) return false;
  const parts = relPath.split('/');
  return !parts.some(
    (seg) => seg === '' || seg === '.' || seg === '..' || seg.toLowerCase() === '.git'
  );
}

function fileExtLower(relPath: string): string {
  const base = path.posix.basename(relPath).toLowerCase();
  const dot = base.lastIndexOf('.');
  return dot > 0 ? base.slice(dot) : '';
}

function isSupabaseConfigPath(relPath: string): boolean {
  const lower = relPath.toLowerCase();
  return lower === 'supabase/config.toml' || lower.endsWith('/supabase/config.toml');
}

function isArchCandidatePath(relPath: string): boolean {
  if (!isSafeRelativePosixPath(relPath)) return false;
  if (isTestOrFixturePath(relPath) || isStaticAnalysisRulePath(relPath)) return false;
  if (isSupabaseConfigPath(relPath)) return true;
  const ext = fileExtLower(relPath);
  return ext === '.sql' || SOURCE_CODE_EXTS.has(ext);
}

async function readBoundedRegularFile(
  absPath: string,
  maxBytes: number
): Promise<string | undefined> {
  const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let handle;
  try {
    handle = await open(absPath, flags);
  } catch {
    return undefined;
  }
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > maxBytes) return undefined;
    const buf = Buffer.alloc(info.size);
    let offset = 0;
    while (offset < info.size) {
      const { bytesRead } = await handle.read(buf, offset, info.size - offset, offset);
      if (bytesRead <= 0) break;
      offset += bytesRead;
    }
    const slice = offset === info.size ? buf : buf.subarray(0, offset);
    if (slice.includes(0)) return undefined;
    return slice.toString('utf8');
  } catch {
    return undefined;
  } finally {
    await handle.close();
  }
}

async function collectFiles(
  rootDir: string,
  options: ExtractArchitectureOptions
): Promise<{ files: SourceFile[]; skipped: number; truncated: boolean }> {
  const maxFiles = Math.max(1, options.maxFiles ?? ARCH_MAX_FILES);
  const maxFileBytes = Math.max(1_024, options.maxFileBytes ?? ARCH_MAX_FILE_BYTES);
  const maxDepth = Math.max(1, options.maxDepth ?? ARCH_MAX_DEPTH);

  if (options.files !== undefined) {
    const out: SourceFile[] = [];
    let skipped = 0;
    let truncated = false;
    const sorted = [...options.files].sort((a, b) =>
      a.path < b.path ? -1 : a.path > b.path ? 1 : 0
    );
    for (const file of sorted) {
      if (options.signal?.aborted) throw new Error('architecture snapshot extraction aborted');
      if (!isArchCandidatePath(file.path)) {
        skipped += 1;
        continue;
      }
      if (Buffer.byteLength(file.content, 'utf8') > maxFileBytes) {
        skipped += 1;
        continue;
      }
      if (isStaticAnalysisRuleContent(file.path, file.content)) {
        skipped += 1;
        continue;
      }
      if (out.length >= maxFiles) {
        truncated = true;
        break;
      }
      out.push(file);
    }
    return { files: out, skipped, truncated };
  }

  if (options.allowedPaths !== undefined && options.read !== undefined) {
    const out: SourceFile[] = [];
    let skipped = 0;
    let truncated = false;
    const sorted = [...options.allowedPaths].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    for (const relPath of sorted) {
      if (options.signal?.aborted) throw new Error('architecture snapshot extraction aborted');
      if (!isArchCandidatePath(relPath)) {
        skipped += 1;
        continue;
      }
      if (out.length >= maxFiles) {
        truncated = true;
        break;
      }
      const content = await options.read(relPath);
      if (
        content === undefined ||
        Buffer.byteLength(content, 'utf8') > maxFileBytes ||
        isStaticAnalysisRuleContent(relPath, content)
      ) {
        skipped += 1;
        continue;
      }
      out.push({ path: relPath, content });
    }
    return { files: out, skipped, truncated };
  }

  const files: SourceFile[] = [];
  let skipped = 0;
  let truncated = false;
  const resolvedRoot = path.resolve(rootDir);

  const walk = async (absDir: string, relDir: string, depth: number): Promise<void> => {
    if (options.signal?.aborted) throw new Error('architecture snapshot extraction aborted');
    if (depth > maxDepth || truncated) return;
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      skipped += 1;
      return;
    }
    entries.sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));

    for (const entry of entries) {
      if (options.signal?.aborted) throw new Error('architecture snapshot extraction aborted');
      if (entry.isSymbolicLink()) {
        skipped += 1;
        continue;
      }
      const relPath = relDir === '' ? entry.name : `${relDir}/${entry.name}`;
      if (!isSafeRelativePosixPath(relPath)) {
        skipped += 1;
        continue;
      }
      const absPath = path.resolve(absDir, entry.name);
      if (!absPath.startsWith(`${resolvedRoot}${path.sep}`)) {
        skipped += 1;
        continue;
      }

      if (entry.isDirectory()) {
        if (SKIPPED_DIRS.has(entry.name.toLowerCase())) continue;
        await walk(absPath, relPath, depth + 1);
        if (truncated) return;
        continue;
      }

      if (!entry.isFile()) continue;
      if (!isArchCandidatePath(relPath)) continue;

      if (files.length >= maxFiles) {
        truncated = true;
        return;
      }

      const content = await readBoundedRegularFile(absPath, maxFileBytes);
      if (content === undefined || isStaticAnalysisRuleContent(relPath, content)) {
        skipped += 1;
        continue;
      }
      files.push({ path: relPath, content });
    }
  };

  await walk(resolvedRoot, '', 0);
  return { files, skipped, truncated };
}

// ---------------------------------------------------------------------------
// Line indexing & comment stripping (linear O(n), preserves line numbers)
// ---------------------------------------------------------------------------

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

/** Strips source comments while keeping string literals and newlines intact. */
function stripCommentsPreservingLines(source: string, hashComments: boolean): string {
  const out: string[] = [];
  let i = 0;
  const n = source.length;
  while (i < n) {
    const ch = source[i] ?? '';
    const next = source[i + 1] ?? '';

    if (ch === "'" || ch === '"' || (!hashComments && ch === '`')) {
      const quote = ch;
      // Python triple quotes
      if (hashComments && next === quote && source[i + 2] === quote) {
        out.push(quote, quote, quote);
        i += 3;
        while (i < n) {
          const c = source[i] ?? '';
          if (c === '\\' && i + 1 < n) {
            out.push(c, source[i + 1] ?? '');
            i += 2;
            continue;
          }
          if (c === quote && source[i + 1] === quote && source[i + 2] === quote) {
            out.push(quote, quote, quote);
            i += 3;
            break;
          }
          out.push(c);
          i += 1;
        }
        continue;
      }
      out.push(quote);
      i += 1;
      while (i < n) {
        const c = source[i] ?? '';
        out.push(c);
        if (c === '\\' && i + 1 < n) {
          out.push(source[i + 1] ?? '');
          i += 2;
          continue;
        }
        i += 1;
        if (c === quote) break;
        if (quote !== '`' && c === '\n') break;
      }
      continue;
    }

    if (hashComments && ch === '#') {
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (!hashComments && ch === '/' && next === '/') {
      while (i < n && source[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }

    if (!hashComments && ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      while (i < n) {
        if (source[i] === '*' && source[i + 1] === '/') {
          out.push(' ', ' ');
          i += 2;
          break;
        }
        out.push(source[i] === '\n' ? '\n' : ' ');
        i += 1;
      }
      continue;
    }

    out.push(ch);
    i += 1;
  }
  return out.join('');
}

// ---------------------------------------------------------------------------
// 1. SQL Tables & RLS Extraction across full ordered migration set
// ---------------------------------------------------------------------------

const SQL_IDENT = '(?:"[^"]{1,120}"|[A-Za-z_][A-Za-z0-9_$]{0,120})';
const SQL_TABLE_REF = `(?:${SQL_IDENT}\\s*\\.\\s*)?${SQL_IDENT}`;

const CREATE_TEMP_TABLE_RE = /^CREATE\s+(?:(?:GLOBAL|LOCAL)\s+)?(?:TEMPORARY|TEMP)\s+TABLE\b/i;
const CREATE_TABLE_RE = new RegExp(
  `^CREATE\\s+(?:UNLOGGED\\s+)?TABLE\\s+(?:IF\\s+NOT\\s+EXISTS\\s+)?(${SQL_TABLE_REF})\\b`,
  'i'
);
const DROP_TABLE_RE = /^DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?(.+?)(?:\s+(?:CASCADE|RESTRICT))?$/i;
const LEADING_TABLE_REF_RE = new RegExp(`^(${SQL_TABLE_REF})\\b`);
const ALTER_TABLE_RE = new RegExp(
  `^ALTER\\s+TABLE\\s+(?:IF\\s+EXISTS\\s+)?(?:ONLY\\s+)?(${SQL_TABLE_REF})\\s+(.+)$`,
  'i'
);
const RENAME_TABLE_RE = new RegExp(`^RENAME\\s+TO\\s+(${SQL_IDENT})\\b`, 'i');
const CREATE_POLICY_RE = new RegExp(
  `^CREATE\\s+POLICY\\s+${SQL_IDENT}\\s+ON\\s+(${SQL_TABLE_REF})\\b`,
  'i'
);
const DROP_POLICY_RE = new RegExp(
  `^DROP\\s+POLICY\\s+(?:IF\\s+EXISTS\\s+)?${SQL_IDENT}\\s+ON\\s+(${SQL_TABLE_REF})\\b`,
  'i'
);

function normalizeSqlTableName(raw: string): string {
  const parts = raw
    .split('.')
    .map((part) =>
      part
        .trim()
        .replace(/^"+|"+$/g, '')
        .toLowerCase()
    )
    .filter((part) => part.length > 0);
  if (parts.length === 2 && parts[0] === 'public') return parts[1] ?? '';
  return parts.join('.');
}

export function extractSqlTablesRls(sqlFiles: readonly SourceFile[]): ArchTableRls[] {
  const sorted = [...sqlFiles].sort((a, b) => (a.path < b.path ? -1 : a.path > b.path ? 1 : 0));
  const tables = new Map<string, ArchTableRls>();

  for (const file of sorted) {
    const statements = splitStatements(file.content);
    for (const stmt of statements) {
      const text = stmt.text;
      if (text.length === 0) continue;

      if (CREATE_TEMP_TABLE_RE.test(text)) continue;

      const createMatch = CREATE_TABLE_RE.exec(text);
      if (createMatch?.[1] !== undefined) {
        const name = normalizeSqlTableName(createMatch[1]);
        if (name.length > 0 && !tables.has(name)) {
          tables.set(name, {
            table_name: name,
            file: file.path,
            rls_enabled: false,
            policy_count: 0,
          });
        }
        continue;
      }

      const dropMatch = DROP_TABLE_RE.exec(text);
      if (dropMatch?.[1] !== undefined) {
        for (const piece of dropMatch[1].split(',')) {
          const ref = LEADING_TABLE_REF_RE.exec(piece.trim());
          if (ref?.[1] !== undefined) {
            tables.delete(normalizeSqlTableName(ref[1]));
          }
        }
        continue;
      }

      const alterMatch = ALTER_TABLE_RE.exec(text);
      if (alterMatch?.[1] !== undefined && alterMatch[2] !== undefined) {
        const name = normalizeSqlTableName(alterMatch[1]);
        const rest = alterMatch[2];
        if (name.length === 0) continue;

        const renameMatch = RENAME_TABLE_RE.exec(rest);
        if (renameMatch?.[1] !== undefined) {
          const existing = tables.get(name);
          const newLeaf = renameMatch[1]
            .trim()
            .replace(/^"+|"+$/g, '')
            .toLowerCase();
          const dotIdx = name.indexOf('.');
          const newName = dotIdx >= 0 ? `${name.slice(0, dotIdx + 1)}${newLeaf}` : newLeaf;
          if (existing && newName.length > 0 && newName !== name) {
            tables.delete(name);
            tables.set(newName, { ...existing, table_name: newName });
          }
          continue;
        }

        const enablesRls = /\bENABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest);
        const disablesRls = /\bDISABLE\s+ROW\s+LEVEL\s+SECURITY\b/i.test(rest);
        if (enablesRls || disablesRls) {
          const existing = tables.get(name) ?? {
            table_name: name,
            file: file.path,
            rls_enabled: false,
            policy_count: 0,
          };
          tables.set(name, {
            ...existing,
            rls_enabled: disablesRls ? false : true,
          });
        }
        continue;
      }

      const createPolicyMatch = CREATE_POLICY_RE.exec(text);
      if (createPolicyMatch?.[1] !== undefined) {
        const name = normalizeSqlTableName(createPolicyMatch[1]);
        if (name.length === 0) continue;
        const existing = tables.get(name) ?? {
          table_name: name,
          file: file.path,
          rls_enabled: false,
          policy_count: 0,
        };
        tables.set(name, {
          ...existing,
          policy_count: existing.policy_count + 1,
        });
        continue;
      }

      const dropPolicyMatch = DROP_POLICY_RE.exec(text);
      if (dropPolicyMatch?.[1] !== undefined) {
        const name = normalizeSqlTableName(dropPolicyMatch[1]);
        const existing = tables.get(name);
        if (existing) {
          tables.set(name, {
            ...existing,
            policy_count: Math.max(0, existing.policy_count - 1),
          });
        }
      }
    }
  }

  return [...tables.values()]
    .sort((a, b) => (a.table_name < b.table_name ? -1 : a.table_name > b.table_name ? 1 : 0))
    .slice(0, MAX_TABLES);
}

// ---------------------------------------------------------------------------
// 2. Outbound Production Domains Extraction
// ---------------------------------------------------------------------------

const HTTPS_URL_RE = /https:\/\/([A-Za-z0-9.-]{1,253})(?::\d{1,5})?(\/[^\s'"`<>)\]}]{0,200})?/gi;

export function isNoiseOutboundDomain(host: string, urlPath = ''): boolean {
  const lowerHost = host.trim().toLowerCase().replace(/\.$/, '');
  if (!VALID_HOSTNAME_RE.test(lowerHost) || !VALID_ALPHA_TLD_RE.test(lowerHost)) return true;

  for (const noise of NOISE_DOMAIN_EXACT_OR_SUFFIX) {
    if (lowerHost === noise || lowerHost.endsWith('.' + noise)) return true;
  }

  if (lowerHost === 'github.com' || lowerHost === 'docs.github.com') {
    const lowerPath = urlPath.toLowerCase();
    if (lowerHost === 'docs.github.com') return true;
    if (
      lowerPath === '' ||
      lowerPath === '/' ||
      GITHUB_NOISE_PATH_PREFIXES.some((prefix) => lowerPath.startsWith(prefix))
    ) {
      return true;
    }
  }

  return false;
}

function extractOutboundDomainsFromCode(
  filePath: string,
  strippedCode: string,
  starts: readonly number[],
  seen: Map<string, ArchOutboundDomain>
): void {
  HTTPS_URL_RE.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = HTTPS_URL_RE.exec(strippedCode)) !== null) {
    const rawHost = match[1] ?? '';
    const urlPath = match[2] ?? '';
    const domain = rawHost.toLowerCase().replace(/\.$/, '');
    if (isNoiseOutboundDomain(domain, urlPath)) continue;
    if (!seen.has(domain)) {
      if (seen.size >= MAX_DOMAINS) return;
      seen.set(domain, {
        domain,
        file: filePath,
        line: lineAt(starts, match.index),
      });
    }
  }
}

// ---------------------------------------------------------------------------
// 3. MCP Tool Surface Extraction
// ---------------------------------------------------------------------------

function inferWriteCapable(name: string, contextBlock: string): boolean {
  if (
    /\breadOnlyHint\s*[:=]\s*(?:true|True)\b/.test(contextBlock) ||
    /\bread_only\s*[:=]\s*(?:true|True)\b/.test(contextBlock) ||
    /\bwrite\s*[:=]\s*(?:false|False)\b/.test(contextBlock) ||
    /\baccess\s*:\s*['"]read['"]/.test(contextBlock)
  ) {
    return false;
  }
  if (
    /\bwrite\s*[:=]\s*(?:true|True)\b/.test(contextBlock) ||
    /\bdestructiveHint\s*[:=]\s*(?:true|True)\b/.test(contextBlock) ||
    /\breadOnlyHint\s*[:=]\s*(?:false|False)\b/.test(contextBlock) ||
    /\baccess\s*:\s*['"]write['"]/.test(contextBlock)
  ) {
    return true;
  }
  if (READ_TOOL_VERB_RE.test(name) && !WRITE_TOOL_VERB_RE.test(name)) return false;
  return WRITE_TOOL_VERB_RE.test(name);
}

function sliceBalanced(
  text: string,
  openIdx: number,
  openCh: string,
  closeCh: string,
  maxLen: number
): string {
  if (text[openIdx] !== openCh) return '';
  let depth = 0;
  const end = Math.min(text.length, openIdx + maxLen);
  let i = openIdx;
  while (i < end) {
    const ch = text[i] ?? '';
    if (ch === "'" || ch === '"' || ch === '`') {
      const q = ch;
      i += 1;
      while (i < end) {
        if (text[i] === '\\') {
          i += 2;
          continue;
        }
        if (text[i] === q) {
          i += 1;
          break;
        }
        i += 1;
      }
      continue;
    }
    if (ch === openCh) depth += 1;
    else if (ch === closeCh) {
      depth -= 1;
      if (depth === 0) return text.slice(openIdx, i + 1);
    }
    i += 1;
  }
  return text.slice(openIdx, end);
}

const REGISTER_TOOL_RE = /\bregisterTool\s*\(\s*(['"`])([A-Za-z0-9_.:/-]{1,120})\1/g;
const SERVER_TOOL_RE =
  /\b(?:server|mcp|mcpServer|mcp_server)\s*\.\s*tool\s*\(\s*(['"`])([A-Za-z0-9_.:/-]{1,120})\1/g;
const DEFINE_CAPABILITY_RE = /\bdefineCapability\s*\(\s*\{/g;
const PY_MCP_TOOL_RE =
  /@(?:mcp|server|fastmcp)\s*\.\s*tool(?:\s*\(([^)]{0,400})\))?(?:\s*\n\s*@[A-Za-z0-9_.]+\b[^\n]*)*\s*\n\s*(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]{0,120})\s*\(/g;

function recordMcpTool(seen: Map<string, ArchMcpTool>, tool: ArchMcpTool): void {
  const existing = seen.get(tool.name);
  if (!existing) {
    if (seen.size >= MAX_MCP_TOOLS) return;
    seen.set(tool.name, tool);
  } else if (tool.write_capable && !existing.write_capable) {
    seen.set(tool.name, { ...existing, write_capable: true });
  }
}

function extractMcpToolsFromCode(
  filePath: string,
  ext: string,
  strippedCode: string,
  starts: readonly number[],
  seen: Map<string, ArchMcpTool>
): void {
  if (ext === '.py') {
    PY_MCP_TOOL_RE.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = PY_MCP_TOOL_RE.exec(strippedCode)) !== null) {
      const decArgs = match[1] ?? '';
      const fnName = match[2] ?? '';
      const explicitName = /\bname\s*=\s*['"]([A-Za-z0-9_.:/-]{1,120})['"]/.exec(decArgs)?.[1];
      const name = explicitName ?? fnName;
      if (!name) continue;
      recordMcpTool(seen, {
        name,
        file: filePath,
        line: lineAt(starts, match.index),
        write_capable: inferWriteCapable(name, decArgs),
      });
    }
    return;
  }

  for (const re of [REGISTER_TOOL_RE, SERVER_TOOL_RE]) {
    re.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = re.exec(strippedCode)) !== null) {
      const name = match[2] ?? '';
      if (!name) continue;
      const openParen = strippedCode.indexOf('(', match.index);
      const callBlock =
        openParen >= 0 ? sliceBalanced(strippedCode, openParen, '(', ')', 2_000) : '';
      recordMcpTool(seen, {
        name,
        file: filePath,
        line: lineAt(starts, match.index),
        write_capable: inferWriteCapable(name, callBlock),
      });
    }
  }

  DEFINE_CAPABILITY_RE.lastIndex = 0;
  let capMatch: RegExpExecArray | null;
  while ((capMatch = DEFINE_CAPABILITY_RE.exec(strippedCode)) !== null) {
    const openBrace = strippedCode.indexOf('{', capMatch.index);
    if (openBrace < 0) continue;
    const objBlock = sliceBalanced(strippedCode, openBrace, '{', '}', 4_000);
    const name = /\bname\s*:\s*(['"`])([A-Za-z0-9_.:/-]{1,120})\1/.exec(objBlock)?.[2];
    if (!name) continue;
    // Skip capabilities explicitly excluded from MCP exposure.
    if (/\bmcp\s*:\s*false\b/.test(objBlock) || /\baccountOnly\s*:\s*true\b/.test(objBlock)) {
      continue;
    }
    const writeCapable = /\bwrite\s*:\s*true\b/.test(objBlock);
    recordMcpTool(seen, {
      name,
      file: filePath,
      line: lineAt(starts, capMatch.index),
      write_capable: writeCapable,
    });
  }
}

// ---------------------------------------------------------------------------
// 4. Sensitive Environment Variable Names (NAMES ONLY, NEVER VALUES)
// ---------------------------------------------------------------------------

const ENV_PATTERNS: readonly { re: RegExp; groups: readonly number[] }[] = [
  {
    re: /\b(?:process|Bun)\s*\.\s*env\s*(?:\.\s*([A-Z][A-Z0-9_]{1,127})\b|\[\s*(['"])([A-Z][A-Z0-9_]{1,127})\2\s*\])/g,
    groups: [1, 3],
  },
  {
    re: /\bimport\s*\.\s*meta\s*\.\s*env\s*\.\s*([A-Z][A-Z0-9_]{1,127})\b/g,
    groups: [1],
  },
  {
    re: /\bDeno\s*\.\s*env\s*\.\s*get\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,127})\1\s*\)/g,
    groups: [2],
  },
  {
    re: /\bos\s*\.\s*(?:environ\s*(?:\[\s*(['"])([A-Z][A-Z0-9_]{1,127})\1\s*\]|\.\s*get\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,127})\3)|getenv\s*\(\s*(['"])([A-Z][A-Z0-9_]{1,127})\5)/g,
    groups: [2, 4, 6],
  },
  {
    re: /\b(?:std\s*::\s*)?env\s*::\s*var(?:_os)?\s*\(\s*"([A-Z][A-Z0-9_]{1,127})"\s*\)/g,
    groups: [1],
  },
  {
    re: /\bos\s*\.\s*(?:Getenv|LookupEnv)\s*\(\s*"([A-Z][A-Z0-9_]{1,127})"\s*\)/g,
    groups: [1],
  },
];

export function isSensitiveEnvVarName(name: string): boolean {
  if (!/^[A-Z][A-Z0-9_]{1,127}$/.test(name)) return false;
  return SENSITIVE_ENV_NAME_RE.test(name);
}

function extractSensitiveEnvNamesFromCode(
  filePath: string,
  strippedCode: string,
  starts: readonly number[],
  seen: Map<string, ArchEnvSecret>
): void {
  for (const { re, groups } of ENV_PATTERNS) {
    re.lastIndex = 0;
    let match: RegExpExecArray | null;
    while ((match = re.exec(strippedCode)) !== null) {
      let name = '';
      for (const idx of groups) {
        const candidate = match[idx];
        if (candidate !== undefined && candidate.length > 0) {
          name = candidate;
          break;
        }
      }
      if (!isSensitiveEnvVarName(name)) continue;
      if (!seen.has(name)) {
        if (seen.size >= MAX_ENV_SECRETS) return;
        seen.set(name, {
          name,
          file: filePath,
          line: lineAt(starts, match.index),
        });
      }
    }
  }
}

// ---------------------------------------------------------------------------
// Main Extractor Entrypoint
// ---------------------------------------------------------------------------

function mapExtractedRoutes(extracted: readonly ExtractedRoute[]): ArchRoute[] {
  return extracted
    .map((r) => ({
      method: r.method.toUpperCase(),
      path: r.path,
      file: r.file,
      line: Math.max(1, r.line),
      auth_guarded: r.authGuards.length > 0 || r.roleGuards.length > 0,
    }))
    .slice(0, MAX_ROUTES);
}

/**
 * Extracts a deterministic Living Architecture Security Snapshot from `rootDir` (or pre-loaded files).
 * Strictly bounded (default 3,000 files, 512 KiB/file), symlink-safe, and read-only.
 */
export async function extractArchitectureSnapshot(
  rootDir: string,
  options: ExtractArchitectureOptions = {}
): Promise<ExtractedArchitectureSnapshot> {
  const { files, skipped, truncated } = await collectFiles(rootDir, options);

  const sqlFiles: SourceFile[] = [];
  const routeFiles: SourceFile[] = [];
  const domainsSeen = new Map<string, ArchOutboundDomain>();
  const mcpSeen = new Map<string, ArchMcpTool>();
  const envSeen = new Map<string, ArchEnvSecret>();

  for (const file of files) {
    if (options.signal?.aborted) throw new Error('architecture snapshot extraction aborted');
    const ext = fileExtLower(file.path);
    if (ext === '.sql') {
      sqlFiles.push(file);
      continue;
    }
    if (isSupabaseConfigPath(file.path)) {
      routeFiles.push(file);
      continue;
    }
    if (ROUTE_EXTS.has(ext)) {
      routeFiles.push(file);
    }
    if (SOURCE_CODE_EXTS.has(ext)) {
      const stripped = stripCommentsPreservingLines(file.content, HASH_COMMENT_EXTS.has(ext));
      const starts = buildLineStarts(stripped);
      extractOutboundDomainsFromCode(file.path, stripped, starts, domainsSeen);
      extractMcpToolsFromCode(file.path, ext, stripped, starts, mcpSeen);
      extractSensitiveEnvNamesFromCode(file.path, stripped, starts, envSeen);
    }
  }

  const rawRoutes =
    options.preExtractedRoutes !== undefined
      ? mapExtractedRoutes(options.preExtractedRoutes)
      : mapExtractedRoutes(extractRoutes(routeFiles, { includeTests: false }));

  const tables_rls = extractSqlTablesRls(sqlFiles);

  const canonical = canonicalizeArchitectureSnapshot({
    routes: rawRoutes,
    tables_rls,
    outbound_domains: [...domainsSeen.values()],
    mcp_tools: [...mcpSeen.values()],
    env_secrets: [...envSeen.values()],
  });

  const snapshot_hash = createHash('sha256')
    .update(canonicalArchitectureSnapshotJson(canonical))
    .digest('hex');

  const summary = summarizeArchitectureSnapshot(canonical, {
    files_scanned: files.length,
    truncated,
  });

  return {
    ...canonical,
    snapshot_hash,
    summary,
    files_scanned: files.length,
    files_skipped: skipped,
    truncated,
  };
}
