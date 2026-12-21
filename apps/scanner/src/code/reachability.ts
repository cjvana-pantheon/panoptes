// Deterministic, zero-LLM static package reachability analyzer for SCA findings.
//
// Builds a bounded, symlink-safe `RepoImportIndex` once per branch checkout across four ecosystems
// (JS/TS, Python, Go, Rust) and parses manifest declarations (`package.json`, `pyproject.toml`,
// `requirements*.txt`, `go.mod`, `Cargo.toml`) using pure static token/regex scanning:
// - ZERO code execution
// - ZERO network access
// - ZERO LLM calls
// - FAIL-CLOSED: never auto-closes, auto-suppresses, or drops any finding.

import { lstat, readFile, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import { parse as parseToml } from 'smol-toml';
import {
  type FindingReachability,
  type FindingReachabilityImportSite,
  REACHABILITY_MAX_IMPORT_SITES,
  REACHABILITY_PACKAGE_MAX,
  REACHABILITY_PATH_MAX,
  REACHABILITY_RATIONALE_MAX,
  type ReachabilityEcosystem,
  type ReachabilityImportScope,
  findingReachabilitySchema,
} from '@panoptes/core';
import { isTestOrFixturePath, normalizeClassificationPath } from './classification.js';

/** Maximum number of source files scanned per repository checkout. */
export const REACHABILITY_MAX_FILES = 4_000;
/** Maximum size (in bytes) of any single file read during static reachability indexing. */
export const REACHABILITY_MAX_FILE_BYTES = 512 * 1024;
/** Maximum number of manifest files parsed per repository checkout. */
export const REACHABILITY_MAX_MANIFESTS = 500;

/** Directory names skipped during static reachability traversal (lowercase). */
export const REACHABILITY_SKIPPED_DIRS: ReadonlySet<string> = new Set([
  '.git',
  'node_modules',
  'vendor',
  'dist',
  'build',
  'target',
  '.venv',
  '__pycache__',
]);

const JS_TS_EXTENSIONS: ReadonlySet<string> = new Set([
  '.js',
  '.mjs',
  '.cjs',
  '.ts',
  '.mts',
  '.cts',
  '.jsx',
  '.tsx',
]);

const NODE_BUILTINS: ReadonlySet<string> = new Set([
  'assert',
  'async_hooks',
  'buffer',
  'child_process',
  'cluster',
  'console',
  'constants',
  'crypto',
  'dgram',
  'diagnostics_channel',
  'dns',
  'domain',
  'events',
  'fs',
  'http',
  'http2',
  'https',
  'inspector',
  'module',
  'net',
  'os',
  'path',
  'perf_hooks',
  'process',
  'punycode',
  'querystring',
  'readline',
  'repl',
  'stream',
  'string_decoder',
  'sys',
  'timers',
  'tls',
  'trace_events',
  'tty',
  'url',
  'util',
  'v8',
  'vm',
  'wasi',
  'worker_threads',
  'zlib',
]);

const RUST_IGNORED_ROOTS: ReadonlySet<string> = new Set([
  'crate',
  'self',
  'super',
  'std',
  'core',
  'alloc',
  'proc_macro',
  'test',
]);

/** Deterministic PyPI distribution-name -> top-level Python import-name alias map. */
export const PYPI_IMPORT_ALIASES: Readonly<Record<string, string>> = Object.freeze({
  pyyaml: 'yaml',
  pillow: 'pil',
  beautifulsoup4: 'bs4',
  'python-jose': 'jose',
  'python-dotenv': 'dotenv',
  pyjwt: 'jwt',
  'scikit-learn': 'sklearn',
  'opencv-python': 'cv2',
  'opencv-python-headless': 'cv2',
  'psycopg2-binary': 'psycopg2',
  cryptography: 'cryptography',
  urllib3: 'urllib3',
  requests: 'requests',
  'python-dateutil': 'dateutil',
  pycryptodome: 'crypto',
  pyopenssl: 'openssl',
  'python-multipart': 'multipart',
  attrs: 'attr',
});

const PY_DEV_GROUP_NAMES: ReadonlySet<string> = new Set([
  'dev',
  'development',
  'test',
  'tests',
  'testing',
  'lint',
  'typing',
  'typecheck',
  'docs',
  'doc',
  'ci',
]);

const REQUIREMENTS_FILE_RE = /^requirements(?:[._-].+)?\.txt$/i;
const REQUIREMENTS_DEV_RE =
  /(?:^|[._-])(?:dev|test|tests|lint|doc|docs|ci|typing)(?:[._-]|\.txt$)/i;

interface EcosystemManifestSet {
  hasManifest: boolean;
  direct: Set<string>;
  dev: Set<string>;
}

/** Bounded, deterministic in-memory import and manifest index for one repository checkout. */
export interface RepoImportIndex {
  readonly filesScanned: number;
  readonly manifestsParsed: number;
  readonly skippedSymlinks: number;
  readonly truncated: boolean;
  readonly imports: {
    readonly npm: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly pypi: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly go: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly cargo: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
  };
  readonly manifests: {
    readonly npm: EcosystemManifestSet;
    readonly pypi: EcosystemManifestSet;
    readonly go: EcosystemManifestSet;
    readonly cargo: EcosystemManifestSet;
  };
}

export interface BuildRepoImportIndexOptions {
  readonly maxFiles?: number;
  readonly maxFileBytes?: number;
  readonly signal?: AbortSignal;
}

function sanitizeText(raw: string, maxLen: number): string {
  const cleaned = raw
    .replaceAll('\0', '')
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const safe = cleaned.isWellFormed() ? cleaned : cleaned.toWellFormed();
  if (safe.length <= maxLen) return safe;
  let kept = safe.slice(0, maxLen);
  const last = kept.charCodeAt(kept.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) kept = kept.slice(0, -1);
  return kept;
}

function buildLineStarts(text: string): number[] {
  const starts = [0];
  for (let i = 0; i < text.length; i += 1) {
    if (text.charCodeAt(i) === 10) starts.push(i + 1);
  }
  return starts;
}

function lineAtOffset(lineStarts: readonly number[], offset: number): number {
  let lo = 0;
  let hi = lineStarts.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >> 1;
    const start = lineStarts[mid] ?? 0;
    if (start <= offset) lo = mid + 1;
    else hi = mid - 1;
  }
  return Math.max(1, hi + 1);
}

/**
 * Normalizes a JS/TS module specifier into a canonical npm package name:
 * - `@scope/pkg/subpath` -> `@scope/pkg`
 * - `pkg/subpath` -> `pkg`
 * - Ignores relative (`./`, `../`), absolute (`/`), path aliases (`@/`), `node:*`, URL schemes,
 *   subpath imports (`#...`), and bare Node.js built-ins.
 */
export function normalizeNpmSpecifier(raw: string): string | null {
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed.length > REACHABILITY_PACKAGE_MAX) return null;
  if (
    trimmed.startsWith('.') ||
    trimmed.startsWith('/') ||
    trimmed.startsWith('#') ||
    trimmed.startsWith('~')
  ) {
    return null;
  }
  if (trimmed.includes(':') || /[\s'"\\]/.test(trimmed)) return null;

  if (trimmed.startsWith('@')) {
    const parts = trimmed.split('/');
    const scope = parts[0] ?? '';
    const pkg = parts[1] ?? '';
    if (scope.length < 2 || pkg === '') return null;
    const canonical = `${scope}/${pkg}`.toLowerCase();
    return canonical.length <= REACHABILITY_PACKAGE_MAX ? canonical : null;
  }

  const slash = trimmed.indexOf('/');
  const pkg = (slash >= 0 ? trimmed.slice(0, slash) : trimmed).toLowerCase();
  if (pkg === '' || NODE_BUILTINS.has(pkg)) return null;
  return pkg.length <= REACHABILITY_PACKAGE_MAX ? pkg : null;
}

/** Normalizes a PyPI distribution name for manifest matching (PEP 503 underscore canonical). */
export function normalizePypiManifestKey(raw: string): string {
  const withoutExtras = raw.split('[')[0] ?? raw;
  return withoutExtras
    .trim()
    .toLowerCase()
    .replace(/[-_.]+/g, '_');
}

/** Maps a PyPI distribution name to its expected top-level Python import module name. */
export function normalizePypiImportName(raw: string): string {
  const withoutExtras = (raw.split('[')[0] ?? raw).trim().toLowerCase();
  const hyphenForm = withoutExtras.replace(/_/g, '-');
  const alias = PYPI_IMPORT_ALIASES[withoutExtras] ?? PYPI_IMPORT_ALIASES[hyphenForm];
  if (alias !== undefined) return alias;
  return withoutExtras.replace(/[-.]+/g, '_');
}

/** Normalizes a Cargo crate name to its Rust identifier form (`-` -> `_`, lowercase). */
export function normalizeCargoCrateName(raw: string): string {
  return raw.trim().toLowerCase().replaceAll('-', '_');
}

interface RawImportHit {
  readonly pkg: string;
  readonly line: number;
}

type JsTokenKind = 'ident' | 'string' | 'punct';
interface JsToken {
  readonly kind: JsTokenKind;
  readonly value: string;
  readonly line: number;
}

function isIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95 || code === 36;
}

function isIdentPart(code: number): boolean {
  return isIdentStart(code) || (code >= 48 && code <= 57);
}

/**
 * Linear-time JS/TS tokenizer that skips comments and template interpolations without regex
 * backtracking, preserving exact 1-based line numbers for every token.
 */
function tokenizeJsTs(text: string): JsToken[] {
  const tokens: JsToken[] = [];
  const len = text.length;
  let i = 0;
  let line = 1;

  while (i < len) {
    const ch = text.charCodeAt(i);
    // Whitespace
    if (ch === 10) {
      line += 1;
      i += 1;
      continue;
    }
    if (ch === 32 || ch === 9 || ch === 13 || ch === 12 || ch === 11) {
      i += 1;
      continue;
    }
    // Line comment //
    if (ch === 47 && text.charCodeAt(i + 1) === 47) {
      i += 2;
      while (i < len && text.charCodeAt(i) !== 10) i += 1;
      continue;
    }
    // Block comment /* ... */
    if (ch === 47 && text.charCodeAt(i + 1) === 42) {
      i += 2;
      while (i < len) {
        if (text.charCodeAt(i) === 10) line += 1;
        if (text.charCodeAt(i) === 42 && text.charCodeAt(i + 1) === 47) {
          i += 2;
          break;
        }
        i += 1;
      }
      continue;
    }
    // Regex literal /.../ after expression-starting tokens so /`/ never opens a template literal
    if (ch === 47) {
      const prevTok = tokens[tokens.length - 1];
      const canStartRegex =
        prevTok === undefined ||
        (prevTok.kind === 'punct' &&
          prevTok.value !== ')' &&
          prevTok.value !== '}' &&
          prevTok.value !== '.') ||
        (prevTok.kind === 'ident' && (prevTok.value === 'return' || prevTok.value === 'case'));
      if (canStartRegex) {
        let j = i + 1;
        let inClass = false;
        let escaped = false;
        let closed = false;
        while (j < len) {
          const c = text.charCodeAt(j);
          if (c === 10) break;
          if (escaped) {
            escaped = false;
            j += 1;
            continue;
          }
          if (c === 92) {
            escaped = true;
            j += 1;
            continue;
          }
          if (c === 91) inClass = true;
          else if (c === 93) inClass = false;
          else if (c === 47 && !inClass) {
            closed = true;
            j += 1;
            break;
          }
          j += 1;
        }
        if (closed) {
          tokens.push({ kind: 'punct', value: '/', line });
          i = j;
          continue;
        }
      }
    }
    // Single or double quoted string
    if (ch === 39 || ch === 34) {
      const quote = ch;
      const startLine = line;
      i += 1;
      let val = '';
      let escaped = false;
      while (i < len) {
        const c = text.charCodeAt(i);
        if (c === 10) {
          line += 1;
          i += 1;
          break;
        }
        if (escaped) {
          val += text[i] ?? '';
          escaped = false;
          i += 1;
          continue;
        }
        if (c === 92) {
          escaped = true;
          i += 1;
          continue;
        }
        if (c === quote) {
          i += 1;
          break;
        }
        val += text[i] ?? '';
        i += 1;
      }
      tokens.push({ kind: 'string', value: val, line: startLine });
      continue;
    }
    // Template literal `...` (plain static template literals emit as string; interpolated skipped)
    if (ch === 96) {
      const startLine = line;
      i += 1;
      let val = '';
      let hasExpr = false;
      let escaped = false;
      while (i < len) {
        const c = text.charCodeAt(i);
        if (c === 10) line += 1;
        if (escaped) {
          val += text[i] ?? '';
          escaped = false;
          i += 1;
          continue;
        }
        if (c === 92) {
          escaped = true;
          i += 1;
          continue;
        }
        if (c === 36 && text.charCodeAt(i + 1) === 123) {
          hasExpr = true;
          // Skip until matching closing brace (bounded flat scan).
          let depth = 1;
          i += 2;
          while (i < len && depth > 0) {
            const inner = text.charCodeAt(i);
            if (inner === 10) line += 1;
            else if (inner === 123) depth += 1;
            else if (inner === 125) depth -= 1;
            i += 1;
          }
          continue;
        }
        if (c === 96) {
          i += 1;
          break;
        }
        if (!hasExpr && val.length <= REACHABILITY_PACKAGE_MAX + 1) {
          val += text[i] ?? '';
        }
        i += 1;
      }
      if (!hasExpr) {
        tokens.push({ kind: 'string', value: val, line: startLine });
      } else {
        tokens.push({ kind: 'punct', value: '`', line: startLine });
      }
      continue;
    }
    // Identifier
    if (isIdentStart(ch)) {
      const start = i;
      const startLine = line;
      i += 1;
      while (i < len && isIdentPart(text.charCodeAt(i))) i += 1;
      tokens.push({ kind: 'ident', value: text.slice(start, i), line: startLine });
      continue;
    }
    // Punctuation of interest
    const sym = text[i] ?? '';
    if (
      sym === '(' ||
      sym === ')' ||
      sym === '{' ||
      sym === '}' ||
      sym === ';' ||
      sym === ',' ||
      sym === '.' ||
      sym === '*' ||
      sym === '=' ||
      sym === ':' ||
      sym === '[' ||
      sym === '!' ||
      sym === '?'
    ) {
      tokens.push({ kind: 'punct', value: sym, line });
    }
    i += 1;
  }

  return tokens;
}

/**
 * Extracts static JS/TS package imports (`import ... from`, `export ... from`, side-effect
 * `import 'pkg'`, dynamic `import('pkg')`, and CJS `require('pkg')`).
 */
export function extractJsTsImports(text: string): RawImportHit[] {
  const tokens = tokenizeJsTs(text);
  const hits: RawImportHit[] = [];

  for (let i = 0; i < tokens.length; i += 1) {
    const tok = tokens[i];
    if (tok === undefined || tok.kind !== 'ident') continue;
    const prev = i > 0 ? tokens[i - 1] : undefined;
    if (prev?.kind === 'punct' && prev.value === '.') continue;

    if (tok.value === 'require') {
      const open = tokens[i + 1];
      const spec = tokens[i + 2];
      const close = tokens[i + 3];
      if (
        open?.kind === 'punct' &&
        open.value === '(' &&
        spec?.kind === 'string' &&
        close?.kind === 'punct' &&
        close.value === ')'
      ) {
        const pkg = normalizeNpmSpecifier(spec.value);
        if (pkg !== null) hits.push({ pkg, line: tok.line });
        i += 3;
      }
      continue;
    }

    if (tok.value === 'import') {
      const next = tokens[i + 1];
      if (next === undefined) continue;
      // Dynamic import('pkg') or import('pkg', { with: ... })
      if (next.kind === 'punct' && next.value === '(') {
        const spec = tokens[i + 2];
        const after = tokens[i + 3];
        if (
          spec?.kind === 'string' &&
          after?.kind === 'punct' &&
          (after.value === ')' || after.value === ',')
        ) {
          const pkg = normalizeNpmSpecifier(spec.value);
          if (pkg !== null) hits.push({ pkg, line: tok.line });
          i += 3;
        }
        continue;
      }
      // Side-effect import 'pkg'
      if (next.kind === 'string') {
        const pkg = normalizeNpmSpecifier(next.value);
        if (pkg !== null) hits.push({ pkg, line: tok.line });
        i += 1;
        continue;
      }
      // Static import ... from 'pkg'
      let braceDepth = 0;
      const limit = Math.min(tokens.length, i + 400);
      for (let j = i + 1; j < limit; j += 1) {
        const cur = tokens[j];
        if (cur === undefined) break;
        if (cur.kind === 'punct') {
          if (cur.value === '{') braceDepth += 1;
          else if (cur.value === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (cur.value === ';' && braceDepth === 0) break;
        } else if (cur.kind === 'ident' && braceDepth === 0) {
          if (cur.value === 'from') {
            const spec = tokens[j + 1];
            if (spec?.kind === 'string') {
              const pkg = normalizeNpmSpecifier(spec.value);
              if (pkg !== null) hits.push({ pkg, line: tok.line });
              i = j + 1;
            }
            break;
          }
          if (cur.value === 'import' || cur.value === 'export') {
            break;
          }
        }
      }
      continue;
    }

    if (tok.value === 'export') {
      let j = i + 1;
      if (tokens[j]?.kind === 'ident' && tokens[j]?.value === 'type') j += 1;
      const starter = tokens[j];
      if (starter?.kind !== 'punct' || (starter.value !== '*' && starter.value !== '{')) {
        continue;
      }
      let braceDepth = 0;
      const limit = Math.min(tokens.length, i + 400);
      for (; j < limit; j += 1) {
        const cur = tokens[j];
        if (cur === undefined) break;
        if (cur.kind === 'punct') {
          if (cur.value === '{') braceDepth += 1;
          else if (cur.value === '}') braceDepth = Math.max(0, braceDepth - 1);
          else if (cur.value === ';' && braceDepth === 0) break;
        } else if (cur.kind === 'ident' && braceDepth === 0) {
          if (cur.value === 'from') {
            const spec = tokens[j + 1];
            if (spec?.kind === 'string') {
              const pkg = normalizeNpmSpecifier(spec.value);
              if (pkg !== null) hits.push({ pkg, line: tok.line });
              i = j + 1;
            }
            break;
          }
          if (cur.value === 'import' || cur.value === 'export') {
            break;
          }
        }
      }
    }
  }

  return hits;
}

const PY_FROM_RE = /^from\s+([A-Za-z0-9_.]+)\s+import\b/;
const PY_IMPORT_RE = /^import\s+(.+)$/;
const PY_MODULE_RE = /^([A-Za-z_][A-Za-z0-9_]*)/;

/**
 * Extracts static Python imports (`import pkg`, `import a, b as c`, `from pkg.sub import ...`)
 * while ignoring comments, triple-quoted strings, and relative imports (`from . import ...`).
 */
export function extractPythonImports(text: string): RawImportHit[] {
  const hits: RawImportHit[] = [];
  const lines = text.split('\n');
  let tripleQuote: '"""' | "'''" | null = null;

  for (let idx = 0; idx < lines.length; idx += 1) {
    const rawLine = lines[idx] ?? '';
    const lineNo = idx + 1;

    // Strip inline comments and track triple-quoted string state linearly.
    let code = '';
    let i = 0;
    let inSingle = false;
    let inDouble = false;
    while (i < rawLine.length) {
      const ch = rawLine[i] ?? '';
      if (tripleQuote !== null) {
        if (rawLine.startsWith(tripleQuote, i)) {
          tripleQuote = null;
          i += 3;
          continue;
        }
        if (ch === '\\') {
          i += 2;
          continue;
        }
        i += 1;
        continue;
      }
      if (!inSingle && !inDouble) {
        if (rawLine.startsWith('"""', i)) {
          tripleQuote = '"""';
          i += 3;
          continue;
        }
        if (rawLine.startsWith("'''", i)) {
          tripleQuote = "'''";
          i += 3;
          continue;
        }
        if (ch === '#') break;
        if (ch === "'") inSingle = true;
        else if (ch === '"') inDouble = true;
        code += ch;
        i += 1;
        continue;
      }
      if (ch === '\\') {
        i += 2;
        continue;
      }
      if (inSingle && ch === "'") inSingle = false;
      else if (inDouble && ch === '"') inDouble = false;
      i += 1;
    }

    for (const part of code.split(';')) {
      const stmt = part.trim();
      if (stmt === '') continue;

      const fromMatch = PY_FROM_RE.exec(stmt);
      if (fromMatch !== null) {
        const modPath = fromMatch[1] ?? '';
        if (modPath === '' || modPath.startsWith('.')) continue;
        const root = (modPath.split('.')[0] ?? '').toLowerCase();
        if (root !== '' && root !== '__future__') {
          hits.push({ pkg: root, line: lineNo });
        }
        continue;
      }

      const importMatch = PY_IMPORT_RE.exec(stmt);
      if (importMatch !== null) {
        const rest = importMatch[1] ?? '';
        for (const clause of rest.split(',')) {
          const item = clause.trim();
          const m = PY_MODULE_RE.exec(item);
          if (m !== null && m[1] !== undefined) {
            hits.push({ pkg: m[1].toLowerCase(), line: lineNo });
          }
        }
      }
    }
  }

  return hits;
}

/**
 * Strips C-style `//` and `/* ... * /` comments while preserving exact `\n` offsets and string
 * literals (double-quoted and backtick raw strings). Used by Go and Rust static scanners.
 */
function stripCStyleCommentsPreserveLines(
  text: string,
  options: { backtickStrings: boolean; nestedBlockComments: boolean }
): string {
  const out: string[] = [];
  const len = text.length;
  let i = 0;

  while (i < len) {
    const ch = text[i] ?? '';
    const next = text[i + 1] ?? '';
    // Double-quoted string
    if (ch === '"') {
      out.push(ch);
      i += 1;
      while (i < len) {
        const c = text[i] ?? '';
        out.push(c);
        i += 1;
        if (c === '\\' && i < len) {
          out.push(text[i] ?? '');
          i += 1;
          continue;
        }
        if (c === '"') break;
      }
      continue;
    }
    // Go raw backtick string
    if (options.backtickStrings && ch === '`') {
      out.push(ch);
      i += 1;
      while (i < len) {
        const c = text[i] ?? '';
        out.push(c);
        i += 1;
        if (c === '`') break;
      }
      continue;
    }
    // Line comment
    if (ch === '/' && next === '/') {
      out.push(' ', ' ');
      i += 2;
      while (i < len && text[i] !== '\n') {
        out.push(' ');
        i += 1;
      }
      continue;
    }
    // Block comment
    if (ch === '/' && next === '*') {
      out.push(' ', ' ');
      i += 2;
      let depth = 1;
      while (i < len && depth > 0) {
        const c = text[i] ?? '';
        const n = text[i + 1] ?? '';
        if (options.nestedBlockComments && c === '/' && n === '*') {
          depth += 1;
          out.push(' ', ' ');
          i += 2;
          continue;
        }
        if (c === '*' && n === '/') {
          depth -= 1;
          out.push(' ', ' ');
          i += 2;
          continue;
        }
        out.push(c === '\n' ? '\n' : ' ');
        i += 1;
      }
      continue;
    }
    out.push(ch);
    i += 1;
  }

  return out.join('');
}

const GO_IMPORT_BLOCK_RE = /^[ \t]*import\s*\(([^)]*)\)/gm;
const GO_IMPORT_SINGLE_RE =
  /^[ \t]*import\s+(?:[A-Za-z0-9_.]+\s+)?(?:"([^"\r\n]+)"|`([^`\r\n]+)`)/gm;
const GO_QUOTED_PATH_RE = /(?:"([^"\r\n]+)"|`([^`\r\n]+)`)/g;

/**
 * Extracts static Go import paths from single `import "mod/path"` declarations and multiline
 * `import ( ... )` blocks.
 */
export function extractGoImports(text: string): RawImportHit[] {
  const cleaned = stripCStyleCommentsPreserveLines(text, {
    backtickStrings: true,
    nestedBlockComments: false,
  });
  const lineStarts = buildLineStarts(cleaned);
  const hits: RawImportHit[] = [];

  for (const match of cleaned.matchAll(GO_IMPORT_SINGLE_RE)) {
    const rawPath = (match[1] ?? match[2] ?? '').trim();
    if (rawPath === '' || rawPath.startsWith('./') || rawPath.startsWith('../')) continue;
    if (rawPath.length > REACHABILITY_PACKAGE_MAX) continue;
    hits.push({ pkg: rawPath, line: lineAtOffset(lineStarts, match.index ?? 0) });
  }

  for (const block of cleaned.matchAll(GO_IMPORT_BLOCK_RE)) {
    const body = block[1] ?? '';
    const blockStart = (block.index ?? 0) + (block[0]?.indexOf('(') ?? 0) + 1;
    for (const item of body.matchAll(GO_QUOTED_PATH_RE)) {
      const rawPath = (item[1] ?? item[2] ?? '').trim();
      if (rawPath === '' || rawPath.startsWith('./') || rawPath.startsWith('../')) continue;
      if (rawPath.length > REACHABILITY_PACKAGE_MAX) continue;
      const offset = blockStart + (item.index ?? 0);
      hits.push({ pkg: rawPath, line: lineAtOffset(lineStarts, offset) });
    }
  }

  return hits;
}

const RUST_USE_RE =
  /(?:^|[;{}])\s*(?:pub(?:\s*\([^)]*\))?\s+)?use\s+(?:::\s*)?([A-Za-z_][A-Za-z0-9_]*)\s*(?:::|;|\bas\b)/gm;
const RUST_EXTERN_CRATE_RE =
  /(?:^|[;{}])\s*(?:pub(?:\s*\([^)]*\))?\s+)?extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\b/gm;

/**
 * Extracts static Rust crate imports from `use crate_name::...` and `extern crate crate_name`.
 */
export function extractRustImports(text: string): RawImportHit[] {
  const cleaned = stripCStyleCommentsPreserveLines(text, {
    backtickStrings: false,
    nestedBlockComments: true,
  });
  const lineStarts = buildLineStarts(cleaned);
  const hits: RawImportHit[] = [];

  for (const re of [RUST_USE_RE, RUST_EXTERN_CRATE_RE]) {
    for (const match of cleaned.matchAll(re)) {
      const crate = (match[1] ?? '').toLowerCase();
      if (crate === '' || RUST_IGNORED_ROOTS.has(crate)) continue;
      // Locate the keyword offset past any leading delimiter/whitespace.
      const whole = match[0] ?? '';
      const kwPos = Math.max(whole.indexOf('use'), whole.indexOf('extern'));
      const offset = (match.index ?? 0) + (kwPos >= 0 ? kwPos : 0);
      hits.push({ pkg: crate, line: lineAtOffset(lineStarts, offset) });
    }
  }

  return hits;
}

function asPlainRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === 'object' && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parsePackageJsonManifest(text: string, target: EcosystemManifestSet): void {
  try {
    const raw: unknown = JSON.parse(text);
    const obj = asPlainRecord(raw);
    if (obj === null) return;
    target.hasManifest = true;

    for (const section of ['dependencies', 'optionalDependencies'] as const) {
      const deps = asPlainRecord(obj[section]);
      if (deps === null) continue;
      for (const name of Object.keys(deps)) {
        const clean = name.trim().toLowerCase();
        if (clean !== '') target.direct.add(clean);
      }
    }
    const devDeps = asPlainRecord(obj.devDependencies);
    if (devDeps !== null) {
      for (const name of Object.keys(devDeps)) {
        const clean = name.trim().toLowerCase();
        if (clean !== '') target.dev.add(clean);
      }
    }
  } catch {
    // Ignore malformed package.json files safely.
  }
}

const PEP508_NAME_RE = /^([A-Za-z0-9][A-Za-z0-9._-]*)/;

function extractPep508Name(spec: string): string | null {
  const trimmed = spec.trim();
  if (trimmed === '' || trimmed.startsWith('-') || trimmed.startsWith('#')) return null;
  const match = PEP508_NAME_RE.exec(trimmed);
  return match?.[1] === undefined ? null : normalizePypiManifestKey(match[1]);
}

function parsePyprojectTomlManifest(text: string, target: EcosystemManifestSet): void {
  try {
    const parsed = asPlainRecord(parseToml(text));
    if (parsed === null) return;
    target.hasManifest = true;

    // PEP 621 [project]
    const project = asPlainRecord(parsed.project);
    if (project !== null) {
      if (Array.isArray(project.dependencies)) {
        for (const item of project.dependencies) {
          if (typeof item !== 'string') continue;
          const name = extractPep508Name(item);
          if (name !== null) target.direct.add(name);
        }
      }
      const optionalDeps = asPlainRecord(project['optional-dependencies']);
      if (optionalDeps !== null) {
        for (const [group, items] of Object.entries(optionalDeps)) {
          if (!Array.isArray(items)) continue;
          const bucket = PY_DEV_GROUP_NAMES.has(group.toLowerCase()) ? target.dev : target.direct;
          for (const item of items) {
            if (typeof item !== 'string') continue;
            const name = extractPep508Name(item);
            if (name !== null) bucket.add(name);
          }
        }
      }
    }

    // PEP 735 [dependency-groups]
    const depGroups = asPlainRecord(parsed['dependency-groups']);
    if (depGroups !== null) {
      for (const [group, items] of Object.entries(depGroups)) {
        if (!Array.isArray(items)) continue;
        const bucket = PY_DEV_GROUP_NAMES.has(group.toLowerCase()) ? target.dev : target.direct;
        for (const item of items) {
          if (typeof item !== 'string') continue;
          const name = extractPep508Name(item);
          if (name !== null) bucket.add(name);
        }
      }
    }

    // Poetry [tool.poetry]
    const tool = asPlainRecord(parsed.tool);
    const poetry = asPlainRecord(tool?.poetry);
    if (poetry !== null) {
      const poetryDeps = asPlainRecord(poetry.dependencies);
      if (poetryDeps !== null) {
        for (const key of Object.keys(poetryDeps)) {
          if (key.toLowerCase() === 'python') continue;
          target.direct.add(normalizePypiManifestKey(key));
        }
      }
      const poetryDev = asPlainRecord(poetry['dev-dependencies']);
      if (poetryDev !== null) {
        for (const key of Object.keys(poetryDev)) {
          if (key.toLowerCase() === 'python') continue;
          target.dev.add(normalizePypiManifestKey(key));
        }
      }
      const groups = asPlainRecord(poetry.group);
      if (groups !== null) {
        for (const [groupName, groupVal] of Object.entries(groups)) {
          const groupDeps = asPlainRecord(asPlainRecord(groupVal)?.dependencies);
          if (groupDeps === null) continue;
          const bucket = PY_DEV_GROUP_NAMES.has(groupName.toLowerCase())
            ? target.dev
            : target.direct;
          for (const key of Object.keys(groupDeps)) {
            if (key.toLowerCase() === 'python') continue;
            bucket.add(normalizePypiManifestKey(key));
          }
        }
      }
    }
  } catch {
    // Ignore malformed pyproject.toml files safely.
  }
}

function parseRequirementsTxtManifest(
  baseName: string,
  text: string,
  target: EcosystemManifestSet
): void {
  target.hasManifest = true;
  const bucket = REQUIREMENTS_DEV_RE.test(baseName) ? target.dev : target.direct;
  for (const rawLine of text.split('\n')) {
    const withoutComment = rawLine.split('#')[0] ?? '';
    const line = withoutComment.trim();
    if (line === '' || line.startsWith('-')) continue;
    const name = extractPep508Name(line);
    if (name !== null) bucket.add(name);
  }
}

const GO_MOD_SINGLE_REQ_RE = /^require\s+([^\s(]+)\s+\S+/;
const GO_MOD_ENTRY_RE = /^([^\s)]+)\s+\S+/;

function parseGoModManifest(text: string, target: EcosystemManifestSet): void {
  target.hasManifest = true;
  let inRequireBlock = false;
  for (const rawLine of text.split('\n')) {
    const commentIdx = rawLine.indexOf('//');
    const comment = commentIdx >= 0 ? rawLine.slice(commentIdx + 2) : '';
    const isIndirect = /\bindirect\b/i.test(comment);
    const code = (commentIdx >= 0 ? rawLine.slice(0, commentIdx) : rawLine).trim();
    if (code === '') continue;

    if (inRequireBlock) {
      if (code === ')') {
        inRequireBlock = false;
        continue;
      }
      const m = GO_MOD_ENTRY_RE.exec(code);
      if (m?.[1] !== undefined && !isIndirect) {
        target.direct.add(m[1].replace(/^"|"$/g, ''));
      }
      continue;
    }

    if (/^require\s*\($/.test(code)) {
      inRequireBlock = true;
      continue;
    }

    const single = GO_MOD_SINGLE_REQ_RE.exec(code);
    if (single?.[1] !== undefined && !isIndirect) {
      target.direct.add(single[1].replace(/^"|"$/g, ''));
    }
  }
}

function recordCargoDepTable(table: Record<string, unknown> | null, bucket: Set<string>): void {
  if (table === null) return;
  for (const [depKey, depVal] of Object.entries(table)) {
    bucket.add(normalizeCargoCrateName(depKey));
    const depObj = asPlainRecord(depVal);
    if (depObj !== null && typeof depObj.package === 'string' && depObj.package.trim() !== '') {
      bucket.add(normalizeCargoCrateName(depObj.package));
    }
  }
}

function parseCargoTomlManifest(text: string, target: EcosystemManifestSet): void {
  try {
    const parsed = asPlainRecord(parseToml(text));
    if (parsed === null) return;
    target.hasManifest = true;

    recordCargoDepTable(asPlainRecord(parsed.dependencies), target.direct);
    recordCargoDepTable(
      asPlainRecord(asPlainRecord(parsed.workspace)?.dependencies),
      target.direct
    );
    recordCargoDepTable(asPlainRecord(parsed['dev-dependencies']), target.dev);
    recordCargoDepTable(asPlainRecord(parsed['build-dependencies']), target.dev);

    const targets = asPlainRecord(parsed.target);
    if (targets !== null) {
      for (const cfgVal of Object.values(targets)) {
        const cfgObj = asPlainRecord(cfgVal);
        if (cfgObj === null) continue;
        recordCargoDepTable(asPlainRecord(cfgObj.dependencies), target.direct);
        recordCargoDepTable(asPlainRecord(cfgObj['dev-dependencies']), target.dev);
        recordCargoDepTable(asPlainRecord(cfgObj['build-dependencies']), target.dev);
      }
    }
  } catch {
    // Ignore malformed Cargo.toml files safely.
  }
}

function addImportSite(
  map: Map<string, FindingReachabilityImportSite[]>,
  pkg: string,
  site: FindingReachabilityImportSite
): void {
  const list = map.get(pkg);
  if (list === undefined) {
    map.set(pkg, [site]);
  } else {
    list.push(site);
  }
}

function deduplicateSites(
  sites: readonly FindingReachabilityImportSite[]
): FindingReachabilityImportSite[] {
  const seen = new Set<string>();
  const unique: FindingReachabilityImportSite[] = [];
  for (const site of sites) {
    const key = `${site.path}\0${String(site.line)}\0${site.scope}`;
    if (seen.has(key)) continue;
    seen.add(key);
    unique.push(site);
  }
  unique.sort((a, b) => a.path.localeCompare(b.path) || a.line - b.line);
  return unique;
}

/**
 * Walks a repository checkout directory safely (ignoring symlinks and build/vendor folders,
 * bounded by file count and per-file size) and builds a reusable `RepoImportIndex`.
 */
export async function buildRepoImportIndex(
  rootDir: string,
  options: BuildRepoImportIndexOptions = {}
): Promise<RepoImportIndex> {
  const maxFiles = Math.max(1, options.maxFiles ?? REACHABILITY_MAX_FILES);
  const maxFileBytes = Math.max(1, options.maxFileBytes ?? REACHABILITY_MAX_FILE_BYTES);
  const signal = options.signal;

  const rootReal = await realpath(rootDir);
  const rootPrefix = rootReal.endsWith(path.sep) ? rootReal : `${rootReal}${path.sep}`;

  const npmImports = new Map<string, FindingReachabilityImportSite[]>();
  const pypiImports = new Map<string, FindingReachabilityImportSite[]>();
  const goImports = new Map<string, FindingReachabilityImportSite[]>();
  const cargoImports = new Map<string, FindingReachabilityImportSite[]>();

  const manifests = {
    npm: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    pypi: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    go: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    cargo: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
  };

  let filesScanned = 0;
  let manifestsParsed = 0;
  let skippedSymlinks = 0;
  let truncated = false;

  async function readSafeUtf8(fullPath: string): Promise<string | null> {
    let st;
    try {
      st = await lstat(fullPath);
    } catch {
      return null;
    }
    if (st.isSymbolicLink() || !st.isFile() || st.size > maxFileBytes) {
      if (st.isSymbolicLink()) skippedSymlinks += 1;
      return null;
    }
    let realTarget: string;
    try {
      realTarget = await realpath(fullPath);
    } catch {
      return null;
    }
    if (!realTarget.startsWith(rootPrefix)) {
      skippedSymlinks += 1;
      return null;
    }
    let buf: Buffer;
    try {
      buf = await readFile(realTarget);
    } catch {
      return null;
    }
    if (buf.length > maxFileBytes || buf.includes(0)) return null;
    return buf.toString('utf8');
  }

  async function walk(absDir: string, relDir: string): Promise<void> {
    if (signal?.aborted) throw new Error('the reachability index was stopped');
    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (signal?.aborted) throw new Error('the reachability index was stopped');
      if (entry.isSymbolicLink()) {
        skippedSymlinks += 1;
        continue;
      }
      const fullPath = path.join(absDir, entry.name);
      const relPath = relDir === '' ? entry.name : `${relDir}/${entry.name}`;

      if (entry.isDirectory()) {
        if (REACHABILITY_SKIPPED_DIRS.has(entry.name.toLowerCase())) continue;
        await walk(fullPath, relPath);
        continue;
      }
      if (!entry.isFile()) continue;

      const lowerName = entry.name.toLowerCase();
      const isPkgJson = lowerName === 'package.json';
      const isPyproject = lowerName === 'pyproject.toml';
      const isReqsTxt = REQUIREMENTS_FILE_RE.test(entry.name);
      const isGoMod = lowerName === 'go.mod';
      const isCargoToml = lowerName === 'cargo.toml';

      if (isPkgJson || isPyproject || isReqsTxt || isGoMod || isCargoToml) {
        if (manifestsParsed < REACHABILITY_MAX_MANIFESTS) {
          const text = await readSafeUtf8(fullPath);
          if (text !== null) {
            manifestsParsed += 1;
            if (isPkgJson) parsePackageJsonManifest(text, manifests.npm);
            else if (isPyproject) parsePyprojectTomlManifest(text, manifests.pypi);
            else if (isReqsTxt) parseRequirementsTxtManifest(entry.name, text, manifests.pypi);
            else if (isGoMod) parseGoModManifest(text, manifests.go);
            else if (isCargoToml) parseCargoTomlManifest(text, manifests.cargo);
          }
        }
        continue;
      }

      const ext = path.extname(lowerName);
      const isJs = JS_TS_EXTENSIONS.has(ext);
      const isPy = ext === '.py';
      const isGo = ext === '.go';
      const isRs = ext === '.rs';
      if (!isJs && !isPy && !isGo && !isRs) continue;

      if (filesScanned >= maxFiles) {
        truncated = true;
        continue;
      }

      const text = await readSafeUtf8(fullPath);
      if (text === null) continue;
      filesScanned += 1;

      const normalizedPath = sanitizeText(
        normalizeClassificationPath(relPath),
        REACHABILITY_PATH_MAX
      );
      if (normalizedPath === '') continue;
      const scope: ReachabilityImportScope = isTestOrFixturePath(normalizedPath)
        ? 'test_or_fixture'
        : 'prod';

      if (isJs) {
        for (const hit of extractJsTsImports(text)) {
          addImportSite(npmImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
      } else if (isPy) {
        for (const hit of extractPythonImports(text)) {
          addImportSite(pypiImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
      } else if (isGo) {
        for (const hit of extractGoImports(text)) {
          addImportSite(goImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
      } else if (isRs) {
        for (const hit of extractRustImports(text)) {
          addImportSite(cargoImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
      }
    }
  }

  await walk(rootReal, '');

  return {
    filesScanned,
    manifestsParsed,
    skippedSymlinks,
    truncated,
    imports: {
      npm: npmImports,
      pypi: pypiImports,
      go: goImports,
      cargo: cargoImports,
    },
    manifests,
  };
}

/** Resolves an upstream scanner ecosystem / target_type / lockfile path to a reachability ecosystem. */
export function resolveReachabilityEcosystem(
  rawEcosystem?: string | null,
  filePath?: string | null
): ReachabilityEcosystem {
  const eco = (rawEcosystem ?? '').trim().toLowerCase();
  if (
    eco === 'npm' ||
    eco === 'yarn' ||
    eco === 'pnpm' ||
    eco === 'node-pkg' ||
    eco === 'nodejs' ||
    eco === 'javascript'
  ) {
    return 'npm';
  }
  if (
    eco === 'pypi' ||
    eco === 'pip' ||
    eco === 'pipenv' ||
    eco === 'poetry' ||
    eco === 'uv' ||
    eco === 'python' ||
    eco === 'python-pkg'
  ) {
    return 'pypi';
  }
  if (eco === 'go' || eco === 'golang' || eco === 'gomod' || eco === 'gobinary') {
    return 'go';
  }
  if (eco === 'cargo' || eco === 'crates.io' || eco === 'rust') {
    return 'cargo';
  }

  const base = path.posix.basename((filePath ?? '').replaceAll('\\', '/')).toLowerCase();
  if (
    base === 'package-lock.json' ||
    base === 'pnpm-lock.yaml' ||
    base === 'yarn.lock' ||
    base === 'package.json' ||
    base === 'npm-shrinkwrap.json'
  ) {
    return 'npm';
  }
  if (
    base === 'pyproject.toml' ||
    base === 'poetry.lock' ||
    base === 'uv.lock' ||
    base === 'pipfile.lock' ||
    base === 'pipfile' ||
    REQUIREMENTS_FILE_RE.test(base)
  ) {
    return 'pypi';
  }
  if (base === 'go.mod' || base === 'go.sum') {
    return 'go';
  }
  if (base === 'cargo.toml' || base === 'cargo.lock') {
    return 'cargo';
  }

  return 'unknown';
}

export interface PackageReachabilityQuery {
  readonly packageName: string;
  readonly ecosystem?: string | null;
  readonly filePath?: string | null;
}

/**
 * Classifies one SCA package against a pre-built `RepoImportIndex` into a schema-validated
 * `FindingReachability` record.
 */
export function analyzePackageReachability(
  index: RepoImportIndex,
  query: PackageReachabilityQuery
): FindingReachability {
  const packageName = sanitizeText(query.packageName, REACHABILITY_PACKAGE_MAX) || 'unknown';
  const ecosystem = resolveReachabilityEcosystem(query.ecosystem, query.filePath);

  let matchedSites: FindingReachabilityImportSite[] = [];
  let directDep: boolean | null = null;
  let devDep: boolean | null = null;

  if (ecosystem === 'npm') {
    const key = packageName.toLowerCase();
    matchedSites = deduplicateSites(index.imports.npm.get(key) ?? []);
    if (index.manifests.npm.hasManifest) {
      directDep = index.manifests.npm.direct.has(key);
      devDep = index.manifests.npm.dev.has(key);
    }
  } else if (ecosystem === 'pypi') {
    const importKey = normalizePypiImportName(packageName);
    const manifestKey = normalizePypiManifestKey(packageName);
    const altSites =
      importKey === manifestKey
        ? (index.imports.pypi.get(importKey) ?? [])
        : [
            ...(index.imports.pypi.get(importKey) ?? []),
            ...(index.imports.pypi.get(manifestKey) ?? []),
          ];
    matchedSites = deduplicateSites(altSites);
    if (index.manifests.pypi.hasManifest) {
      directDep = index.manifests.pypi.direct.has(manifestKey);
      devDep = index.manifests.pypi.dev.has(manifestKey);
    }
  } else if (ecosystem === 'go') {
    const mod = packageName.replace(/\/+$/, '');
    const prefix = `${mod}/`;
    const collected: FindingReachabilityImportSite[] = [];
    for (const [impPath, sites] of index.imports.go) {
      if (impPath === mod || impPath.startsWith(prefix)) {
        collected.push(...sites);
      }
    }
    matchedSites = deduplicateSites(collected);
    if (index.manifests.go.hasManifest) {
      directDep = index.manifests.go.direct.has(mod);
      devDep = index.manifests.go.dev.has(mod);
    }
  } else if (ecosystem === 'cargo') {
    const crateKey = normalizeCargoCrateName(packageName);
    matchedSites = deduplicateSites(index.imports.cargo.get(crateKey) ?? []);
    if (index.manifests.cargo.hasManifest) {
      directDep = index.manifests.cargo.direct.has(crateKey);
      devDep = index.manifests.cargo.dev.has(crateKey);
    }
  }

  const prodSites = matchedSites.filter((s) => s.scope === 'prod');
  const testSites = matchedSites.filter((s) => s.scope === 'test_or_fixture');
  const prodCount = prodSites.length;
  const testCount = testSites.length;

  let status: FindingReachability['status'];
  let confidence: FindingReachability['confidence'];
  let citedSites: FindingReachabilityImportSite[];
  let rationale: string;

  if (prodCount > 0) {
    status = 'direct_prod_imported';
    confidence = 'high';
    citedSites = prodSites.slice(0, REACHABILITY_MAX_IMPORT_SITES);
    const first = citedSites[0];
    const firstCite = first === undefined ? '' : ` (first: ${first.path}:${String(first.line)})`;
    rationale = `Imported in ${String(prodCount)} production source site${prodCount === 1 ? '' : 's'}${firstCite}.`;
  } else if (index.truncated) {
    // Fail-closed when repository exceeded the 4,000-file static scan cap: uninspected source
    // files may still import this dependency in production.
    status = 'transitive_or_unknown';
    confidence = 'low';
    citedSites = [];
    rationale =
      'Repository reached the static reachability file limit; uninspected production files may still import this package.';
  } else if (testCount > 0) {
    status = 'dev_or_test_only';
    confidence = 'high';
    citedSites = testSites.slice(0, REACHABILITY_MAX_IMPORT_SITES);
    const first = citedSites[0];
    const firstCite = first === undefined ? '' : ` (first: ${first.path}:${String(first.line)})`;
    rationale = `Imported only in ${String(testCount)} test/fixture site${testCount === 1 ? '' : 's'}${firstCite}; no production imports found.`;
  } else if (devDep === true && directDep === false) {
    status = 'dev_or_test_only';
    confidence = 'medium';
    citedSites = [];
    rationale =
      'Declared only in devDependencies with no static production imports found in scanned source files.';
  } else if (directDep === true) {
    status = 'not_imported_in_source';
    confidence = 'medium';
    citedSites = [];
    rationale =
      'Declared as a direct dependency with no static source import found; dynamic or runtime loading remains possible.';
  } else {
    status = 'transitive_or_unknown';
    confidence = 'low';
    citedSites = [];
    rationale =
      ecosystem === 'unknown'
        ? 'Static import reachability is not supported for this package ecosystem; manual triage required.'
        : 'Present transitively in lockfile with no direct source import found; a transitive call chain remains possible.';
  }

  return findingReachabilitySchema.parse({
    status,
    confidence,
    package_name: packageName,
    ecosystem,
    direct_dependency: directDep,
    dev_dependency: devDep,
    prod_import_count: prodCount,
    test_import_count: testCount,
    import_sites: citedSites,
    rationale: sanitizeText(rationale, REACHABILITY_RATIONALE_MAX),
  });
}

/** Whether a scanner finding namespace represents a dependency/SCA vulnerability finding. */
export function isScaReachabilityNamespace(namespace: string): boolean {
  return namespace === 'osv' || namespace === 'trivy_vuln';
}

/**
 * Extracts package name and ecosystem metadata from an OSV / Trivy SCA finding's evidence object.
 * Returns `null` for non-SCA findings (such as IaC misconfigurations or secrets).
 */
export function extractScaTargetFromEvidence(
  namespace: string,
  evidence: Readonly<Record<string, unknown>>,
  filePath: string
): PackageReachabilityQuery | null {
  if (!isScaReachabilityNamespace(namespace)) return null;
  const rawPkg =
    typeof evidence.package === 'string' && evidence.package.trim() !== ''
      ? evidence.package.trim()
      : typeof evidence.pkg === 'string' && evidence.pkg.trim() !== ''
        ? evidence.pkg.trim()
        : null;
  if (rawPkg === null) return null;

  const rawEco =
    typeof evidence.ecosystem === 'string' && evidence.ecosystem.trim() !== ''
      ? evidence.ecosystem
      : typeof evidence.target_type === 'string' && evidence.target_type.trim() !== ''
        ? evidence.target_type
        : null;

  return {
    packageName: rawPkg,
    ecosystem: rawEco,
    filePath,
  };
}
