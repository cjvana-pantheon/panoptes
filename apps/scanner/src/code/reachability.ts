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
import { parse as parseYaml } from 'yaml';
import {
  type FindingReachability,
  type FindingReachabilityImportSite,
  REACHABILITY_CHAIN_NODE_MAX,
  REACHABILITY_MAX_IMPORT_SITES,
  REACHABILITY_MAX_SYMBOLS,
  REACHABILITY_MAX_TRANSITIVE_CHAIN,
  REACHABILITY_PACKAGE_MAX,
  REACHABILITY_PATH_MAX,
  REACHABILITY_RATIONALE_MAX,
  REACHABILITY_SYMBOL_MAX,
  type ReachabilityEcosystem,
  type ReachabilityImportScope,
  type ReachabilitySymbolStatus,
  findingReachabilitySchema,
} from '@panoptes/core';
import { isTestOrFixturePath, normalizeClassificationPath } from './classification.js';

/** Maximum number of source files scanned per repository checkout. */
export const REACHABILITY_MAX_FILES = 4_000;
/** Maximum size (in bytes) of any single file read during static reachability indexing. */
export const REACHABILITY_MAX_FILE_BYTES = 512 * 1024;
/** Maximum number of manifest files parsed per repository checkout. */
export const REACHABILITY_MAX_MANIFESTS = 500;
/** Maximum number of lockfiles parsed for transitive dependency chains per checkout. */
export const REACHABILITY_MAX_LOCKFILES = 100;
/** Maximum size (in bytes) of any single lockfile read for transitive chain tracing. */
export const REACHABILITY_MAX_LOCKFILE_BYTES = 4 * 1024 * 1024;
/** Maximum BFS hop depth from direct dependency to vulnerable transitive package. */
export const REACHABILITY_MAX_CHAIN_DEPTH = 6;
/** Maximum dependency nodes retained per ecosystem lockfile adjacency graph. */
export const REACHABILITY_MAX_GRAPH_NODES = 10_000;
/** Maximum distinct production symbols tracked per imported package. */
export const REACHABILITY_MAX_PROD_SYMBOLS_PER_PKG = 256;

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

/** Bounded dependency adjacency graph parsed from lockfiles for transitive chain BFS. */
export interface EcosystemLockfileGraph {
  readonly directRoots: Set<string>;
  readonly devRoots: Set<string>;
  readonly adjacency: Map<string, Set<string>>;
  readonly displayNames: Map<string, string>;
}

/** Bounded, deterministic in-memory import, symbol, manifest, and lockfile index for one checkout. */
export interface RepoImportIndex {
  readonly filesScanned: number;
  readonly manifestsParsed: number;
  readonly lockfilesParsed: number;
  readonly skippedSymlinks: number;
  readonly truncated: boolean;
  readonly imports: {
    readonly npm: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly pypi: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly go: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
    readonly cargo: ReadonlyMap<string, readonly FindingReachabilityImportSite[]>;
  };
  readonly prodSymbols: {
    readonly npm: ReadonlyMap<string, ReadonlySet<string>>;
    readonly pypi: ReadonlyMap<string, ReadonlySet<string>>;
    readonly go: ReadonlyMap<string, ReadonlySet<string>>;
    readonly cargo: ReadonlyMap<string, ReadonlySet<string>>;
  };
  readonly manifests: {
    readonly npm: EcosystemManifestSet;
    readonly pypi: EcosystemManifestSet;
    readonly go: EcosystemManifestSet;
    readonly cargo: EcosystemManifestSet;
  };
  readonly lockfileGraphs: {
    readonly npm: EcosystemLockfileGraph;
    readonly cargo: EcosystemLockfileGraph;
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

const JS_GENERIC_SUBPATH_SEGMENTS: ReadonlySet<string> = new Set([
  'index',
  'lib',
  'dist',
  'cjs',
  'esm',
  'umd',
  'core',
  'client',
  'server',
  'node',
  'browser',
  'entry',
  'main',
  'fp',
  'v1',
  'v2',
  'v3',
  'v4',
  'src',
  'build',
]);

function recordSymbolHit(map: Map<string, Set<string>>, pkg: string, symbol: string): void {
  const clean = symbol.trim();
  if (clean.length < 2 || clean.length > REACHABILITY_SYMBOL_MAX) return;
  let bucket = map.get(pkg);
  if (bucket === undefined) {
    bucket = new Set<string>();
    map.set(pkg, bucket);
  }
  if (bucket.size < REACHABILITY_MAX_PROD_SYMBOLS_PER_PKG) {
    bucket.add(clean);
  }
}

function recordAliasPkg(aliases: Map<string, Set<string>>, alias: string, pkg: string): void {
  const clean = alias.trim();
  if (clean === '') return;
  let set = aliases.get(clean);
  if (set === undefined) {
    set = new Set<string>();
    aliases.set(clean, set);
  }
  set.add(pkg);
}

function extractNpmSubpathSymbol(rawSpecifier: string): string | null {
  const trimmed = rawSpecifier.trim();
  const parts = trimmed.split('/').filter((p) => p !== '');
  const minParts = trimmed.startsWith('@') ? 3 : 2;
  if (parts.length < minParts) return null;
  const last = (parts[parts.length - 1] ?? '').replace(/\.(?:[cm]?[jt]sx?|json)$/i, '');
  if (!/^[A-Za-z_][A-Za-z0-9_]{1,119}$/.test(last)) return null;
  if (JS_GENERIC_SUBPATH_SEGMENTS.has(last.toLowerCase())) return null;
  return last;
}

function recordDestructuredNamesBeforeEquals(
  tokens: readonly JsToken[],
  eqIndex: number,
  pkg: string,
  symbolsByPkg: Map<string, Set<string>>
): void {
  const before = tokens[eqIndex - 1];
  if (before?.kind !== 'punct' || before.value !== '}') return;
  let depth = 1;
  let openIdx = -1;
  const floor = Math.max(0, eqIndex - 200);
  for (let k = eqIndex - 2; k >= floor; k -= 1) {
    const t = tokens[k];
    if (t === undefined) break;
    if (t.kind === 'punct' && t.value === '}') depth += 1;
    else if (t.kind === 'punct' && t.value === '{') {
      depth -= 1;
      if (depth === 0) {
        openIdx = k;
        break;
      }
    }
  }
  if (openIdx < 0) return;
  let innerDepth = 0;
  let expectProp = true;
  for (let k = openIdx + 1; k < eqIndex - 1; k += 1) {
    const t = tokens[k];
    if (t === undefined) break;
    if (t.kind === 'punct') {
      if (t.value === '{' || t.value === '[' || t.value === '(') innerDepth += 1;
      else if (t.value === '}' || t.value === ']' || t.value === ')') {
        innerDepth = Math.max(0, innerDepth - 1);
      } else if (t.value === ',' && innerDepth === 0) {
        expectProp = true;
      } else if (t.value === ':' && innerDepth === 0) {
        expectProp = false;
      }
      continue;
    }
    if (innerDepth === 0 && expectProp && t.kind === 'ident') {
      recordSymbolHit(symbolsByPkg, pkg, t.value);
      expectProp = false;
    }
  }
}

interface ExtractedImportsAndSymbols {
  readonly hits: RawImportHit[];
  readonly symbolsByPkg: Map<string, Set<string>>;
}

function extractJsTsImportsAndSymbols(text: string): ExtractedImportsAndSymbols {
  const tokens = tokenizeJsTs(text);
  const hits: RawImportHit[] = [];
  const symbolsByPkg = new Map<string, Set<string>>();
  const aliases = new Map<string, Set<string>>();

  const recordBindingBefore = (callStartIdx: number, pkg: string): void => {
    let eqIdx = callStartIdx - 1;
    if (tokens[eqIdx]?.kind === 'ident' && tokens[eqIdx]?.value === 'await') {
      eqIdx -= 1;
    }
    if (tokens[eqIdx]?.kind !== 'punct' || tokens[eqIdx]?.value !== '=') return;
    const lhs = tokens[eqIdx - 1];
    if (lhs?.kind === 'ident') {
      recordAliasPkg(aliases, lhs.value, pkg);
    } else if (lhs?.kind === 'punct' && lhs.value === '}') {
      recordDestructuredNamesBeforeEquals(tokens, eqIdx, pkg, symbolsByPkg);
    }
  };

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
        if (pkg !== null) {
          hits.push({ pkg, line: tok.line });
          const subSym = extractNpmSubpathSymbol(spec.value);
          if (subSym !== null) recordSymbolHit(symbolsByPkg, pkg, subSym);
          recordBindingBefore(i, pkg);
          // Direct chained member call: require('pkg').symbol(...)
          const afterClose = tokens[i + 4];
          const member = tokens[i + 5];
          if (
            afterClose?.kind === 'punct' &&
            afterClose.value === '.' &&
            member?.kind === 'ident'
          ) {
            recordSymbolHit(symbolsByPkg, pkg, member.value);
          }
        }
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
          if (pkg !== null) {
            hits.push({ pkg, line: tok.line });
            const subSym = extractNpmSubpathSymbol(spec.value);
            if (subSym !== null) recordSymbolHit(symbolsByPkg, pkg, subSym);
            recordBindingBefore(i, pkg);
          }
          i += 3;
        }
        continue;
      }
      // Side-effect import 'pkg'
      if (next.kind === 'string') {
        const pkg = normalizeNpmSpecifier(next.value);
        if (pkg !== null) {
          hits.push({ pkg, line: tok.line });
          const subSym = extractNpmSubpathSymbol(next.value);
          if (subSym !== null) recordSymbolHit(symbolsByPkg, pkg, subSym);
        }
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
              if (pkg !== null) {
                hits.push({ pkg, line: tok.line });
                // Inspect clause tokens[i+1 .. j-1] for runtime symbol imports and local aliases.
                const clauseStart = i + 1;
                const isImportType =
                  tokens[clauseStart]?.kind === 'ident' &&
                  tokens[clauseStart]?.value === 'type' &&
                  tokens[clauseStart + 1] !== undefined &&
                  !(
                    tokens[clauseStart + 1]?.kind === 'ident' &&
                    tokens[clauseStart + 1]?.value === 'from'
                  ) &&
                  !(
                    tokens[clauseStart + 1]?.kind === 'punct' &&
                    tokens[clauseStart + 1]?.value === ','
                  );
                if (!isImportType) {
                  const subSym = extractNpmSubpathSymbol(spec.value);
                  if (subSym !== null) recordSymbolHit(symbolsByPkg, pkg, subSym);
                  let inBraces = false;
                  let expectNamed = false;
                  let skipAsLocal = false;
                  for (let k = clauseStart; k < j; k += 1) {
                    const ct = tokens[k];
                    if (ct === undefined) break;
                    if (ct.kind === 'punct') {
                      if (ct.value === '{') {
                        inBraces = true;
                        expectNamed = true;
                        skipAsLocal = false;
                      } else if (ct.value === '}') {
                        inBraces = false;
                        expectNamed = false;
                        skipAsLocal = false;
                      } else if (ct.value === ',' && inBraces) {
                        expectNamed = true;
                        skipAsLocal = false;
                      } else if (ct.value === '*' && !inBraces) {
                        // Namespace import: * as alias
                        const maybeAs = tokens[k + 1];
                        const maybeAlias = tokens[k + 2];
                        if (
                          maybeAs?.kind === 'ident' &&
                          maybeAs.value === 'as' &&
                          maybeAlias?.kind === 'ident'
                        ) {
                          recordAliasPkg(aliases, maybeAlias.value, pkg);
                          k += 2;
                        }
                      }
                      continue;
                    }
                    if (ct.kind === 'ident') {
                      if (!inBraces) {
                        // Default import identifier (before `,` or `from`)
                        if (ct.value !== 'as') {
                          recordAliasPkg(aliases, ct.value, pkg);
                        }
                      } else {
                        if (ct.value === 'as') {
                          skipAsLocal = true;
                          continue;
                        }
                        if (skipAsLocal) {
                          skipAsLocal = false;
                          continue;
                        }
                        if (expectNamed) {
                          if (ct.value === 'type' && tokens[k + 1]?.kind === 'ident') {
                            // `import { type Foo }`: skip type-only binding
                            expectNamed = false;
                            continue;
                          }
                          recordSymbolHit(symbolsByPkg, pkg, ct.value);
                          expectNamed = false;
                        }
                      }
                    }
                  }
                }
              }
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
      let isTypeExport = false;
      if (tokens[j]?.kind === 'ident' && tokens[j]?.value === 'type') {
        isTypeExport = true;
        j += 1;
      }
      const starter = tokens[j];
      if (starter?.kind !== 'punct' || (starter.value !== '*' && starter.value !== '{')) {
        continue;
      }
      const clauseStart = j;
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
              if (pkg !== null) {
                hits.push({ pkg, line: tok.line });
                if (!isTypeExport) {
                  const subSym = extractNpmSubpathSymbol(spec.value);
                  if (subSym !== null) recordSymbolHit(symbolsByPkg, pkg, subSym);
                  if (starter.value === '{') {
                    let expectNamed = true;
                    let skipAsLocal = false;
                    for (let k = clauseStart + 1; k < j; k += 1) {
                      const ct = tokens[k];
                      if (ct === undefined) break;
                      if (ct.kind === 'punct') {
                        if (ct.value === '}') break;
                        if (ct.value === ',') {
                          expectNamed = true;
                          skipAsLocal = false;
                        }
                        continue;
                      }
                      if (ct.kind === 'ident') {
                        if (ct.value === 'as') {
                          skipAsLocal = true;
                          continue;
                        }
                        if (skipAsLocal) {
                          skipAsLocal = false;
                          continue;
                        }
                        if (expectNamed) {
                          if (ct.value === 'type' && tokens[k + 1]?.kind === 'ident') {
                            expectNamed = false;
                            continue;
                          }
                          recordSymbolHit(symbolsByPkg, pkg, ct.value);
                          expectNamed = false;
                        }
                      }
                    }
                  }
                }
              }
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

  // Second pass over tokens: resolve `alias.symbol`, `alias?.symbol`, `alias['symbol']`, and
  // `const { symbol } = alias` for any local aliases bound to imported npm packages.
  if (aliases.size > 0) {
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (tok === undefined || tok.kind !== 'ident') continue;
      const pkgs = aliases.get(tok.value);
      if (pkgs === undefined) continue;
      const prev = i > 0 ? tokens[i - 1] : undefined;
      if (prev?.kind === 'punct' && prev.value === '.') continue;

      // `const { sym } = alias`
      if (prev?.kind === 'punct' && prev.value === '=') {
        for (const pkg of pkgs) {
          recordDestructuredNamesBeforeEquals(tokens, i - 1, pkg, symbolsByPkg);
        }
      }

      const next = tokens[i + 1];
      if (next?.kind === 'punct' && next.value === '.') {
        const prop = tokens[i + 2];
        if (prop?.kind === 'ident') {
          for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, prop.value);
        }
      } else if (
        next?.kind === 'punct' &&
        next.value === '?' &&
        tokens[i + 2]?.kind === 'punct' &&
        tokens[i + 2]?.value === '.' &&
        tokens[i + 3]?.kind === 'ident'
      ) {
        const prop = tokens[i + 3];
        if (prop !== undefined) {
          for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, prop.value);
        }
      } else if (next?.kind === 'punct' && next.value === '[' && tokens[i + 2]?.kind === 'string') {
        const propStr = tokens[i + 2]?.value ?? '';
        if (/^[A-Za-z_][A-Za-z0-9_]{1,119}$/.test(propStr)) {
          for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, propStr);
        }
      }
    }
  }

  return { hits, symbolsByPkg };
}

/**
 * Extracts static JS/TS package imports (`import ... from`, `export ... from`, side-effect
 * `import 'pkg'`, dynamic `import('pkg')`, and CJS `require('pkg')`).
 */
export function extractJsTsImports(text: string): RawImportHit[] {
  return extractJsTsImportsAndSymbols(text).hits;
}

const PY_FROM_RE = /^from\s+([A-Za-z0-9_.]+)\s+import\s+(\S.*)$/;
const PY_IMPORT_RE = /^import\s+(\S.*)$/;
const PY_MODULE_RE =
  /^([A-Za-z_][A-Za-z0-9_]*)(?:\.[A-Za-z0-9_.]+)?(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?/;
const PY_IDENT_RE = /^([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?/;
const PY_MEMBER_CHAIN_RE = /(?<!\.)\b([A-Za-z_][A-Za-z0-9_]*)((?:\.[A-Za-z_][A-Za-z0-9_]*){1,3})/g;

function extractPythonImportsAndSymbols(text: string): ExtractedImportsAndSymbols {
  const hits: RawImportHit[] = [];
  const symbolsByPkg = new Map<string, Set<string>>();
  const aliases = new Map<string, Set<string>>();
  const lines = text.split('\n');
  const cleanedLines: string[] = [];
  let tripleQuote: '"""' | "'''" | null = null;
  let openFromRoot: string | null = null;

  const recordPythonFromItems = (root: string, rawItems: string): void => {
    const body = rawItems.replace(/[()]/g, '');
    for (const part of body.split(',')) {
      const item = part.trim();
      if (item === '' || item === '*') continue;
      const m = PY_IDENT_RE.exec(item);
      if (m?.[1] !== undefined) {
        recordSymbolHit(symbolsByPkg, root, m[1]);
        const localName = m[2] ?? m[1];
        recordAliasPkg(aliases, localName, root);
      }
    }
  };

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

    cleanedLines.push(code);

    if (openFromRoot !== null) {
      const closeIdx = code.indexOf(')');
      if (closeIdx >= 0) {
        recordPythonFromItems(openFromRoot, code.slice(0, closeIdx));
        openFromRoot = null;
      } else {
        recordPythonFromItems(openFromRoot, code);
      }
      continue;
    }

    for (const part of code.split(';')) {
      const stmt = part.trim();
      if (stmt === '') continue;

      const fromMatch = PY_FROM_RE.exec(stmt);
      if (fromMatch !== null) {
        const modPath = fromMatch[1] ?? '';
        const importedRest = fromMatch[2] ?? '';
        if (modPath === '' || modPath.startsWith('.')) continue;
        const segments = modPath.split('.');
        const root = (segments[0] ?? '').toLowerCase();
        if (root !== '' && root !== '__future__') {
          hits.push({ pkg: root, line: lineNo });
          for (const sub of segments.slice(1)) {
            if (sub !== '') recordSymbolHit(symbolsByPkg, root, sub);
          }
          recordPythonFromItems(root, importedRest);
          if (importedRest.includes('(') && !importedRest.includes(')')) {
            openFromRoot = root;
          }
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
            const root = m[1].toLowerCase();
            hits.push({ pkg: root, line: lineNo });
            const localAlias = m[2] ?? m[1];
            recordAliasPkg(aliases, localAlias, root);
          }
        }
      }
    }
  }

  if (aliases.size > 0) {
    const cleaned = cleanedLines.join('\n');
    for (const match of cleaned.matchAll(PY_MEMBER_CHAIN_RE)) {
      const alias = match[1] ?? '';
      const chain = match[2] ?? '';
      const pkgs = aliases.get(alias);
      if (pkgs === undefined) continue;
      for (const seg of chain.split('.')) {
        if (seg === '') continue;
        for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, seg);
      }
    }
  }

  return { hits, symbolsByPkg };
}

/**
 * Extracts static Python imports (`import pkg`, `import a, b as c`, `from pkg.sub import ...`)
 * while ignoring comments, triple-quoted strings, and relative imports (`from . import ...`).
 */
export function extractPythonImports(text: string): RawImportHit[] {
  return extractPythonImportsAndSymbols(text).hits;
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
  /^[ \t]*import\s+(?:([A-Za-z0-9_.]+)\s+)?(?:"([^"\r\n]+)"|`([^`\r\n]+)`)/gm;
const GO_BLOCK_ITEM_RE =
  /(?:(?<![A-Za-z0-9_.])([A-Za-z0-9_.]+)\s+)?(?:"([^"\r\n]+)"|`([^`\r\n]+)`)/g;
const GO_MEMBER_RE = /(?<!\.)\b([A-Za-z_][A-Za-z0-9_]*)\.([A-Za-z_][A-Za-z0-9_]*)\b/g;

function defaultGoPackageAlias(importPath: string): string | null {
  const parts = importPath.split('/').filter((p) => p !== '');
  if (parts.length === 0) return null;
  let candidate = parts[parts.length - 1] ?? '';
  if (/^v\d+$/.test(candidate) && parts.length >= 2) {
    candidate = parts[parts.length - 2] ?? '';
  }
  const clean = candidate.replace(/^go-/, '').replaceAll('-', '_');
  return /^[A-Za-z_][A-Za-z0-9_]*$/.test(clean) ? clean : null;
}

function extractGoImportsAndSymbols(text: string): ExtractedImportsAndSymbols {
  const cleaned = stripCStyleCommentsPreserveLines(text, {
    backtickStrings: true,
    nestedBlockComments: false,
  });
  const lineStarts = buildLineStarts(cleaned);
  const hits: RawImportHit[] = [];
  const symbolsByPkg = new Map<string, Set<string>>();
  const aliases = new Map<string, Set<string>>();

  const registerGoAlias = (explicitAlias: string | undefined, rawPath: string): void => {
    if (explicitAlias === '_' || explicitAlias === '.') return;
    const alias = explicitAlias ?? defaultGoPackageAlias(rawPath);
    if (alias !== null) recordAliasPkg(aliases, alias, rawPath);
  };

  for (const match of cleaned.matchAll(GO_IMPORT_SINGLE_RE)) {
    const rawPath = (match[2] ?? match[3] ?? '').trim();
    if (rawPath === '' || rawPath.startsWith('./') || rawPath.startsWith('../')) continue;
    if (rawPath.length > REACHABILITY_PACKAGE_MAX) continue;
    hits.push({ pkg: rawPath, line: lineAtOffset(lineStarts, match.index ?? 0) });
    registerGoAlias(match[1]?.trim(), rawPath);
  }

  // A block needs a `)`: after the last one, each `import (` would read on to the end of the file.
  const closed = cleaned.slice(0, cleaned.lastIndexOf(')') + 1);
  for (const block of closed.matchAll(GO_IMPORT_BLOCK_RE)) {
    const body = block[1] ?? '';
    const blockStart = (block.index ?? 0) + (block[0]?.indexOf('(') ?? 0) + 1;
    for (const item of body.matchAll(GO_BLOCK_ITEM_RE)) {
      const rawPath = (item[2] ?? item[3] ?? '').trim();
      if (rawPath === '' || rawPath.startsWith('./') || rawPath.startsWith('../')) continue;
      if (rawPath.length > REACHABILITY_PACKAGE_MAX) continue;
      const offset = blockStart + (item.index ?? 0);
      hits.push({ pkg: rawPath, line: lineAtOffset(lineStarts, offset) });
      registerGoAlias(item[1]?.trim(), rawPath);
    }
  }

  if (aliases.size > 0) {
    for (const match of cleaned.matchAll(GO_MEMBER_RE)) {
      const alias = match[1] ?? '';
      const sym = match[2] ?? '';
      const pkgs = aliases.get(alias);
      if (pkgs === undefined) continue;
      for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, sym);
    }
  }

  return { hits, symbolsByPkg };
}

/**
 * Extracts static Go import paths from single `import "mod/path"` declarations and multiline
 * `import ( ... )` blocks.
 */
export function extractGoImports(text: string): RawImportHit[] {
  return extractGoImportsAndSymbols(text).hits;
}

// A statement starts on its own line or after `;`, `{` or `}`. From a line start only blanks of that
// line are read, so a run of empty lines is not read again from each of them. A visibility such as
// `pub(in crate::ledger)` holds none of `(;{}`, so an open one ends at the next statement.
const RUST_STATEMENT_START = String.raw`(?:^[^\S\n\r\u2028\u2029]*|[;{}]\s*)(?:pub(?:\s*\([^();{}]*\))?\s+)?`;
const RUST_USE_STMT_RE = new RegExp(
  String.raw`${RUST_STATEMENT_START}use\s+(?:::\s*)?([A-Za-z_][A-Za-z0-9_]*)([^;]{0,600});`,
  'gm'
);
const RUST_EXTERN_CRATE_RE = new RegExp(
  String.raw`${RUST_STATEMENT_START}extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?\b`,
  'gm'
);
const RUST_QUALIFIED_PATH_RE = /\b([A-Za-z_][A-Za-z0-9_]*)((?:::[A-Za-z_][A-Za-z0-9_]*){1,4})/g;

function extractRustImportsAndSymbols(text: string): ExtractedImportsAndSymbols {
  const cleaned = stripCStyleCommentsPreserveLines(text, {
    backtickStrings: false,
    nestedBlockComments: true,
  });
  const lineStarts = buildLineStarts(cleaned);
  const hits: RawImportHit[] = [];
  const symbolsByPkg = new Map<string, Set<string>>();
  const aliases = new Map<string, Set<string>>();

  for (const match of cleaned.matchAll(RUST_USE_STMT_RE)) {
    const rawCrate = match[1] ?? '';
    const tail = match[2] ?? '';
    const trimmedTail = tail.trim();
    if (
      trimmedTail !== '' &&
      !trimmedTail.startsWith('::') &&
      !trimmedTail.startsWith('as ') &&
      !trimmedTail.startsWith('as\t')
    ) {
      continue;
    }
    const crate = rawCrate.toLowerCase();
    if (crate === '' || RUST_IGNORED_ROOTS.has(crate)) continue;
    const whole = match[0] ?? '';
    const kwPos = whole.indexOf('use');
    const offset = (match.index ?? 0) + (kwPos >= 0 ? kwPos : 0);
    hits.push({ pkg: crate, line: lineAtOffset(lineStarts, offset) });
    recordAliasPkg(aliases, rawCrate, crate);

    if (trimmedTail.startsWith('as ')) {
      const aliasMatch = /^as\s+([A-Za-z_][A-Za-z0-9_]*)/.exec(trimmedTail);
      if (aliasMatch?.[1] !== undefined) recordAliasPkg(aliases, aliasMatch[1], crate);
    } else if (trimmedTail.startsWith('::')) {
      // Extract identifiers inside `use crate::foo::{bar, baz as b}` while skipping `as <local>`.
      const withoutAsLocal = trimmedTail.replace(/\bas\s+[A-Za-z_][A-Za-z0-9_]*/g, '');
      for (const seg of withoutAsLocal.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\b/g)) {
        const id = seg[1] ?? '';
        if (id === '' || id === 'self' || id === 'super') continue;
        recordSymbolHit(symbolsByPkg, crate, id);
      }
    }
  }

  for (const match of cleaned.matchAll(RUST_EXTERN_CRATE_RE)) {
    const rawCrate = match[1] ?? '';
    const crate = rawCrate.toLowerCase();
    if (crate === '' || RUST_IGNORED_ROOTS.has(crate)) continue;
    const whole = match[0] ?? '';
    const kwPos = whole.indexOf('extern');
    const offset = (match.index ?? 0) + (kwPos >= 0 ? kwPos : 0);
    hits.push({ pkg: crate, line: lineAtOffset(lineStarts, offset) });
    recordAliasPkg(aliases, rawCrate, crate);
    if (match[2] !== undefined) recordAliasPkg(aliases, match[2], crate);
  }

  if (aliases.size > 0) {
    for (const match of cleaned.matchAll(RUST_QUALIFIED_PATH_RE)) {
      const alias = match[1] ?? '';
      const chain = match[2] ?? '';
      const pkgs = aliases.get(alias);
      if (pkgs === undefined) continue;
      for (const seg of chain.split('::')) {
        if (seg === '') continue;
        for (const pkg of pkgs) recordSymbolHit(symbolsByPkg, pkg, seg);
      }
    }
  }

  return { hits, symbolsByPkg };
}

/**
 * Extracts static Rust crate imports from `use crate_name::...` and `extern crate crate_name`.
 */
export function extractRustImports(text: string): RawImportHit[] {
  return extractRustImportsAndSymbols(text).hits;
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

function mergeProdSymbols(
  target: Map<string, Set<string>>,
  source: ReadonlyMap<string, ReadonlySet<string>>
): void {
  for (const [pkg, syms] of source) {
    let bucket = target.get(pkg);
    if (bucket === undefined) {
      bucket = new Set<string>();
      target.set(pkg, bucket);
    }
    for (const sym of syms) {
      if (bucket.size >= REACHABILITY_MAX_PROD_SYMBOLS_PER_PKG) break;
      bucket.add(sym);
    }
  }
}

const VULNERABLE_SYMBOL_STOPWORDS: ReadonlySet<string> = new Set([
  'get',
  'set',
  'run',
  'new',
  'init',
  'type',
  'data',
  'error',
  'errors',
  'err',
  'info',
  'warn',
  'debug',
  'log',
  'main',
  'test',
  'tests',
  'spec',
  'mock',
  'true',
  'false',
  'null',
  'undefined',
  'none',
  'void',
  'any',
  'object',
  'string',
  'number',
  'boolean',
  'array',
  'function',
  'method',
  'class',
  'module',
  'package',
  'import',
  'export',
  'from',
  'default',
  'return',
  'async',
  'await',
  'const',
  'let',
  'var',
  'def',
  'fn',
  'pub',
  'use',
  'mod',
  'self',
  'this',
  'super',
  'crate',
  'std',
  'core',
  'version',
  'versions',
  'index',
  'config',
  'options',
  'opts',
  'args',
  'params',
  'ctx',
  'context',
  'req',
  'res',
  'request',
  'response',
  'body',
  'head',
  'header',
  'headers',
  'status',
  'code',
  'msg',
  'message',
  'name',
  'path',
  'file',
  'dir',
  'url',
  'uri',
  'host',
  'port',
  'user',
  'id',
  'ids',
  'len',
  'length',
  'size',
  'count',
  'start',
  'end',
  'stop',
  'done',
  'ok',
  'fail',
  'check',
  'val',
  'value',
  'values',
  'key',
  'keys',
  'item',
  'items',
  'list',
  'map',
  'add',
  'put',
  'del',
  'delete',
  'pop',
  'push',
  'next',
  'prev',
  'open',
  'close',
  'read',
  'write',
  'send',
  'recv',
  'call',
  'result',
  'results',
  'output',
  'input',
  'state',
  'store',
  'cache',
  'client',
  'server',
  'app',
  'api',
  'lib',
  'src',
  'bin',
  'dist',
  'min',
  'esm',
  'cjs',
  'umd',
  'json',
  'yaml',
  'yml',
  'toml',
  'xml',
  'html',
  'css',
  'js',
  'ts',
  'mjs',
  'jsx',
  'tsx',
  'py',
  'go',
  'rs',
  'md',
  'txt',
  'lock',
  'tar',
  'zip',
  'gz',
  'tgz',
  'bz2',
  'xz',
  'com',
  'org',
  'io',
  'net',
  'dev',
  'gov',
  'edu',
  'prototype',
  'constructor',
  'tostring',
  'valueof',
  'hasownproperty',
  'example',
  'github',
  'npmjs',
  'pypi',
  'crates',
  'advisory',
  'security',
  'vulnerability',
  'issue',
  'flaw',
  'bug',
  'patch',
  'fix',
  'upgrade',
  'update',
  'before',
  'after',
  'prior',
  'through',
  'allows',
  'enables',
  'causes',
  'leads',
  'results',
  'affects',
]);

const PACKAGE_SYMBOL_PREFIX_ALIASES: Readonly<Record<string, readonly string[]>> = Object.freeze({
  lodash: ['_'],
  'lodash-es': ['_', 'lodash'],
  underscore: ['_'],
  jquery: ['$'],
  jsonwebtoken: ['jwt'],
  querystring: ['qs'],
  handlebars: ['hbs'],
  'express-validator': ['validator'],
  pyyaml: ['yaml'],
  pyjwt: ['jwt'],
  pillow: ['pil', 'image'],
  beautifulsoup4: ['bs4', 'beautifulsoup'],
});

function buildPackageAliasSet(pkgName: string): Set<string> {
  const aliases = new Set<string>();
  const raw = pkgName.trim().toLowerCase();
  if (raw === '') return aliases;
  aliases.add(raw);

  // Scoped npm `@scope/name` or Go module `github.com/org/name`
  const segments = raw.split('/').filter((s) => s !== '');
  let base = segments[segments.length - 1] ?? raw;
  if (/^v\d+$/.test(base) && segments.length >= 2) {
    base = segments[segments.length - 2] ?? base;
  }
  if (base !== '') aliases.add(base);

  const candidates = [...aliases];
  for (const item of candidates) {
    const underscored = item.replaceAll('-', '_');
    const joined = item.replace(/[-_.]+/g, '');
    if (underscored !== '') aliases.add(underscored);
    if (joined.length >= 2) aliases.add(joined);
    const strippedPrefix = item.replace(/^(?:js|node|py|python|rust|go)[-_]/, '');
    if (strippedPrefix !== item && strippedPrefix.length >= 2) {
      aliases.add(strippedPrefix);
      aliases.add(strippedPrefix.replaceAll('-', '_'));
    }
    const pypiAlias = PYPI_IMPORT_ALIASES[item] ?? PYPI_IMPORT_ALIASES[item.replaceAll('_', '-')];
    if (pypiAlias !== undefined) aliases.add(pypiAlias);
    const extra =
      PACKAGE_SYMBOL_PREFIX_ALIASES[item] ??
      PACKAGE_SYMBOL_PREFIX_ALIASES[item.replaceAll('_', '-')];
    if (extra !== undefined) {
      for (const a of extra) aliases.add(a);
    }
  }
  return aliases;
}

function isSafeVulnerableSymbol(candidate: string, pkgAliases: ReadonlySet<string>): boolean {
  if (!/^[A-Za-z_][A-Za-z0-9_]{2,119}$/.test(candidate)) return false;
  if (/^[A-Z0-9]+$/.test(candidate)) return false;
  if (/^[0-9_]+$/.test(candidate)) return false;
  if (/^v\d+(?:[._]\d+)*$/i.test(candidate)) return false;
  const lower = candidate.toLowerCase();
  if (VULNERABLE_SYMBOL_STOPWORDS.has(lower)) return false;
  if (pkgAliases.has(lower)) return false;
  return true;
}

function isCodeShapedIdentifier(candidate: string): boolean {
  // camelCase (`zipObjectDeep`, `parseQuery`), multi-hump PascalCase (`FunctionName`, `SafeLoader`),
  // or snake_case (`unsafe_load`, `from_str`). Rejects ordinary single-word English prose.
  return (
    /^[a-z][a-z0-9]*[A-Z][A-Za-z0-9]*$/.test(candidate) ||
    /^[A-Z][a-z0-9]+[A-Z][A-Za-z0-9]*$/.test(candidate) ||
    /^[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+$/.test(candidate)
  );
}

const ADVISORY_QUALIFIED_RE =
  /(?:^|[\s`'"([,;])([A-Za-z_$@][A-Za-z0-9_$/-]{0,80})((?:\.[A-Za-z_][A-Za-z0-9_]{1,80}|::[A-Za-z_][A-Za-z0-9_]{1,80}){1,3})(?:\s*\(\s*\))?/g;
const ADVISORY_BACKTICK_CALL_RE = /`([A-Za-z_][A-Za-z0-9_]{2,119})\s*\(\s*\)`/g;
const ADVISORY_BACKTICK_QUALIFIED_RE =
  /`([A-Za-z_$][A-Za-z0-9_$-]{0,60})(?:\.|::)([A-Za-z_][A-Za-z0-9_]{2,119})(?:\s*\(\s*\))?`/g;
const ADVISORY_BACKTICK_LABEL_BEFORE_RE =
  /\b(?:function|method|helper|routine|handler|parser|symbol|call(?:ing)?|via)\s+`([A-Za-z_][A-Za-z0-9_]{2,119})`/gi;
const ADVISORY_BACKTICK_LABEL_AFTER_RE =
  /`([A-Za-z_][A-Za-z0-9_]{2,119})`\s+(?:function|method|helper|routine|handler|parser|symbol)\b/gi;
const ADVISORY_BARE_CALL_RE = /(?:^|[\s([,;:'])([A-Za-z_][A-Za-z0-9_]{2,119})\(\)/g;
const ADVISORY_LABELED_IN_PKG_RE =
  /\b([A-Za-z_][A-Za-z0-9_]{2,119})(?=\s+(?:function|method|helper|routine|handler)\s+(?:in|of)\s+[`'"]?([A-Za-z0-9_@./-]+)[`'"]?)/gi;
const ADVISORY_IDENT_IN_PKG_RE =
  /(?:^|[\s([,;:])([A-Za-z_][A-Za-z0-9_]{2,119})(?=\s+in\s+[`'"]?([A-Za-z0-9_@./-]+)[`'"]?)/g;

function normalizeAdvisoryPkgMention(raw: string): string {
  const trimmed = raw
    .replace(/[.,;:!?)]+$/, '')
    .trim()
    .toLowerCase();
  if (trimmed.startsWith('@')) {
    const slash = trimmed.indexOf('/');
    if (slash < 0) return trimmed;
    const atVer = trimmed.indexOf('@', slash + 1);
    return atVer >= 0 ? trimmed.slice(0, atVer) : trimmed;
  }
  const atVer = trimmed.indexOf('@');
  return atVer >= 0 ? trimmed.slice(0, atVer) : trimmed;
}

/**
 * Deterministically extracts vulnerable function/method identifiers from advisory metadata
 * (title, summary, description, evidence) while filtering out generic stopwords and prose noise.
 */
export function extractVulnerableSymbols(advisoryText: string, pkgName: string): string[] {
  const bounded = advisoryText.slice(0, 16_000);
  if (bounded.trim() === '') return [];
  const pkgAliases = buildPackageAliasSet(pkgName);
  const found: string[] = [];
  const seenLower = new Set<string>();

  const pushSymbol = (raw: string): void => {
    if (found.length >= REACHABILITY_MAX_SYMBOLS) return;
    const clean = raw.trim();
    if (!isSafeVulnerableSymbol(clean, pkgAliases)) return;
    const lower = clean.toLowerCase();
    if (seenLower.has(lower)) return;
    seenLower.add(lower);
    found.push(clean);
  };

  // 1. Qualified package member: `pkg.template()`, `tar.extract`, `yaml.load`, `qs.parse`, `pkg::fn`
  for (const match of bounded.matchAll(ADVISORY_QUALIFIED_RE)) {
    const left = (match[1] ?? '').trim().toLowerCase();
    const chain = match[2] ?? '';
    if (!pkgAliases.has(left)) continue;
    const parts = chain.split(/\.|::/).filter((p) => p !== '');
    const finalSeg = parts[parts.length - 1] ?? '';
    pushSymbol(finalSeg);
  }

  // 2. Backtick-quoted call or qualified member: `` `verify()` ``, `` `jwt.verify()` ``
  for (const match of bounded.matchAll(ADVISORY_BACKTICK_CALL_RE)) {
    pushSymbol(match[1] ?? '');
  }
  for (const match of bounded.matchAll(ADVISORY_BACKTICK_QUALIFIED_RE)) {
    const left = (match[1] ?? '').trim().toLowerCase();
    if (left === 'http' || left === 'https' || left === 'example') continue;
    pushSymbol(match[2] ?? '');
  }
  for (const match of bounded.matchAll(ADVISORY_BACKTICK_LABEL_BEFORE_RE)) {
    pushSymbol(match[1] ?? '');
  }
  for (const match of bounded.matchAll(ADVISORY_BACKTICK_LABEL_AFTER_RE)) {
    pushSymbol(match[1] ?? '');
  }

  // 3. Explicit call notation in prose: `template()`, `verify()`
  for (const match of bounded.matchAll(ADVISORY_BARE_CALL_RE)) {
    pushSymbol(match[1] ?? '');
  }

  // 4. `<Symbol> function/method in <pkg>` and code-shaped `<FunctionName> in <pkg>`
  for (const match of bounded.matchAll(ADVISORY_LABELED_IN_PKG_RE)) {
    const mention = normalizeAdvisoryPkgMention(match[2] ?? '');
    if (pkgAliases.has(mention)) {
      pushSymbol(match[1] ?? '');
    }
  }
  for (const match of bounded.matchAll(ADVISORY_IDENT_IN_PKG_RE)) {
    const ident = match[1] ?? '';
    const mention = normalizeAdvisoryPkgMention(match[2] ?? '');
    if (pkgAliases.has(mention) && isCodeShapedIdentifier(ident)) {
      pushSymbol(ident);
    }
  }

  return found;
}

function createLockfileGraph(): EcosystemLockfileGraph {
  return {
    directRoots: new Set<string>(),
    devRoots: new Set<string>(),
    adjacency: new Map<string, Set<string>>(),
    displayNames: new Map<string, string>(),
  };
}

function addLockfileGraphEdge(graph: EcosystemLockfileGraph, parent: string, child: string): void {
  if (parent === '' || child === '' || parent === child) return;
  if (!graph.adjacency.has(parent) && graph.adjacency.size >= REACHABILITY_MAX_GRAPH_NODES) {
    return;
  }
  let neighbors = graph.adjacency.get(parent);
  if (neighbors === undefined) {
    neighbors = new Set<string>();
    graph.adjacency.set(parent, neighbors);
  }
  neighbors.add(child);
}

/**
 * Extracts a canonical npm package name from a pnpm lockfile key (v6 `/pkg@ver`, v9 `pkg@ver`,
 * scoped `@scope/pkg@ver(peer@1.0.0)`, or `npm:real@ver`).
 */
export function extractPnpmPackageName(rawKey: string): string | null {
  let key = rawKey.trim();
  if (key === '') return null;
  if (key.startsWith('/')) key = key.slice(1);
  const parenIdx = key.indexOf('(');
  if (parenIdx >= 0) key = key.slice(0, parenIdx);
  if (key.startsWith('npm:')) key = key.slice(4);
  if (key === '') return null;

  if (key.startsWith('@')) {
    const slashIdx = key.indexOf('/');
    if (slashIdx < 0) return null;
    const afterScope = key.slice(slashIdx + 1);
    const atIdx = afterScope.indexOf('@');
    const nextSlash = afterScope.indexOf('/');
    const cut =
      atIdx >= 0 && nextSlash >= 0 ? Math.min(atIdx, nextSlash) : atIdx >= 0 ? atIdx : nextSlash;
    const name = cut >= 0 ? key.slice(0, slashIdx + 1 + cut) : key;
    return normalizeNpmSpecifier(name);
  }

  const atIdx = key.indexOf('@');
  const slashIdx = key.indexOf('/');
  const cut =
    atIdx >= 0 && slashIdx >= 0 ? Math.min(atIdx, slashIdx) : atIdx >= 0 ? atIdx : slashIdx;
  const name = cut >= 0 ? key.slice(0, cut) : key;
  return normalizeNpmSpecifier(name);
}

function recordPnpmDepMap(
  deps: Record<string, unknown> | null,
  parentPkg: string | null,
  rootBucket: Set<string> | null,
  graph: EcosystemLockfileGraph
): void {
  if (deps === null) return;
  for (const [depKey, depVal] of Object.entries(deps)) {
    const normalizedKey = normalizeNpmSpecifier(depKey);
    const targets = new Set<string>();
    if (normalizedKey !== null) targets.add(normalizedKey);
    if (typeof depVal === 'string') {
      const trimmedVal = depVal.trim();
      if (trimmedVal.startsWith('npm:') || trimmedVal.startsWith('/')) {
        const realTarget = extractPnpmPackageName(trimmedVal);
        if (realTarget !== null) targets.add(realTarget);
      }
    } else {
      const valObj = asPlainRecord(depVal);
      if (valObj !== null && typeof valObj.version === 'string') {
        const ver = valObj.version.trim();
        if (ver.startsWith('npm:') || ver.startsWith('/')) {
          const realTarget = extractPnpmPackageName(ver);
          if (realTarget !== null) targets.add(realTarget);
        }
      }
    }
    for (const target of targets) {
      if (rootBucket !== null) rootBucket.add(target);
      if (parentPkg !== null) addLockfileGraphEdge(graph, parentPkg, target);
    }
  }
}

/** Parses bounded dependency edges and direct roots from `pnpm-lock.yaml` (v6 and v9). */
export function parsePnpmLockGraph(text: string, target: EcosystemLockfileGraph): void {
  try {
    const raw: unknown = parseYaml(text);
    const doc = asPlainRecord(raw);
    if (doc === null) return;

    // Direct roots: top-level (single-package v6) and `importers` (v6/v9 workspaces).
    recordPnpmDepMap(asPlainRecord(doc.dependencies), null, target.directRoots, target);
    recordPnpmDepMap(asPlainRecord(doc.optionalDependencies), null, target.directRoots, target);
    recordPnpmDepMap(asPlainRecord(doc.devDependencies), null, target.devRoots, target);

    const importers = asPlainRecord(doc.importers);
    if (importers !== null) {
      for (const impVal of Object.values(importers)) {
        const imp = asPlainRecord(impVal);
        if (imp === null) continue;
        recordPnpmDepMap(asPlainRecord(imp.dependencies), null, target.directRoots, target);
        recordPnpmDepMap(asPlainRecord(imp.optionalDependencies), null, target.directRoots, target);
        recordPnpmDepMap(asPlainRecord(imp.devDependencies), null, target.devRoots, target);
      }
    }

    // Dependency graph edges: `snapshots` (v9) and `packages` (v6/v9).
    for (const sectionName of ['snapshots', 'packages'] as const) {
      const section = asPlainRecord(doc[sectionName]);
      if (section === null) continue;
      for (const [pkgKey, pkgVal] of Object.entries(section)) {
        const pkgName = extractPnpmPackageName(pkgKey);
        if (pkgName === null) continue;
        const pkgObj = asPlainRecord(pkgVal);
        if (pkgObj === null) continue;
        recordPnpmDepMap(asPlainRecord(pkgObj.dependencies), pkgName, null, target);
        recordPnpmDepMap(asPlainRecord(pkgObj.optionalDependencies), pkgName, null, target);
      }
    }
  } catch {
    // Ignore malformed pnpm-lock.yaml safely.
  }
}

function extractNpmLockPathPackage(pkgPath: string): string | null {
  const marker = 'node_modules/';
  const idx = pkgPath.lastIndexOf(marker);
  if (idx < 0) return null;
  const tail = pkgPath.slice(idx + marker.length);
  return normalizeNpmSpecifier(tail);
}

function recordLegacyNpmLockDeps(
  depsObj: Record<string, unknown>,
  parentPkg: string | null,
  target: EcosystemLockfileGraph,
  depth: number
): void {
  if (depth > REACHABILITY_MAX_CHAIN_DEPTH + 2) return;
  for (const [rawName, rawVal] of Object.entries(depsObj)) {
    const pkgName = normalizeNpmSpecifier(rawName);
    if (pkgName === null) continue;
    const entry = asPlainRecord(rawVal);
    if (parentPkg === null) {
      if (entry?.dev === true) target.devRoots.add(pkgName);
      else target.directRoots.add(pkgName);
    } else {
      addLockfileGraphEdge(target, parentPkg, pkgName);
    }
    if (entry === null) continue;
    const requires = asPlainRecord(entry.requires);
    if (requires !== null) {
      for (const reqName of Object.keys(requires)) {
        const child = normalizeNpmSpecifier(reqName);
        if (child !== null) addLockfileGraphEdge(target, pkgName, child);
      }
    }
    const nested = asPlainRecord(entry.dependencies);
    if (nested !== null) {
      recordLegacyNpmLockDeps(nested, pkgName, target, depth + 1);
    }
  }
}

/** Parses bounded dependency edges and direct roots from `package-lock.json` (v2/v3, plus v1 fallback). */
export function parsePackageLockGraph(text: string, target: EcosystemLockfileGraph): void {
  try {
    const raw: unknown = JSON.parse(text);
    const doc = asPlainRecord(raw);
    if (doc === null) return;

    const packages = asPlainRecord(doc.packages);
    if (packages !== null) {
      for (const [pkgPath, pkgVal] of Object.entries(packages)) {
        const entry = asPlainRecord(pkgVal);
        if (entry === null) continue;

        if (!pkgPath.includes('node_modules/')) {
          // Root package ("") or workspace package manifest entry.
          for (const sec of ['dependencies', 'optionalDependencies'] as const) {
            const deps = asPlainRecord(entry[sec]);
            if (deps === null) continue;
            for (const depName of Object.keys(deps)) {
              const clean = normalizeNpmSpecifier(depName);
              if (clean !== null) target.directRoots.add(clean);
            }
          }
          const devDeps = asPlainRecord(entry.devDependencies);
          if (devDeps !== null) {
            for (const depName of Object.keys(devDeps)) {
              const clean = normalizeNpmSpecifier(depName);
              if (clean !== null) target.devRoots.add(clean);
            }
          }
          continue;
        }

        const pkgName = extractNpmLockPathPackage(pkgPath);
        const aliasName = typeof entry.name === 'string' ? normalizeNpmSpecifier(entry.name) : null;
        const selfNames = new Set<string>();
        if (pkgName !== null) selfNames.add(pkgName);
        if (aliasName !== null) selfNames.add(aliasName);

        // Nested node_modules (`node_modules/a/node_modules/b`) implies `a -> b`.
        const lastMarkerIdx = pkgPath.lastIndexOf('node_modules/');
        if (lastMarkerIdx > 0 && pkgName !== null) {
          const parentPath = pkgPath.slice(0, lastMarkerIdx).replace(/\/+$/, '');
          const enclosingPkg = extractNpmLockPathPackage(parentPath);
          if (enclosingPkg !== null) {
            addLockfileGraphEdge(target, enclosingPkg, pkgName);
          }
        }

        for (const sec of ['dependencies', 'optionalDependencies'] as const) {
          const deps = asPlainRecord(entry[sec]);
          if (deps === null) continue;
          for (const depName of Object.keys(deps)) {
            const child = normalizeNpmSpecifier(depName);
            if (child === null) continue;
            for (const parent of selfNames) {
              addLockfileGraphEdge(target, parent, child);
            }
          }
        }
      }
      return;
    }

    const legacyDeps = asPlainRecord(doc.dependencies);
    if (legacyDeps !== null) {
      recordLegacyNpmLockDeps(legacyDeps, null, target, 0);
    }
  } catch {
    // Ignore malformed package-lock.json safely.
  }
}

/** Parses bounded dependency edges and workspace direct roots from `Cargo.lock`. */
export function parseCargoLockGraph(text: string, target: EcosystemLockfileGraph): void {
  try {
    const raw: unknown = parseToml(text);
    const doc = asPlainRecord(raw);
    if (doc === null || !Array.isArray(doc.package)) return;

    for (const item of doc.package) {
      const pkg = asPlainRecord(item);
      if (pkg === null || typeof pkg.name !== 'string') continue;
      const rawName = pkg.name.trim();
      if (rawName === '') continue;
      const pkgKey = normalizeCargoCrateName(rawName);
      if (!target.displayNames.has(pkgKey)) {
        target.displayNames.set(pkgKey, rawName);
      }
      const isLocalWorkspaceCrate = pkg.source === undefined;
      if (!Array.isArray(pkg.dependencies)) continue;

      for (const depItem of pkg.dependencies) {
        if (typeof depItem !== 'string') continue;
        const depRaw = (depItem.trim().split(/\s+/)[0] ?? '').trim();
        if (depRaw === '') continue;
        const depKey = normalizeCargoCrateName(depRaw);
        if (!target.displayNames.has(depKey)) {
          target.displayNames.set(depKey, depRaw);
        }
        if (isLocalWorkspaceCrate) {
          target.directRoots.add(depKey);
        }
        addLockfileGraphEdge(target, pkgKey, depKey);
      }
    }
  } catch {
    // Ignore malformed Cargo.lock safely.
  }
}

function bfsShortestChainFromRoots(
  adjacency: ReadonlyMap<string, ReadonlySet<string>>,
  roots: readonly string[],
  targetKey: string,
  maxDepth: number
): string[] | null {
  if (roots.length === 0) return null;
  const visited = new Set<string>();
  const queue: { node: string; path: string[] }[] = [];

  for (const root of roots) {
    if (root === targetKey || visited.has(root)) continue;
    visited.add(root);
    queue.push({ node: root, path: [root] });
  }

  let head = 0;
  while (head < queue.length) {
    const current = queue[head];
    head += 1;
    if (current === undefined) break;
    // Depth = number of edges = path.length - 1.
    if (current.path.length - 1 >= maxDepth) continue;

    const neighbors = adjacency.get(current.node);
    if (neighbors === undefined || neighbors.size === 0) continue;
    const sortedNeighbors = [...neighbors].sort();
    for (const next of sortedNeighbors) {
      if (next === targetKey) {
        return [...current.path, next];
      }
      if (visited.has(next)) continue;
      visited.add(next);
      queue.push({ node: next, path: [...current.path, next] });
    }
  }
  return null;
}

/**
 * Finds the shortest transitive dependency chain (up to `maxDepth` edges) from a direct
 * dependency root to `targetKey`. Prioritizes roots imported in production source first so a
 * prod-reachable transitive chain is never masked by an unrelated dev-only path.
 */
export function findShortestTransitiveChain(
  graph: EcosystemLockfileGraph,
  manifestDirect: ReadonlySet<string>,
  manifestDev: ReadonlySet<string>,
  targetKey: string,
  isProdImported: (rootKey: string) => boolean,
  maxDepth = REACHABILITY_MAX_CHAIN_DEPTH
): {
  readonly chain: string[];
  readonly rootKey: string;
  readonly viaDirectProdImport: boolean;
} | null {
  const effectiveMaxDepth = Math.min(maxDepth, REACHABILITY_MAX_TRANSITIVE_CHAIN - 1);
  const allProdDirect = new Set<string>([...manifestDirect, ...graph.directRoots]);
  const allDevDirect = new Set<string>([...manifestDev, ...graph.devRoots]);

  const prodImportedRoots: string[] = [];
  const otherProdRoots: string[] = [];
  const devOnlyRoots: string[] = [];

  for (const root of allProdDirect) {
    if (root === targetKey) continue;
    if (isProdImported(root)) prodImportedRoots.push(root);
    else otherProdRoots.push(root);
  }
  for (const root of allDevDirect) {
    if (root === targetKey || allProdDirect.has(root)) continue;
    if (isProdImported(root)) prodImportedRoots.push(root);
    else devOnlyRoots.push(root);
  }

  prodImportedRoots.sort();
  otherProdRoots.sort();
  devOnlyRoots.sort();

  const formatChain = (keys: readonly string[]): string[] =>
    keys
      .slice(0, REACHABILITY_MAX_TRANSITIVE_CHAIN)
      .map((k) => sanitizeText(graph.displayNames.get(k) ?? k, REACHABILITY_CHAIN_NODE_MAX) || k);

  // Pass 1: prod-imported direct dependencies (highest risk visibility).
  const prodChain = bfsShortestChainFromRoots(
    graph.adjacency,
    prodImportedRoots,
    targetKey,
    effectiveMaxDepth
  );
  if (prodChain !== null && prodChain[0] !== undefined) {
    return {
      chain: formatChain(prodChain),
      rootKey: prodChain[0],
      viaDirectProdImport: true,
    };
  }

  // Pass 2: remaining direct dependencies (prod manifests first, then dev roots).
  const fallbackChain = bfsShortestChainFromRoots(
    graph.adjacency,
    [...otherProdRoots, ...devOnlyRoots],
    targetKey,
    effectiveMaxDepth
  );
  if (fallbackChain !== null && fallbackChain[0] !== undefined) {
    return {
      chain: formatChain(fallbackChain),
      rootKey: fallbackChain[0],
      viaDirectProdImport: false,
    };
  }

  return null;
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

  const npmProdSymbols = new Map<string, Set<string>>();
  const pypiProdSymbols = new Map<string, Set<string>>();
  const goProdSymbols = new Map<string, Set<string>>();
  const cargoProdSymbols = new Map<string, Set<string>>();

  const manifests = {
    npm: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    pypi: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    go: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
    cargo: { hasManifest: false, direct: new Set<string>(), dev: new Set<string>() },
  };

  const lockfileGraphs = {
    npm: createLockfileGraph(),
    cargo: createLockfileGraph(),
  };

  let filesScanned = 0;
  let manifestsParsed = 0;
  let lockfilesParsed = 0;
  let skippedSymlinks = 0;
  let truncated = false;

  async function readSafeUtf8(fullPath: string, byteLimit = maxFileBytes): Promise<string | null> {
    let st;
    try {
      st = await lstat(fullPath);
    } catch {
      return null;
    }
    if (st.isSymbolicLink() || !st.isFile() || st.size > byteLimit) {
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
    if (buf.length > byteLimit || buf.includes(0)) return null;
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

      const isPnpmLock = lowerName === 'pnpm-lock.yaml';
      const isPackageLock = lowerName === 'package-lock.json';
      const isCargoLock = lowerName === 'cargo.lock';
      if (isPnpmLock || isPackageLock || isCargoLock) {
        if (lockfilesParsed < REACHABILITY_MAX_LOCKFILES) {
          const text = await readSafeUtf8(fullPath, REACHABILITY_MAX_LOCKFILE_BYTES);
          if (text !== null) {
            lockfilesParsed += 1;
            if (isPnpmLock) parsePnpmLockGraph(text, lockfileGraphs.npm);
            else if (isPackageLock) parsePackageLockGraph(text, lockfileGraphs.npm);
            else if (isCargoLock) parseCargoLockGraph(text, lockfileGraphs.cargo);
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
        const extracted = extractJsTsImportsAndSymbols(text);
        for (const hit of extracted.hits) {
          addImportSite(npmImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
        if (scope === 'prod') mergeProdSymbols(npmProdSymbols, extracted.symbolsByPkg);
      } else if (isPy) {
        const extracted = extractPythonImportsAndSymbols(text);
        for (const hit of extracted.hits) {
          addImportSite(pypiImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
        if (scope === 'prod') mergeProdSymbols(pypiProdSymbols, extracted.symbolsByPkg);
      } else if (isGo) {
        const extracted = extractGoImportsAndSymbols(text);
        for (const hit of extracted.hits) {
          addImportSite(goImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
        if (scope === 'prod') mergeProdSymbols(goProdSymbols, extracted.symbolsByPkg);
      } else if (isRs) {
        const extracted = extractRustImportsAndSymbols(text);
        for (const hit of extracted.hits) {
          addImportSite(cargoImports, hit.pkg, { path: normalizedPath, line: hit.line, scope });
        }
        if (scope === 'prod') mergeProdSymbols(cargoProdSymbols, extracted.symbolsByPkg);
      }
    }
  }

  await walk(rootReal, '');

  return {
    filesScanned,
    manifestsParsed,
    lockfilesParsed,
    skippedSymlinks,
    truncated,
    imports: {
      npm: npmImports,
      pypi: pypiImports,
      go: goImports,
      cargo: cargoImports,
    },
    prodSymbols: {
      npm: npmProdSymbols,
      pypi: pypiProdSymbols,
      go: goProdSymbols,
      cargo: cargoProdSymbols,
    },
    manifests,
    lockfileGraphs,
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
  readonly advisoryText?: string | null;
}

function prodSitesForPackage(
  index: RepoImportIndex,
  ecosystem: ReachabilityEcosystem,
  key: string
): FindingReachabilityImportSite[] {
  if (ecosystem === 'npm') {
    return deduplicateSites(index.imports.npm.get(key) ?? []).filter((s) => s.scope === 'prod');
  }
  if (ecosystem === 'cargo') {
    return deduplicateSites(index.imports.cargo.get(key) ?? []).filter((s) => s.scope === 'prod');
  }
  return [];
}

/**
 * Classifies one SCA package against a pre-built `RepoImportIndex` into a schema-validated
 * `FindingReachability` record, enriching with function-level symbol matching and lockfile
 * transitive chains while preserving fail-closed semantics.
 */
export function analyzePackageReachability(
  index: RepoImportIndex,
  query: PackageReachabilityQuery
): FindingReachability {
  const packageName = sanitizeText(query.packageName, REACHABILITY_PACKAGE_MAX) || 'unknown';
  const ecosystem = resolveReachabilityEcosystem(query.ecosystem, query.filePath);

  let matchedSites: FindingReachabilityImportSite[] = [];
  const usedProdSymbols = new Set<string>();
  let directDep: boolean | null = null;
  let devDep: boolean | null = null;
  let normalizedKey = packageName.toLowerCase();

  if (ecosystem === 'npm') {
    normalizedKey = packageName.toLowerCase();
    matchedSites = deduplicateSites(index.imports.npm.get(normalizedKey) ?? []);
    for (const sym of index.prodSymbols.npm.get(normalizedKey) ?? []) {
      usedProdSymbols.add(sym);
    }
    if (index.manifests.npm.hasManifest) {
      directDep = index.manifests.npm.direct.has(normalizedKey);
      devDep = index.manifests.npm.dev.has(normalizedKey);
    }
  } else if (ecosystem === 'pypi') {
    const importKey = normalizePypiImportName(packageName);
    const manifestKey = normalizePypiManifestKey(packageName);
    normalizedKey = manifestKey;
    const altSites =
      importKey === manifestKey
        ? (index.imports.pypi.get(importKey) ?? [])
        : [
            ...(index.imports.pypi.get(importKey) ?? []),
            ...(index.imports.pypi.get(manifestKey) ?? []),
          ];
    matchedSites = deduplicateSites(altSites);
    for (const sym of index.prodSymbols.pypi.get(importKey) ?? []) usedProdSymbols.add(sym);
    if (manifestKey !== importKey) {
      for (const sym of index.prodSymbols.pypi.get(manifestKey) ?? []) usedProdSymbols.add(sym);
    }
    if (index.manifests.pypi.hasManifest) {
      directDep = index.manifests.pypi.direct.has(manifestKey);
      devDep = index.manifests.pypi.dev.has(manifestKey);
    }
  } else if (ecosystem === 'go') {
    const mod = packageName.replace(/\/+$/, '');
    normalizedKey = mod;
    const prefix = `${mod}/`;
    const collected: FindingReachabilityImportSite[] = [];
    for (const [impPath, sites] of index.imports.go) {
      if (impPath === mod || impPath.startsWith(prefix)) {
        collected.push(...sites);
      }
    }
    for (const [impPath, syms] of index.prodSymbols.go) {
      if (impPath === mod || impPath.startsWith(prefix)) {
        for (const sym of syms) usedProdSymbols.add(sym);
      }
    }
    matchedSites = deduplicateSites(collected);
    if (index.manifests.go.hasManifest) {
      directDep = index.manifests.go.direct.has(mod);
      devDep = index.manifests.go.dev.has(mod);
    }
  } else if (ecosystem === 'cargo') {
    const crateKey = normalizeCargoCrateName(packageName);
    normalizedKey = crateKey;
    matchedSites = deduplicateSites(index.imports.cargo.get(crateKey) ?? []);
    for (const sym of index.prodSymbols.cargo.get(crateKey) ?? []) {
      usedProdSymbols.add(sym);
    }
    if (index.manifests.cargo.hasManifest) {
      directDep = index.manifests.cargo.direct.has(crateKey);
      devDep = index.manifests.cargo.dev.has(crateKey);
    }
  }

  const prodSites = matchedSites.filter((s) => s.scope === 'prod');
  const testSites = matchedSites.filter((s) => s.scope === 'test_or_fixture');
  const prodCount = prodSites.length;
  const testCount = testSites.length;

  const vulnerableSymbols =
    typeof query.advisoryText === 'string' && query.advisoryText.trim() !== ''
      ? extractVulnerableSymbols(query.advisoryText, packageName)
      : [];

  let status: FindingReachability['status'];
  let confidence: FindingReachability['confidence'];
  let citedSites: FindingReachabilityImportSite[];
  let rationale: string;
  let symbolReachability: ReachabilitySymbolStatus | undefined;
  let invokedSymbols: string[] | undefined;
  let transitiveChain: string[] | undefined;
  let viaDirectProdImport: boolean | undefined;

  if (prodCount > 0) {
    status = 'direct_prod_imported';
    confidence = 'high';
    citedSites = prodSites.slice(0, REACHABILITY_MAX_IMPORT_SITES);
    const first = citedSites[0];
    const firstCite = first === undefined ? '' : ` (first: ${first.path}:${String(first.line)})`;

    if (vulnerableSymbols.length > 0) {
      const matched = vulnerableSymbols.filter((sym) => usedProdSymbols.has(sym));
      if (matched.length > 0) {
        symbolReachability = 'symbol_invoked_in_prod';
        invokedSymbols = matched.slice(0, REACHABILITY_MAX_SYMBOLS);
        const symList = invokedSymbols.map((s) => `${s}()`).join(', ');
        rationale = `Imported in ${String(prodCount)} production source site${prodCount === 1 ? '' : 's'}${firstCite}; vulnerable symbol ${symList} referenced in prod source.`;
      } else if (index.truncated) {
        symbolReachability = 'symbol_unknown';
        rationale = `Imported in ${String(prodCount)} production source site${prodCount === 1 ? '' : 's'}${firstCite}; repository hit static file cap so symbol usage remains unverified.`;
      } else {
        symbolReachability = 'package_imported_symbol_unused';
        invokedSymbols = [];
        const symList = vulnerableSymbols.map((s) => `${s}()`).join(', ');
        rationale = `Package ${packageName} imported in prod, but vulnerable symbol ${symList} was not matched statically (verify dynamic usage before dismissing).`;
      }
    } else {
      symbolReachability = 'symbol_unknown';
      rationale = `Imported in ${String(prodCount)} production source site${prodCount === 1 ? '' : 's'}${firstCite}.`;
    }
  } else {
    // Trace shortest lockfile transitive dependency chain when the package is not directly imported.
    let traced: ReturnType<typeof findShortestTransitiveChain> = null;
    if (
      directDep !== true &&
      (ecosystem === 'npm' || ecosystem === 'cargo') &&
      index.lockfileGraphs[ecosystem].adjacency.size > 0
    ) {
      const graph = index.lockfileGraphs[ecosystem];
      const manifestSet = index.manifests[ecosystem];
      traced = findShortestTransitiveChain(
        graph,
        manifestSet.direct,
        manifestSet.dev,
        normalizedKey,
        (rootKey) => prodSitesForPackage(index, ecosystem, rootKey).length > 0
      );
    }

    if (vulnerableSymbols.length > 0) {
      symbolReachability = 'symbol_unknown';
    }

    if (traced !== null && traced.viaDirectProdImport) {
      const rootSites = prodSitesForPackage(index, ecosystem, traced.rootKey);
      const firstRoot = rootSites[0];
      const rootCite =
        firstRoot === undefined ? '' : ` (imported at ${firstRoot.path}:${String(firstRoot.line)})`;
      status = 'transitive_or_unknown';
      confidence = 'medium';
      citedSites = [];
      transitiveChain = traced.chain;
      viaDirectProdImport = true;
      rationale = `Transitive via prod-imported direct dependency: ${traced.chain.join(' -> ')}${rootCite}.`;
    } else if (index.truncated) {
      // Fail-closed when repository exceeded the 4,000-file static scan cap: uninspected source
      // files may still import this dependency in production.
      status = 'transitive_or_unknown';
      confidence = 'low';
      citedSites = [];
      if (traced !== null) {
        transitiveChain = traced.chain;
      }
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
    } else if (traced !== null) {
      status = 'transitive_or_unknown';
      confidence = 'low';
      citedSites = [];
      transitiveChain = traced.chain;
      viaDirectProdImport = false;
      rationale = `Transitive dependency chain: ${traced.chain.join(' -> ')} (direct dependency ${traced.chain[0] ?? traced.rootKey} is not statically imported in production source).`;
    } else {
      status = 'transitive_or_unknown';
      confidence = 'low';
      citedSites = [];
      rationale =
        ecosystem === 'unknown'
          ? 'Static import reachability is not supported for this package ecosystem; manual triage required.'
          : 'Present transitively in lockfile with no direct source import found; a transitive call chain remains possible.';
    }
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
    ...(symbolReachability !== undefined ? { symbol_reachability: symbolReachability } : {}),
    ...(vulnerableSymbols.length > 0 ? { vulnerable_symbols: vulnerableSymbols } : {}),
    ...(invokedSymbols !== undefined ? { invoked_symbols: invokedSymbols } : {}),
    ...(transitiveChain !== undefined ? { transitive_chain: transitiveChain } : {}),
    ...(viaDirectProdImport !== undefined ? { via_direct_prod_import: viaDirectProdImport } : {}),
  });
}

/** Whether a scanner finding namespace represents a dependency/SCA vulnerability finding. */
export function isScaReachabilityNamespace(namespace: string): boolean {
  return namespace === 'osv' || namespace === 'trivy_vuln';
}

export interface ScaAdvisoryContext {
  readonly title?: string | null;
  readonly description?: string | null;
}

/**
 * Extracts package name, ecosystem, and optional advisory metadata from an OSV / Trivy SCA
 * finding's evidence object. Returns `null` for non-SCA findings (such as IaC misconfigs/secrets).
 */
export function extractScaTargetFromEvidence(
  namespace: string,
  evidence: Readonly<Record<string, unknown>>,
  filePath: string,
  advisory?: ScaAdvisoryContext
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

  const textParts: string[] = [];
  if (typeof advisory?.title === 'string' && advisory.title.trim() !== '') {
    textParts.push(advisory.title.trim());
  }
  if (typeof advisory?.description === 'string' && advisory.description.trim() !== '') {
    textParts.push(advisory.description.trim());
  }
  for (const field of ['summary', 'title', 'description', 'details'] as const) {
    const val = evidence[field];
    if (typeof val === 'string' && val.trim() !== '') {
      textParts.push(val.trim());
    }
  }
  const advisoryText = textParts.length > 0 ? textParts.join('\n') : null;

  return {
    packageName: rawPkg,
    ecosystem: rawEco,
    filePath,
    ...(advisoryText !== null ? { advisoryText } : {}),
  };
}
