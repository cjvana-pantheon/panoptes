#!/usr/bin/env node
// Unified deterministic CLI runner for all 5 Panoptes flagship novel scanners:
//   1. agent-guard  (AI agent, MCP, IDE hook & prompt-smuggling scanner)
//   2. auth-parity  (Route-outlier & reverse-proxy authentication parity matrix)
//   3. intent-drift (Lockfile & workflow supply-chain intent-drift analyzer)
//   4. attack-delta (Pre-merge attack-path delta & multi-layer toxic combinations)
//   5. hndl-pqc     (Post-quantum CBOM & Mosca HNDL urgency roadmap)
//
// Zero database requirement, symlink-safe filesystem traversal, strict secret redaction,
// merged SARIF 2.1.0 output compatible with GitHub Code Scanning and Panoptes intake.

import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  closeSync,
  constants as fsConstants,
  fstatSync,
  mkdirSync,
  openSync,
  readSync,
  readdirSync,
  realpathSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { agentGuardToSarif, scanAgentSupplyChain } from '../agent-guard/index.js';
import { authParityToSarif, scanAuthParity } from '../auth-parity/index.js';
import { type MigrationModel, readMigrations } from '../code/checks/migrations.js';
import { supabaseRoots } from '../code/checks/platform.js';
import { isStaticAnalysisRulePath } from '../code/classification.js';
import type { AttackPathDeltaReport, AttackSecurityGraph } from '../graph/attack-delta-types.js';
import {
  attackDeltaToSarif,
  computeAttackPathDeltaFromDiff,
  fromPanoptesGraph,
} from '../graph/attack-delta.js';
import { extractGraph } from '../graph/extract.js';
import {
  PQC_MAX_FILE_BYTES,
  isPqcMockOrTestHelperPath,
  isPqcScannablePath,
  scanPqcFilesWithHndl,
} from '../pqc/cbom.js';
import { HNDL_POLICY_FILENAME, hndlToSarif } from '../pqc/hndl.js';
import {
  type ActionUpdateProvenance,
  type PullChangedFileInput,
  detectLockfileKind,
  intentDriftToSarif,
  scanPullIntentDrift,
} from '../supply/intent-drift.js';

export const PANOPTES_SCAN_VERSION = '1.0.0';
export const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
export const SARIF_VERSION = '2.1.0';
export const TOOL_NAME = 'Panoptes Scan';
export const TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';

export const ALL_NOVEL_ENGINES = [
  'agent-guard',
  'auth-parity',
  'intent-drift',
  'attack-delta',
  'hndl-pqc',
] as const;

export type NovelEngineName = (typeof ALL_NOVEL_ENGINES)[number];

export const FULL_TREE_ENGINES: readonly NovelEngineName[] = [
  'agent-guard',
  'auth-parity',
  'hndl-pqc',
];

export const DIFF_BASED_ENGINES: readonly NovelEngineName[] = ['intent-drift', 'attack-delta'];

export type ScanSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';
export type FailOnThreshold = ScanSeverity | 'none';

const SEVERITY_RANK: Readonly<Record<ScanSeverity, number>> = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const FAIL_ON_LEVELS: readonly FailOnThreshold[] = ['critical', 'high', 'medium', 'low', 'none'];

const ENGINE_ALIASES: Readonly<Record<string, NovelEngineName>> = Object.freeze({
  'agent-guard': 'agent-guard',
  agent_guard: 'agent-guard',
  agentguard: 'agent-guard',
  'auth-parity': 'auth-parity',
  auth_parity: 'auth-parity',
  authparity: 'auth-parity',
  'intent-drift': 'intent-drift',
  intent_drift: 'intent-drift',
  intentdrift: 'intent-drift',
  'attack-delta': 'attack-delta',
  attack_delta: 'attack-delta',
  attackdelta: 'attack-delta',
  'hndl-pqc': 'hndl-pqc',
  hndl_pqc: 'hndl-pqc',
  'pqc-hndl': 'hndl-pqc',
  pqc_hndl: 'hndl-pqc',
  hndl: 'hndl-pqc',
  pqc: 'hndl-pqc',
});

const SAFE_GIT_REF_RE = /^[A-Za-z0-9._/@~^:{}-]{1,256}$/;

const SKIPPED_WALK_DIRS = new Set<string>([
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
  '.next',
  '.nuxt',
  '.svelte-kit',
  '.turbo',
  '.cache',
  'coverage',
  'vendor',
  '__pycache__',
  '.venv',
  'venv',
  'target',
  '.panoptes-dogfood',
  'test',
  'tests',
  '__tests__',
  '__mocks__',
  'e2e',
  'fixtures',
  '__fixtures__',
  'testdata',
  '.storybook',
  '__stories__',
]);

const MAX_PQC_FILES = 15_000;
const MAX_PQC_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_LOCKFILE_BYTES = 16 * 1024 * 1024;
const MAX_BASELINE_READ_BYTES = 2 * 1024 * 1024;
const MAX_BASELINE_GIT_SHOWS = 600;
const MAX_WALK_DEPTH = 24;

const SECRET_TEXT_PATTERNS: readonly RegExp[] = [
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/g,
  /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g,
  /\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\b/g,
  /\bsk-(?:proj-|ant-|or-v1-|live-|test-)?[A-Za-z0-9_-]{16,}\b/g,
  /\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g,
  /\bAIza[0-9A-Za-z_-]{30,}\b/g,
  /\b(?:panoptes|pansl)_[A-Za-z0-9_-]{16,}\b/g,
  /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g,
  /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}(?=\s|$)/gi,
  /([a-z][a-z0-9+.-]{0,31}:\/\/[^/\s:@]{1,64}:)([^/\s@]+)(@)/gi,
];

export class ScanUsageError extends Error {
  readonly exitCode = 2;
  constructor(message: string) {
    super(message);
    this.name = 'ScanUsageError';
  }
}

export interface ScanCliOptions {
  help: boolean;
  version: boolean;
  dir: string;
  engines: NovelEngineName[];
  enginesExplicit: boolean;
  baseRef: string;
  sarifOut: string;
  attackDeltaOut: string;
  perEngineDir: string;
  failOn: FailOnThreshold;
  json: boolean;
}

export interface ScanEngineStatus {
  engine: NovelEngineName;
  status: 'executed' | 'not_run';
  findings: number;
  durationMs: number;
  note?: string;
}

export interface MergedSarifRule {
  id: string;
  name?: string;
  shortDescription?: { text: string };
  fullDescription?: { text: string };
  help?: { text: string; markdown?: string };
  defaultConfiguration?: { level: 'error' | 'warning' | 'note' };
  properties?: Record<string, unknown>;
}

export interface MergedSarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations: Array<{
    physicalLocation: {
      artifactLocation: { uri: string };
      region: { startLine: number; endLine?: number; startColumn?: number };
    };
  }>;
  relatedLocations?: unknown[];
  codeFlows?: unknown[];
  partialFingerprints: {
    primaryLocationLineHash: string;
  };
  properties: Record<string, unknown>;
}

export interface MergedSarifDocument {
  $schema: typeof SARIF_SCHEMA_URI;
  version: typeof SARIF_VERSION;
  runs: [
    {
      tool: {
        driver: {
          name: string;
          version: string;
          informationUri: string;
          rules: MergedSarifRule[];
        };
      };
      invocations: [
        {
          executionSuccessful: true;
          properties: {
            enginesRequested: NovelEngineName[];
            enginesExecuted: NovelEngineName[];
            enginesNotRun: NovelEngineName[];
            baseRef: string | null;
          };
        },
      ];
      results: MergedSarifResult[];
    },
  ];
}

export interface UnifiedScanResult {
  command: 'scan';
  version: string;
  rootDir: string;
  baseRef: string | null;
  resolvedBaseCommit: string | null;
  passed: boolean;
  exitCode: 0 | 1;
  failOn: FailOnThreshold;
  totalFindings: number;
  blockingFindings: number;
  counts: Record<ScanSeverity, number>;
  engineStatuses: ScanEngineStatus[];
  sarifOutput: string | null;
  attackDeltaOutput: string | null;
  attackDeltaSummary: {
    verdict: string;
    newPathCount: number;
    shortenedPathCount: number;
    elevatedPathCount: number;
    newToxicCombinationCount: number;
    newlyReachableCrownJewelCount: number;
    netRiskDelta: number;
  } | null;
  sarif: MergedSarifDocument;
  attackDeltaReport: AttackPathDeltaReport | null;
}

export function normalizeNovelEngineName(raw: string): NovelEngineName | null {
  const key = raw.trim().toLowerCase();
  return Object.hasOwn(ENGINE_ALIASES, key) ? (ENGINE_ALIASES[key] ?? null) : null;
}

export function redactScanText(value: string): string {
  if (!value) return '';
  let text = value.replace(/\r\n?/g, '\n');
  let cleaned = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 9 || code === 10 || (code >= 32 && code !== 127)) {
      cleaned += text[i];
    }
  }
  text = cleaned.toWellFormed();
  text = text.replace(SECRET_TEXT_PATTERNS[0]!, '[REDACTED_PRIVATE_KEY]');
  for (let i = 1; i <= 9; i += 1) {
    text = text.replace(SECRET_TEXT_PATTERNS[i]!, '[REDACTED]');
  }
  text = text.replace(SECRET_TEXT_PATTERNS[10]!, '$1[REDACTED]');
  text = text.replace(SECRET_TEXT_PATTERNS[11]!, '$1[REDACTED]$3');
  return text.trim();
}

export function sanitizeSarifUri(rawPath: string, rootDir = ''): string {
  if (!rawPath || rawPath.trim() === '') return 'repository';
  let candidate = rawPath.trim().toWellFormed().replaceAll('\\', '/');
  if (candidate.startsWith('file://')) {
    try {
      candidate = decodeURIComponent(new URL(candidate).pathname);
    } catch {
      candidate = candidate.slice('file://'.length);
    }
  }
  const normRoot = rootDir ? rootDir.replaceAll('\\', '/').replace(/\/+$/, '') : '';
  if (normRoot && candidate.startsWith(`${normRoot}/`)) {
    candidate = candidate.slice(normRoot.length + 1);
  } else if (candidate.startsWith('/work/')) {
    candidate = candidate.slice('/work/'.length);
  } else if (candidate.startsWith('/')) {
    candidate = candidate.replace(/^\/+/, '');
  }
  candidate = path.posix.normalize(candidate).replace(/^\.\//, '');
  if (!candidate || candidate === '.' || candidate === '..' || candidate.startsWith('../')) {
    return 'repository';
  }
  const segments = candidate
    .split('/')
    .map((seg) => seg.trim().replace(/[\p{Cc}\p{Cf}<>%?#:\\]/gu, '_'))
    .filter((seg) => seg !== '' && seg !== '.' && seg !== '..');
  if (segments.length === 0) return 'repository';
  return segments.join('/').slice(0, 700);
}

export function usageText(): string {
  return [
    'Panoptes unified novel deterministic security scanner (panoptes scan)',
    '',
    'Runs Panoptes native zero-network analyzers locally or in CI and emits',
    'strictly redacted SARIF 2.1.0 and optional Attack-Path Delta JSON:',
    '  agent-guard   AI agent, MCP, IDE hook, and prompt-smuggling scanner',
    '  auth-parity   Route-outlier and reverse-proxy authentication parity matrix',
    '  intent-drift  Lockfile and workflow supply-chain intent-drift analyzer',
    '  attack-delta  Pre-merge attack-path delta and multi-layer toxic combinations',
    '  hndl-pqc      Post-quantum CBOM and Mosca HNDL urgency roadmap',
    '',
    'Usage:',
    '  panoptes scan [options]',
    '  node scripts/panoptes-scan.mjs [options]',
    '',
    'Options:',
    '  --dir <path>                 Repository directory to scan (default: cwd)',
    '  --engines <csv>              Comma-separated subset of engines or "all"',
    '                               (default: all applicable; adds intent-drift & attack-delta when --base-ref is set)',
    '  --base-ref <git-ref>         Git base ref/commit for diff-based engines (intent-drift, attack-delta)',
    '  --sarif <file>               Write merged redacted SARIF 2.1.0 report to file',
    '  --attack-delta-out <file>    Write Attack-Path Delta JSON report to file',
    '  --per-engine-dir <dir>       Write per-engine SARIF/JSON outputs (<engine>.json) into directory',
    '  --fail-on <level>            Fail (exit 1) at >= severity: critical|high|medium|low|none (default: none)',
    '  --json                       Emit structured JSON summary to stdout',
    '  --version, -v                Print scanner CLI version',
    '  --help, -h                   Show this message',
    '',
    'Examples:',
    '  panoptes scan --dir . --engines agent-guard,auth-parity,hndl-pqc',
    '  panoptes scan --dir . --base-ref origin/main --sarif panoptes-scan.sarif --attack-delta-out attack-delta.json',
  ].join('\n');
}

export function parseScanArgs(argv: readonly string[]): ScanCliOptions {
  const options: ScanCliOptions = {
    help: false,
    version: false,
    dir: process.cwd(),
    engines: [],
    enginesExplicit: false,
    baseRef: '',
    sarifOut: '',
    attackDeltaOut: '',
    perEngineDir: '',
    failOn: 'none',
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eqIdx = token.indexOf('=');
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : null;

    const nextValue = (): string => {
      if (inlineVal !== null) return inlineVal;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new ScanUsageError(`Missing value for ${flag}.`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--version':
      case '-v':
        options.version = true;
        break;
      case '--dir':
        options.dir = nextValue();
        break;
      case '--engines': {
        const rawCsv = nextValue();
        options.enginesExplicit = true;
        const parsed: NovelEngineName[] = [];
        for (const item of rawCsv.split(',')) {
          const trimmed = item.trim().toLowerCase();
          if (!trimmed) continue;
          if (trimmed === 'all') {
            for (const eng of ALL_NOVEL_ENGINES) {
              if (!parsed.includes(eng)) parsed.push(eng);
            }
            continue;
          }
          const normalized = normalizeNovelEngineName(trimmed);
          if (!normalized) {
            throw new ScanUsageError(
              `Unsupported engine "${item.trim()}". Expected any of: ${ALL_NOVEL_ENGINES.join(', ')}.`
            );
          }
          if (!parsed.includes(normalized)) parsed.push(normalized);
        }
        if (parsed.length === 0) {
          throw new ScanUsageError(
            `Specify at least one engine in --engines (${ALL_NOVEL_ENGINES.join(', ')}).`
          );
        }
        options.engines = parsed;
        break;
      }
      case '--base-ref': {
        const ref = nextValue().trim();
        if (!ref || ref.startsWith('-') || ref.includes('..') || !SAFE_GIT_REF_RE.test(ref)) {
          throw new ScanUsageError(
            'Invalid --base-ref value. Provide a single git ref or commit SHA without leading "-" or "..".'
          );
        }
        options.baseRef = ref;
        break;
      }
      case '--sarif':
        options.sarifOut = nextValue();
        break;
      case '--attack-delta-out':
        options.attackDeltaOut = nextValue();
        break;
      case '--per-engine-dir':
        options.perEngineDir = nextValue();
        break;
      case '--fail-on': {
        const raw = nextValue().trim().toLowerCase();
        if (!FAIL_ON_LEVELS.includes(raw as FailOnThreshold)) {
          throw new ScanUsageError(
            `Invalid --fail-on value "${raw}". Expected one of: ${FAIL_ON_LEVELS.join(', ')}.`
          );
        }
        options.failOn = raw as FailOnThreshold;
        break;
      }
      case '--json':
        options.json = true;
        break;
      default:
        throw new ScanUsageError(`Unknown option "${flag}". Run "panoptes scan --help" for usage.`);
    }
  }

  return options;
}

function execGit(
  rootDir: string,
  args: readonly string[],
  maxBuffer = 32 * 1024 * 1024
): { status: number; stdout: string; stderr: string } {
  const res = spawnSync('git', ['-c', `safe.directory=${rootDir}`, ...args], {
    cwd: rootDir,
    encoding: 'utf8',
    maxBuffer,
    shell: false,
    timeout: 60_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    status: typeof res.status === 'number' ? res.status : 1,
    stdout: typeof res.stdout === 'string' ? res.stdout : '',
    stderr: typeof res.stderr === 'string' ? res.stderr : '',
  };
}

function readRegularFileBounded(absPath: string, maxBytes: number): string | null {
  let fd: number;
  try {
    const flags =
      fsConstants.O_RDONLY |
      (typeof fsConstants.O_NOFOLLOW === 'number' ? fsConstants.O_NOFOLLOW : 0);
    fd = openSync(absPath, flags);
  } catch {
    return null;
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.size > maxBytes) return null;
    const chunks: Buffer[] = [];
    let total = 0;
    const buf = Buffer.allocUnsafe(Math.min(65_536, Math.max(1024, maxBytes + 1)));
    while (total <= maxBytes) {
      const n = readSync(fd, buf, 0, buf.length, null);
      if (n <= 0) break;
      total += n;
      if (total > maxBytes) return null;
      chunks.push(Buffer.from(buf.subarray(0, n)));
    }
    const merged = Buffer.concat(chunks);
    // Skip binary files containing NUL bytes.
    if (merged.includes(0)) return null;
    return merged.toString('utf8');
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

function collectPqcRepoFiles(rootDir: string): Array<{ path: string; content: string }> {
  const files: Array<{ path: string; content: string }> = [];
  let totalBytes = 0;

  const stack: Array<{ absDir: string; relDir: string; depth: number }> = [
    { absDir: rootDir, relDir: '', depth: 0 },
  ];

  while (stack.length > 0 && files.length < MAX_PQC_FILES && totalBytes < MAX_PQC_TOTAL_BYTES) {
    const current = stack.pop()!;
    let entries;
    try {
      entries = readdirSync(current.absDir, { withFileTypes: true }).sort((a, b) =>
        a.name.localeCompare(b.name)
      );
    } catch {
      continue;
    }

    for (let i = entries.length - 1; i >= 0; i -= 1) {
      const entry = entries[i]!;
      if (entry.isSymbolicLink()) continue;
      const relPath = current.relDir ? `${current.relDir}/${entry.name}` : entry.name;
      const absPath = path.join(current.absDir, entry.name);

      if (entry.isDirectory()) {
        if (SKIPPED_WALK_DIRS.has(entry.name.toLowerCase()) || current.depth >= MAX_WALK_DEPTH) {
          continue;
        }
        stack.push({ absDir: absPath, relDir: relPath, depth: current.depth + 1 });
        continue;
      }

      if (!entry.isFile()) continue;
      // Never scan the HNDL policy file itself as source code; scanPqcFilesWithHndl loads it as policy.
      if (entry.name === HNDL_POLICY_FILENAME) continue;
      if (isPqcMockOrTestHelperPath(relPath) || isStaticAnalysisRulePath(relPath)) continue;
      const isSqlContext = entry.name.toLowerCase().endsWith('.sql');
      if (!isPqcScannablePath(relPath) && !isSqlContext) continue;
      if (files.length >= MAX_PQC_FILES || totalBytes >= MAX_PQC_TOTAL_BYTES) break;

      const content = readRegularFileBounded(absPath, PQC_MAX_FILE_BYTES);
      if (content === null) continue;
      const bytes = Buffer.byteLength(content, 'utf8');
      if (totalBytes + bytes > MAX_PQC_TOTAL_BYTES) continue;
      totalBytes += bytes;
      files.push({ path: relPath, content });
    }
  }

  files.sort((a, b) => a.path.localeCompare(b.path));
  return files;
}

interface ResolvedGitBaseline {
  baseRefLabel: string;
  baseCommit: string;
  unifiedDiff: string;
}

function resolveGitBaseline(rootDir: string, explicitBaseRef: string): ResolvedGitBaseline | null {
  const inside = execGit(rootDir, ['rev-parse', '--is-inside-work-tree']);
  if (inside.status !== 0 || inside.stdout.trim() !== 'true') {
    if (explicitBaseRef) {
      throw new ScanUsageError(
        `--base-ref "${explicitBaseRef}" requires a git repository at "${rootDir}".`
      );
    }
    return null;
  }

  const targetRef = explicitBaseRef || 'HEAD';
  const verified = execGit(rootDir, ['rev-parse', '--verify', `${targetRef}^{commit}`]);
  if (verified.status !== 0 || !verified.stdout.trim()) {
    if (explicitBaseRef) {
      throw new ScanUsageError(
        `Unable to resolve --base-ref "${explicitBaseRef}" in git repository "${rootDir}".`
      );
    }
    return null;
  }
  const refCommit = verified.stdout.trim();

  let baseCommit = refCommit;
  if (explicitBaseRef) {
    const headCheck = execGit(rootDir, ['rev-parse', '--verify', 'HEAD^{commit}']);
    if (headCheck.status === 0 && headCheck.stdout.trim()) {
      const mb = execGit(rootDir, ['merge-base', refCommit, 'HEAD']);
      if (mb.status === 0 && mb.stdout.trim()) {
        baseCommit = mb.stdout.trim();
      }
    }
  }

  const diffRes = execGit(rootDir, ['diff', '--no-color', '--unified=3', baseCommit]);
  const unifiedDiff = diffRes.status === 0 ? diffRes.stdout : '';
  return {
    baseRefLabel: targetRef,
    baseCommit,
    unifiedDiff,
  };
}

function readGitBlobAtCommit(
  rootDir: string,
  commit: string,
  relPath: string,
  maxBytes: number
): string | null {
  if (relPath.startsWith('-') || relPath.includes('\0') || relPath.includes('..')) return null;
  const res = execGit(rootDir, ['show', `${commit}:${relPath}`], maxBytes + 65_536);
  if (res.status !== 0) return null;
  if (Buffer.byteLength(res.stdout, 'utf8') > maxBytes) return null;
  return res.stdout;
}

async function extractBaselineAttackGraph(
  rootDir: string,
  baseCommit: string
): Promise<AttackSecurityGraph> {
  const treeRes = execGit(rootDir, ['ls-tree', '-r', '-z', '--name-only', baseCommit]);
  if (treeRes.status !== 0 || !treeRes.stdout) {
    return { nodes: [], edges: [] };
  }
  const paths = treeRes.stdout
    .split('\0')
    .map((p) => p.trim())
    .filter(Boolean);
  if (paths.length === 0) {
    return { nodes: [], edges: [] };
  }

  const cache = new Map<string, string | undefined>();
  let gitShowCount = 0;

  const readBaselineFile = (relPath: string): Promise<string | undefined> => {
    if (cache.has(relPath)) return Promise.resolve(cache.get(relPath));
    if (gitShowCount >= MAX_BASELINE_GIT_SHOWS) {
      cache.set(relPath, undefined);
      return Promise.resolve(undefined);
    }
    gitShowCount += 1;
    const text = readGitBlobAtCommit(rootDir, baseCommit, relPath, MAX_BASELINE_READ_BYTES);
    const val = text === null ? undefined : text;
    cache.set(relPath, val);
    return Promise.resolve(val);
  };

  const models: MigrationModel[] = [];
  for (const supaRoot of supabaseRoots(paths)) {
    models.push(await readMigrations(supaRoot, { paths, read: readBaselineFile }));
  }

  const extracted = await extractGraph({
    paths,
    read: readBaselineFile,
    models,
    inventory: [],
    domains: [],
  });
  return fromPanoptesGraph(extracted.nodes, extracted.edges);
}

function extractChangedLockfilesForIntentDrift(
  rootDir: string,
  baseCommit: string
): PullChangedFileInput[] {
  const nameStatus = execGit(rootDir, ['diff', '--name-status', '-z', baseCommit]);
  if (nameStatus.status !== 0 || !nameStatus.stdout) return [];

  const tokens = nameStatus.stdout.split('\0');
  const changed: PullChangedFileInput[] = [];

  for (let i = 0; i < tokens.length;) {
    const rawStatus = tokens[i];
    i += 1;
    if (!rawStatus) continue;
    const code = rawStatus[0] ?? '';

    let oldPath: string;
    let newPath: string;
    if (code === 'R' || code === 'C') {
      oldPath = tokens[i] ?? '';
      newPath = tokens[i + 1] ?? '';
      i += 2;
    } else {
      newPath = tokens[i] ?? '';
      oldPath = newPath;
      i += 1;
    }
    if (!newPath || code === 'D') continue;
    if (detectLockfileKind(newPath) === null) continue;

    const absPath = path.resolve(rootDir, newPath);
    const relCheck = path.relative(rootDir, absPath);
    if (relCheck.startsWith('..') || path.isAbsolute(relCheck)) continue;

    const afterText = readRegularFileBounded(absPath, MAX_LOCKFILE_BYTES);
    if (afterText === null) continue;

    const beforeText =
      code === 'A' ? '' : readGitBlobAtCommit(rootDir, baseCommit, oldPath, MAX_LOCKFILE_BYTES);

    const patchRes = execGit(
      rootDir,
      ['diff', '--no-color', '--unified=3', baseCommit, '--', newPath],
      MAX_LOCKFILE_BYTES
    );
    const patch = patchRes.status === 0 && patchRes.stdout.trim() ? patchRes.stdout : null;

    changed.push({
      path: newPath,
      status: code === 'A' ? 'added' : code === 'R' ? 'renamed' : 'modified',
      patch,
      afterText,
      beforeText,
    });
  }

  return changed;
}

/**
 * Verifies whether all commits modifying GitHub workflow files since `baseCommit` (with zero
 * uncommitted working-tree edits on those workflow files) are cryptographically GPG-signed
 * (`%G? === 'G'`) commits authored by `dependabot[bot]` and committed by GitHub.
 * Unsigned or spoofed local commits always fail closed (`undefined`).
 */
function detectSignedDependabotWorkflowProvenance(
  rootDir: string,
  baseCommit: string,
  changedFiles: readonly PullChangedFileInput[]
): ActionUpdateProvenance | undefined {
  const workflowPaths = changedFiles
    .filter((f) => detectLockfileKind(f.path) === 'github-workflow')
    .map((f) => f.path);
  if (workflowPaths.length === 0) return undefined;

  // Reject if any changed workflow file has uncommitted local modifications vs HEAD.
  const dirty = execGit(rootDir, ['diff', '--name-only', 'HEAD', '--', ...workflowPaths]);
  if (dirty.status !== 0 || dirty.stdout.trim() !== '') return undefined;

  const logRes = execGit(rootDir, [
    'log',
    '--format=%G?%x1f%an%x1f%ae%x1f%cn',
    `${baseCommit}..HEAD`,
    '--',
    ...workflowPaths,
  ]);
  if (logRes.status !== 0) return undefined;
  const lines = logRes.stdout
    .split(/\r?\n/)
    .map((l) => l.trim())
    .filter(Boolean);
  if (lines.length === 0) return undefined;

  for (const line of lines) {
    const [sigStatus, authorName, authorEmail, committerName] = line.split('\x1f');
    const isSigned = sigStatus === 'G';
    const isDependabotAuthor =
      authorName?.toLowerCase() === 'dependabot[bot]' &&
      authorEmail?.toLowerCase() === '49699333+dependabot[bot]@users.noreply.github.com';
    const isGithubCommitter = committerName === 'GitHub';
    if (!isSigned || !isDependabotAuthor || !isGithubCommitter) {
      return undefined;
    }
  }

  return {
    verified: true,
    source: 'dependabot_signed_commit',
    actor: 'dependabot[bot]',
    fromFork: false,
  };
}

function severityFromSarifResult(
  level: unknown,
  properties: Record<string, unknown> | undefined
): ScanSeverity {
  const rawSev = properties?.severity;
  if (typeof rawSev === 'string') {
    const lower = rawSev.trim().toLowerCase();
    if (
      lower === 'critical' ||
      lower === 'high' ||
      lower === 'medium' ||
      lower === 'low' ||
      lower === 'info'
    ) {
      return lower;
    }
  }
  const scoreRaw = properties?.['security-severity'];
  const score = typeof scoreRaw === 'number' ? scoreRaw : Number(scoreRaw);
  if (Number.isFinite(score)) {
    if (score >= 9.0) return 'critical';
    if (score >= 7.0) return 'high';
    if (score >= 4.0) return 'medium';
    if (score > 0) return 'low';
    return 'info';
  }
  if (level === 'error') return 'high';
  if (level === 'warning') return 'medium';
  return 'low';
}

function sarifLevelForSeverity(severity: ScanSeverity): 'error' | 'warning' | 'note' {
  if (severity === 'critical' || severity === 'high') return 'error';
  if (severity === 'medium') return 'warning';
  return 'note';
}

function sarifScoreForSeverity(severity: ScanSeverity): string {
  switch (severity) {
    case 'critical':
      return '9.5';
    case 'high':
      return '8.0';
    case 'medium':
      return '5.5';
    case 'low':
      return '2.5';
    case 'info':
      return '0.0';
  }
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function asNonEmptyString(value: unknown, fallback = ''): string {
  return typeof value === 'string' && value.trim().length > 0 ? value : fallback;
}

interface RawSarifInput {
  engine: NovelEngineName;
  sarif: unknown;
}

function mergeEngineSarifLogs(
  logs: readonly RawSarifInput[],
  metadata: {
    rootDir: string;
    enginesRequested: NovelEngineName[];
    enginesExecuted: NovelEngineName[];
    enginesNotRun: NovelEngineName[];
    baseRef: string | null;
  }
): { sarif: MergedSarifDocument; counts: Record<ScanSeverity, number> } {
  const rulesById = new Map<string, MergedSarifRule>();
  const rawResults: Array<MergedSarifResult & { _severity: ScanSeverity }> = [];

  for (const entry of logs) {
    if (!isPlainObject(entry.sarif) || !Array.isArray(entry.sarif.runs)) continue;
    for (const run of entry.sarif.runs) {
      if (!isPlainObject(run)) continue;
      const tool = isPlainObject(run.tool) ? run.tool : {};
      const driver = isPlainObject(tool.driver) ? tool.driver : {};
      const driverRules = Array.isArray(driver.rules) ? driver.rules : [];

      for (const r of driverRules) {
        if (!isPlainObject(r) || typeof r.id !== 'string' || !r.id.trim()) continue;
        const id = r.id.trim().slice(0, 180);
        if (!rulesById.has(id)) {
          const shortDesc = isPlainObject(r.shortDescription)
            ? redactScanText(asNonEmptyString(r.shortDescription.text, id))
            : id;
          const fullDesc = isPlainObject(r.fullDescription)
            ? redactScanText(asNonEmptyString(r.fullDescription.text, shortDesc))
            : shortDesc;
          const helpObj = isPlainObject(r.help)
            ? {
                text: redactScanText(asNonEmptyString(r.help.text, '')),
                ...(typeof r.help.markdown === 'string'
                  ? { markdown: redactScanText(r.help.markdown) }
                  : {}),
              }
            : undefined;
          const defCfg = isPlainObject(r.defaultConfiguration) ? r.defaultConfiguration : {};
          const rawLevel = defCfg.level;
          const level: 'error' | 'warning' | 'note' =
            rawLevel === 'error' || rawLevel === 'warning' || rawLevel === 'note'
              ? rawLevel
              : 'warning';
          const props = isPlainObject(r.properties) ? { ...r.properties } : {};
          const existingTags = Array.isArray(props.tags)
            ? props.tags.filter((t): t is string => typeof t === 'string')
            : [];
          const tags = [...new Set(['security', 'panoptes', entry.engine, ...existingTags])];
          rulesById.set(id, {
            id,
            name: typeof r.name === 'string' && r.name.trim() ? r.name.trim() : id,
            shortDescription: { text: shortDesc || id },
            fullDescription: { text: fullDesc || shortDesc || id },
            ...(helpObj && helpObj.text ? { help: helpObj } : {}),
            defaultConfiguration: { level },
            properties: { ...props, tags },
          });
        }
      }

      const runResults = Array.isArray(run.results) ? run.results : [];
      for (const res of runResults) {
        if (!isPlainObject(res) || typeof res.ruleId !== 'string' || !res.ruleId.trim()) continue;
        const ruleId = res.ruleId.trim().slice(0, 180);
        const props = isPlainObject(res.properties) ? { ...res.properties } : {};
        const severity = severityFromSarifResult(res.level, props);
        const level = sarifLevelForSeverity(severity);
        const msgObj = isPlainObject(res.message) ? res.message : {};
        const messageText =
          redactScanText(asNonEmptyString(msgObj.text, `Finding ${ruleId}`)) || ruleId;

        const locs = Array.isArray(res.locations) ? res.locations : [];
        const firstLoc = isPlainObject(locs[0]) ? locs[0] : {};
        const phys = isPlainObject(firstLoc.physicalLocation) ? firstLoc.physicalLocation : {};
        const art = isPlainObject(phys.artifactLocation) ? phys.artifactLocation : {};
        const reg = isPlainObject(phys.region) ? phys.region : {};

        const uri = sanitizeSarifUri(asNonEmptyString(art.uri, 'repository'), metadata.rootDir);
        const rawLine = Number(reg.startLine);
        const startLine =
          Number.isInteger(rawLine) && rawLine >= 1 && rawLine <= 2_147_483_647 ? rawLine : 1;
        const rawEnd = Number(reg.endLine);
        const endLine =
          Number.isInteger(rawEnd) && rawEnd > startLine && rawEnd <= 2_147_483_647
            ? rawEnd
            : undefined;
        const rawCol = Number(reg.startColumn);
        const startColumn =
          Number.isInteger(rawCol) && rawCol >= 1 && rawCol <= 2_147_483_647 ? rawCol : undefined;

        const existingFp = isPlainObject(res.partialFingerprints)
          ? res.partialFingerprints.primaryLocationLineHash
          : undefined;
        const fingerprint =
          typeof existingFp === 'string' && existingFp.trim().length > 0
            ? existingFp.trim()
            : createHash('sha256')
                .update(JSON.stringify([entry.engine, ruleId, uri, startLine, messageText]))
                .digest('hex');

        if (!rulesById.has(ruleId)) {
          rulesById.set(ruleId, {
            id: ruleId,
            name: ruleId,
            shortDescription: { text: ruleId },
            fullDescription: { text: messageText },
            defaultConfiguration: { level },
            properties: {
              'security-severity': sarifScoreForSeverity(severity),
              tags: ['security', 'panoptes', entry.engine],
            },
          });
        }

        const mergedItem: MergedSarifResult & { _severity: ScanSeverity } = {
          ruleId,
          ruleIndex: 0,
          level,
          message: { text: messageText },
          locations: [
            {
              physicalLocation: {
                artifactLocation: { uri },
                region: {
                  startLine,
                  ...(endLine !== undefined ? { endLine } : {}),
                  ...(startColumn !== undefined ? { startColumn } : {}),
                },
              },
            },
          ],
          ...(Array.isArray(res.relatedLocations) && res.relatedLocations.length > 0
            ? { relatedLocations: res.relatedLocations }
            : {}),
          ...(Array.isArray(res.codeFlows) && res.codeFlows.length > 0
            ? { codeFlows: res.codeFlows }
            : {}),
          partialFingerprints: {
            primaryLocationLineHash: fingerprint,
          },
          properties: {
            ...props,
            engine: entry.engine,
            severity,
            'security-severity':
              typeof props['security-severity'] === 'string'
                ? props['security-severity']
                : sarifScoreForSeverity(severity),
          },
          _severity: severity,
        };
        rawResults.push(mergedItem);
      }
    }
  }

  // Deduplicate by (ruleId, uri, startLine, primaryLocationLineHash) keeping highest severity.
  const dedupedMap = new Map<string, MergedSarifResult & { _severity: ScanSeverity }>();
  for (const item of rawResults) {
    const loc = item.locations[0]!.physicalLocation;
    const key = `${item.ruleId}\0${loc.artifactLocation.uri}\0${loc.region.startLine}\0${item.partialFingerprints.primaryLocationLineHash}`;
    const existing = dedupedMap.get(key);
    if (!existing || SEVERITY_RANK[item._severity] > SEVERITY_RANK[existing._severity]) {
      dedupedMap.set(key, item);
    }
  }

  const sortedRuleIds = [...rulesById.keys()].sort((a, b) => a.localeCompare(b));
  const ruleIndexById = new Map<string, number>(sortedRuleIds.map((id, idx) => [id, idx]));
  const rules = sortedRuleIds.map((id) => rulesById.get(id)!);

  const sortedResults = [...dedupedMap.values()].sort((a, b) => {
    const sevDiff = SEVERITY_RANK[b._severity] - SEVERITY_RANK[a._severity];
    if (sevDiff !== 0) return sevDiff;
    const uriA = a.locations[0]!.physicalLocation.artifactLocation.uri;
    const uriB = b.locations[0]!.physicalLocation.artifactLocation.uri;
    if (uriA !== uriB) return uriA.localeCompare(uriB);
    const lineA = a.locations[0]!.physicalLocation.region.startLine;
    const lineB = b.locations[0]!.physicalLocation.region.startLine;
    if (lineA !== lineB) return lineA - lineB;
    return a.ruleId.localeCompare(b.ruleId);
  });

  const counts: Record<ScanSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };

  const finalResults: MergedSarifResult[] = sortedResults.map((item) => {
    counts[item._severity] += 1;
    const result: MergedSarifResult = {
      ruleId: item.ruleId,
      ruleIndex: ruleIndexById.get(item.ruleId) ?? 0,
      level: item.level,
      message: item.message,
      locations: item.locations,
      ...(item.relatedLocations !== undefined ? { relatedLocations: item.relatedLocations } : {}),
      ...(item.codeFlows !== undefined ? { codeFlows: item.codeFlows } : {}),
      partialFingerprints: item.partialFingerprints,
      properties: item.properties,
    };
    return result;
  });

  return {
    counts,
    sarif: {
      $schema: SARIF_SCHEMA_URI,
      version: SARIF_VERSION,
      runs: [
        {
          tool: {
            driver: {
              name: TOOL_NAME,
              version: PANOPTES_SCAN_VERSION,
              informationUri: TOOL_INFO_URI,
              rules,
            },
          },
          invocations: [
            {
              executionSuccessful: true,
              properties: {
                enginesRequested: metadata.enginesRequested,
                enginesExecuted: metadata.enginesExecuted,
                enginesNotRun: metadata.enginesNotRun,
                baseRef: metadata.baseRef,
              },
            },
          ],
          results: finalResults,
        },
      ],
    },
  };
}

function writeJsonFile(filePath: string, data: unknown): string {
  const abs = path.resolve(filePath);
  mkdirSync(path.dirname(abs), { recursive: true });
  writeFileSync(abs, `${JSON.stringify(data, null, 2)}\n`, 'utf8');
  return abs;
}

export async function runUnifiedScan(
  options: Omit<ScanCliOptions, 'help' | 'version' | 'json'>
): Promise<UnifiedScanResult> {
  const rootDir = path.resolve(options.dir || process.cwd());
  let rootStat;
  try {
    rootStat = statSync(rootDir);
  } catch {
    throw new ScanUsageError(`Scan directory does not exist: "${rootDir}".`);
  }
  if (!rootStat.isDirectory()) {
    throw new ScanUsageError(`Scan target must be a directory: "${rootDir}".`);
  }

  const requestedEngines: NovelEngineName[] = options.enginesExplicit
    ? [...options.engines]
    : options.baseRef || options.attackDeltaOut
      ? [...ALL_NOVEL_ENGINES]
      : [...FULL_TREE_ENGINES];

  if (options.attackDeltaOut && !requestedEngines.includes('attack-delta')) {
    requestedEngines.push('attack-delta');
  }

  const needsDiff = requestedEngines.some((eng) => DIFF_BASED_ENGINES.includes(eng));
  const gitBaseline = needsDiff ? resolveGitBaseline(rootDir, options.baseRef) : null;

  const engineStatuses: ScanEngineStatus[] = [];
  const perEngineLogs: RawSarifInput[] = [];
  let attackDeltaReport: AttackPathDeltaReport | null = null;

  for (const engine of requestedEngines) {
    const started = Date.now();
    if (engine === 'agent-guard') {
      const report = await scanAgentSupplyChain(rootDir);
      const sarif = agentGuardToSarif(report);
      perEngineLogs.push({ engine, sarif });
      if (options.perEngineDir) {
        writeJsonFile(path.join(options.perEngineDir, 'agent-guard.json'), sarif);
      }
      engineStatuses.push({
        engine,
        status: 'executed',
        findings: report.findings.length,
        durationMs: Math.max(0, Date.now() - started),
      });
      continue;
    }

    if (engine === 'auth-parity') {
      const report = await scanAuthParity(rootDir);
      const sarif = authParityToSarif(report);
      perEngineLogs.push({ engine, sarif });
      if (options.perEngineDir) {
        writeJsonFile(path.join(options.perEngineDir, 'auth-parity.json'), sarif);
      }
      engineStatuses.push({
        engine,
        status: 'executed',
        findings: report.findings.length,
        durationMs: Math.max(0, Date.now() - started),
      });
      continue;
    }

    if (engine === 'hndl-pqc') {
      const repoFiles = collectPqcRepoFiles(rootDir);
      const { hndl } = scanPqcFilesWithHndl(repoFiles, { rootDir });
      const sarif = hndlToSarif(hndl);
      const resultCount = sarif.runs[0]?.results.length ?? 0;
      perEngineLogs.push({ engine, sarif });
      if (options.perEngineDir) {
        writeJsonFile(path.join(options.perEngineDir, 'hndl-pqc.json'), sarif);
      }
      engineStatuses.push({
        engine,
        status: 'executed',
        findings: resultCount,
        durationMs: Math.max(0, Date.now() - started),
      });
      continue;
    }

    if (engine === 'intent-drift') {
      if (!gitBaseline) {
        engineStatuses.push({
          engine,
          status: 'not_run',
          findings: 0,
          durationMs: Math.max(0, Date.now() - started),
          note: 'No git repository or --base-ref available for diff-based lockfile inspection.',
        });
        continue;
      }
      const changedFiles = extractChangedLockfilesForIntentDrift(rootDir, gitBaseline.baseCommit);
      const actionProvenance = detectSignedDependabotWorkflowProvenance(
        rootDir,
        gitBaseline.baseCommit,
        changedFiles
      );
      const report = scanPullIntentDrift({
        files: changedFiles,
        ...(actionProvenance === undefined ? {} : { actionProvenance }),
      });
      const sarif = intentDriftToSarif(report);
      perEngineLogs.push({ engine, sarif });
      if (options.perEngineDir) {
        writeJsonFile(path.join(options.perEngineDir, 'intent-drift.json'), sarif);
      }
      engineStatuses.push({
        engine,
        status: 'executed',
        findings: report.findings.length,
        durationMs: Math.max(0, Date.now() - started),
      });
      continue;
    }

    if (engine === 'attack-delta') {
      if (!gitBaseline) {
        engineStatuses.push({
          engine,
          status: 'not_run',
          findings: 0,
          durationMs: Math.max(0, Date.now() - started),
          note: 'No git repository or --base-ref available for attack-path delta diffing.',
        });
        continue;
      }
      const baselineGraph = await extractBaselineAttackGraph(rootDir, gitBaseline.baseCommit);
      const { report: deltaReport } = computeAttackPathDeltaFromDiff(
        baselineGraph,
        gitBaseline.unifiedDiff
      );
      attackDeltaReport = deltaReport;
      const sarif = attackDeltaToSarif(deltaReport, { rootDir });
      const resultCount = sarif.runs[0]?.results.length ?? 0;
      perEngineLogs.push({ engine, sarif });
      if (options.perEngineDir) {
        writeJsonFile(path.join(options.perEngineDir, 'attack-delta.json'), deltaReport);
      }
      engineStatuses.push({
        engine,
        status: 'executed',
        findings: resultCount,
        durationMs: Math.max(0, Date.now() - started),
      });
    }
  }

  const enginesExecuted = engineStatuses
    .filter((s) => s.status === 'executed')
    .map((s) => s.engine);
  const enginesNotRun = engineStatuses.filter((s) => s.status === 'not_run').map((s) => s.engine);

  const { sarif, counts } = mergeEngineSarifLogs(perEngineLogs, {
    rootDir,
    enginesRequested: requestedEngines,
    enginesExecuted,
    enginesNotRun,
    baseRef: gitBaseline?.baseRefLabel ?? null,
  });

  const totalFindings = sarif.runs[0].results.length;
  const minRank = options.failOn === 'none' ? Infinity : SEVERITY_RANK[options.failOn];
  const blockingFindings = sarif.runs[0].results.filter((res) => {
    const sev = severityFromSarifResult(res.level, res.properties);
    return SEVERITY_RANK[sev] >= minRank;
  }).length;
  const passed = blockingFindings === 0;

  const sarifOutput = options.sarifOut ? writeJsonFile(options.sarifOut, sarif) : null;
  const attackDeltaOutput =
    options.attackDeltaOut && attackDeltaReport
      ? writeJsonFile(options.attackDeltaOut, attackDeltaReport)
      : null;

  const attackDeltaSummary = attackDeltaReport
    ? {
        verdict: attackDeltaReport.verdict,
        newPathCount: attackDeltaReport.blastRadiusDelta.newPathCount,
        shortenedPathCount: attackDeltaReport.blastRadiusDelta.shortenedPathCount,
        elevatedPathCount: attackDeltaReport.blastRadiusDelta.elevatedPathCount,
        newToxicCombinationCount: attackDeltaReport.blastRadiusDelta.newToxicCombinationCount,
        newlyReachableCrownJewelCount:
          attackDeltaReport.blastRadiusDelta.newlyReachableCrownJewelCount,
        netRiskDelta: attackDeltaReport.blastRadiusDelta.netRiskDelta,
      }
    : null;

  return {
    command: 'scan',
    version: PANOPTES_SCAN_VERSION,
    rootDir,
    baseRef: gitBaseline?.baseRefLabel ?? null,
    resolvedBaseCommit: gitBaseline?.baseCommit ?? null,
    passed,
    exitCode: passed ? 0 : 1,
    failOn: options.failOn,
    totalFindings,
    blockingFindings,
    counts,
    engineStatuses,
    sarifOutput,
    attackDeltaOutput,
    attackDeltaSummary,
    sarif,
    attackDeltaReport,
  };
}

export function formatScanSummaryText(result: UnifiedScanResult): string {
  const lines: string[] = [
    `Panoptes Scan (v${result.version})`,
    `Target:     ${result.rootDir}`,
    ...(result.baseRef
      ? [`Base ref:   ${result.baseRef} (${result.resolvedBaseCommit?.slice(0, 12) ?? ''})`]
      : []),
    `Result:     ${result.passed ? 'PASS' : 'FAIL'} (fail-on: ${result.failOn})`,
    `Findings:   ${result.totalFindings} total, ${result.blockingFindings} blocking`,
    '',
    'Severity | Count',
    '---------+------',
    `critical | ${result.counts.critical}`,
    `high     | ${result.counts.high}`,
    `medium   | ${result.counts.medium}`,
    `low      | ${result.counts.low}`,
    `info     | ${result.counts.info}`,
    '',
    'Engine       | Status   | Findings | Duration',
    '-------------+----------+----------+---------',
  ];

  for (const row of result.engineStatuses) {
    lines.push(
      `${row.engine.padEnd(12)} | ${row.status.padEnd(8)} | ${String(row.findings).padEnd(8)} | ${row.durationMs}ms`
    );
    if (row.note) {
      lines.push(`  Note: ${row.note}`);
    }
  }

  if (result.attackDeltaSummary) {
    const d = result.attackDeltaSummary;
    const signedRisk = d.netRiskDelta > 0 ? `+${d.netRiskDelta}` : String(d.netRiskDelta);
    lines.push(
      '',
      `Attack-Path Delta: verdict=${d.verdict.toUpperCase()}, newPaths=${d.newPathCount}, shortened=${d.shortenedPathCount}, newToxic=${d.newToxicCombinationCount}, netRiskDelta=${signedRisk}`
    );
  }
  if (result.sarifOutput) {
    lines.push(`SARIF 2.1.0 written to: ${result.sarifOutput}`);
  }
  if (result.attackDeltaOutput) {
    lines.push(`Attack-delta JSON written to: ${result.attackDeltaOutput}`);
  }

  return `${lines.join('\n')}\n`;
}

export async function runScanCli(
  argv: readonly string[] = process.argv.slice(2),
  io: {
    stdout?: { write(chunk: string): unknown };
    stderr?: { write(chunk: string): unknown };
  } = {}
): Promise<number> {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;

  try {
    const options = parseScanArgs(argv);
    if (options.help) {
      stdout.write(`${usageText()}\n`);
      return 0;
    }
    if (options.version) {
      stdout.write(`panoptes-scan ${PANOPTES_SCAN_VERSION}\n`);
      return 0;
    }

    const result = await runUnifiedScan({
      dir: options.dir,
      engines: options.engines,
      enginesExplicit: options.enginesExplicit,
      baseRef: options.baseRef,
      sarifOut: options.sarifOut,
      attackDeltaOut: options.attackDeltaOut,
      perEngineDir: options.perEngineDir,
      failOn: options.failOn,
    });

    if (options.json) {
      const jsonSummary = {
        command: result.command,
        version: result.version,
        rootDir: result.rootDir,
        baseRef: result.baseRef,
        resolvedBaseCommit: result.resolvedBaseCommit,
        passed: result.passed,
        exitCode: result.exitCode,
        failOn: result.failOn,
        totalFindings: result.totalFindings,
        blockingFindings: result.blockingFindings,
        counts: result.counts,
        engineStatuses: result.engineStatuses,
        sarifOutput: result.sarifOutput,
        attackDeltaOutput: result.attackDeltaOutput,
        attackDeltaSummary: result.attackDeltaSummary,
      };
      stdout.write(`${JSON.stringify(jsonSummary, null, 2)}\n`);
    } else {
      stdout.write(formatScanSummaryText(result));
    }
    return result.exitCode;
  } catch (error) {
    if (error instanceof ScanUsageError) {
      stderr.write(`panoptes scan: ${redactScanText(error.message)}\n`);
      return error.exitCode;
    }
    const msg = error instanceof Error ? redactScanText(error.message) : 'Unexpected scan failure.';
    stderr.write(`panoptes scan: ${msg}\n`);
    return 1;
  }
}

function isDirectEntry(): boolean {
  const entry = process.argv[1];
  if (!entry) return false;
  try {
    return realpathSync(entry) === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
}

if (isDirectEntry()) {
  process.exitCode = await runScanCli(process.argv.slice(2));
}
