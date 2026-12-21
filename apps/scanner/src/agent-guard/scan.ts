// Orchestrator for Panoptes Agent Guard (AI Agent, MCP & Instruction-File Security Scanner).
// Exports `scanAgentSupplyChain(rootDir, options)` for filesystem directory scans (with strict
// symlink traversal protection, bounded file/byte/finding limits, and `.panoptes-ignore` support)
// and `scanAgentSupplyChainTree(input)` for direct in-process integration with Panoptes `code.scan`.

import { constants as fsConstants } from 'node:fs';
import { lstat, open, readdir, realpath } from 'node:fs/promises';
import path from 'node:path';
import {
  isStaticAnalysisRuleContent,
  isStaticAnalysisRulePath,
  isTestOrFixturePath,
} from '../code/classification.js';
import { auditIdeHookFile } from './ide-hooks.js';
import {
  type RawMcpToolInput,
  auditMcpFile,
  detectCrossServerToolShadowing,
  diffMcpSnapshots,
  fingerprintMcpTools,
  parseMcpLockSnapshot,
} from './mcp-audit.js';
import { analyzePromptSmuggling } from './prompt-smuggling.js';
import {
  AGENT_GUARD_MAX_FILES,
  AGENT_GUARD_MAX_FILE_BYTES,
  AGENT_GUARD_MAX_FINDINGS,
  AGENT_GUARD_MAX_TOTAL_BYTES,
  type AgentGuardCategory,
  type AgentGuardFinding,
  type AgentGuardReport,
  type AgentGuardSeverity,
  type AgentGuardStats,
  type McpLockSnapshot,
  SEVERITY_RANK,
  classifyFileSurface,
  isIdeHookPath,
  isMcpConfigPath,
  isUnicodeScanSurface,
  normalizeRelPath,
} from './types.js';
import { analyzeUnicodeText } from './unicode.js';

export const MCP_LOCKFILE_NAME = 'panoptes-mcp-lock.json';
export const PANOPTES_IGNORE_FILE = '.panoptes-ignore';

const SKIPPED_WALK_DIRS: ReadonlySet<string> = new Set([
  'node_modules',
  'vendor',
  'dist',
  'build',
  'coverage',
  '.next',
  '.nuxt',
  '.turbo',
  '.cache',
  'target',
  '__pycache__',
  '.venv',
  'venv',
  '.semgrep',
  '.opengrep',
  'opengrep-rules',
  'semgrep-rules',
  'rule-cases',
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

export interface AgentGuardScanOptions {
  /** Maximum files discovered during walk (default: 50,000). */
  maxFiles?: number;
  /** Maximum single file size in bytes (default: 2 MiB). */
  maxFileBytes?: number;
  /** Maximum aggregate bytes read across all target files (default: 128 MiB). */
  maxTotalBytes?: number;
  /** Maximum findings returned after deduplication (default: 2,000). */
  maxFindings?: number;
  /** Optional trusted MCP tool baseline snapshot for rug-pull drift detection. */
  mcpBaseline?: McpLockSnapshot;
  /** Optional relative path to a lockfile inside `rootDir` (default: `panoptes-mcp-lock.json`). */
  baselinePath?: string;
  /** Whether to honor `.panoptes-ignore` at `rootDir` (default: true). */
  respectIgnoreFile?: boolean;
  /** Additional glob/path ignore patterns. */
  ignorePatterns?: readonly string[];
  /** Rule IDs (with or without `panoptes:` prefix) to suppress. */
  suppressRules?: readonly string[];
  /** Optional abort signal for bounded execution. */
  signal?: AbortSignal;
}

export interface AgentGuardTreeInput {
  paths: readonly string[];
  read: (relPath: string) => Promise<string | undefined>;
  rootDir?: string;
  mcpBaseline?: McpLockSnapshot;
  baselinePath?: string;
  respectIgnoreFile?: boolean;
  ignorePatterns?: readonly string[];
  suppressRules?: readonly string[];
  maxFindings?: number;
  signal?: AbortSignal;
}

/**
 * Bounded iterative glob matcher supporting `*` (non-slash), `**` (any segment sequence),
 * and `?` (single non-slash char) in O(N * M) worst-case time with zero ReDoS risk.
 */
export function matchesIgnoreGlob(relPath: string, rawPattern: string): boolean {
  const target = normalizeRelPath(relPath);
  const trimmed = rawPattern.trim();
  if (trimmed.length === 0 || trimmed.startsWith('#')) return false;
  let pattern = normalizeRelPath(trimmed);
  if (pattern.startsWith('/')) pattern = pattern.slice(1);
  if (pattern.endsWith('/')) {
    const dirPrefix = pattern.slice(0, -1);
    return target === dirPrefix || target.startsWith(`${dirPrefix}/`);
  }
  if (!pattern.includes('*') && !pattern.includes('?')) {
    if (target === pattern) return true;
    if (target.startsWith(`${pattern}/`)) return true;
    if (!pattern.includes('/')) {
      const segments = target.split('/');
      return segments.includes(pattern);
    }
    return false;
  }

  // Iterative DP over (pattern index, target index) bounded by 4,096 steps.
  const pLen = Math.min(pattern.length, 512);
  const tLen = Math.min(target.length, 2_048);
  const p = pattern.slice(0, pLen);
  const t = target.slice(0, tLen);

  let dp = new Uint8Array(tLen + 1);
  dp[0] = 1;

  for (let pi = 0; pi < pLen;) {
    const nextDp = new Uint8Array(tLen + 1);
    if (p[pi] === '*' && p[pi + 1] === '*') {
      // Collapse consecutive `*` and optional following `/`
      let endStar = pi + 2;
      while (endStar < pLen && p[endStar] === '*') endStar += 1;
      const followedBySlash = p[endStar] === '/';
      if (followedBySlash) {
        // `**/` matches zero or more whole path segments.
        let matched = false;
        for (let ti = 0; ti <= tLen; ti += 1) {
          if (dp[ti] === 1) {
            nextDp[ti] = 1;
            matched = true;
          } else if (matched && ti > 0 && t[ti - 1] === '/') {
            nextDp[ti] = 1;
          }
        }
        pi = endStar + 1;
      } else {
        // `**` matches any characters including `/`.
        let matched = false;
        for (let ti = 0; ti <= tLen; ti += 1) {
          if (dp[ti] === 1) matched = true;
          if (matched) nextDp[ti] = 1;
        }
        pi = endStar;
      }
    } else if (p[pi] === '*') {
      // `*` matches zero or more non-slash characters.
      for (let ti = 0; ti <= tLen; ti += 1) {
        if (dp[ti] === 1) {
          nextDp[ti] = 1;
          for (let k = ti; k < tLen && t[k] !== '/'; k += 1) {
            nextDp[k + 1] = 1;
          }
        }
      }
      pi += 1;
    } else if (p[pi] === '?') {
      for (let ti = 0; ti < tLen; ti += 1) {
        if (dp[ti] === 1 && t[ti] !== '/') nextDp[ti + 1] = 1;
      }
      pi += 1;
    } else {
      const ch = p[pi];
      for (let ti = 0; ti < tLen; ti += 1) {
        if (dp[ti] === 1 && t[ti] === ch) nextDp[ti + 1] = 1;
      }
      pi += 1;
    }
    dp = nextDp;
  }

  return dp[tLen] === 1;
}

function parseIgnoreFile(raw: string): string[] {
  const normalized = raw.charCodeAt(0) === 0xfeff ? raw.slice(1) : raw;
  const patterns: string[] = [];
  for (const line of normalized.replace(/\r\n?/g, '\n').split('\n')) {
    const trimmed = line.trim();
    if (trimmed.length === 0 || trimmed.startsWith('#')) continue;
    // Ignore negation lines for fail-closed simplicity; keep positive path patterns bounded.
    if (trimmed.startsWith('!')) continue;
    patterns.push(trimmed);
    if (patterns.length >= 500) break;
  }
  return patterns;
}

function deduplicateAndSortFindings(
  rawFindings: readonly AgentGuardFinding[],
  maxFindings: number
): AgentGuardFinding[] {
  const byKey = new Map<string, AgentGuardFinding>();
  for (const finding of rawFindings) {
    const key = `${finding.ruleId}\0${finding.path}\0${finding.anchor}`;
    const existing = byKey.get(key);
    if (
      existing === undefined ||
      SEVERITY_RANK[finding.severity] > SEVERITY_RANK[existing.severity]
    ) {
      byKey.set(key, finding);
    }
  }
  const sorted = [...byKey.values()].sort((a, b) => {
    const sev = SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity];
    if (sev !== 0) return sev;
    if (a.path !== b.path) return a.path.localeCompare(b.path);
    if (a.line !== b.line) return a.line - b.line;
    if (a.column !== b.column) return a.column - b.column;
    return a.ruleId.localeCompare(b.ruleId);
  });
  return sorted.slice(0, Math.max(1, maxFindings));
}

function summarizeStats(
  findings: readonly AgentGuardFinding[],
  partial: Omit<AgentGuardStats, 'findingsBySeverity' | 'findingsByCategory'>
): AgentGuardStats {
  const findingsBySeverity: Record<AgentGuardSeverity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    info: 0,
  };
  const findingsByCategory: Record<AgentGuardCategory, number> = {
    unicode: 0,
    'prompt-smuggling': 0,
    'mcp-audit': 0,
    'ide-hooks': 0,
  };
  for (const f of findings) {
    findingsBySeverity[f.severity] += 1;
    findingsByCategory[f.category] += 1;
  }
  return { ...partial, findingsBySeverity, findingsByCategory };
}

function isRuleSuppressed(ruleId: string, suppressedSet: ReadonlySet<string>): boolean {
  return suppressedSet.has(ruleId) || suppressedSet.has(`panoptes:${ruleId}`);
}

async function analyzeDiscoveredPaths(
  paths: readonly string[],
  read: (relPath: string) => Promise<string | undefined>,
  config: {
    rootDir: string;
    ignorePatterns: readonly string[];
    suppressRules: readonly string[];
    mcpBaseline?: McpLockSnapshot;
    baselinePath: string;
    maxFindings: number;
    signal?: AbortSignal;
    walkCounts: {
      filesDiscovered: number;
      filesSkippedByLimit: number;
      symlinksSkipped: number;
      truncated: boolean;
    };
  }
): Promise<AgentGuardReport> {
  const suppressedSet = new Set(config.suppressRules);
  const rawFindings: AgentGuardFinding[] = [];
  const discoveredTools: RawMcpToolInput[] = [];
  let filesScanned = 0;
  let filesSkippedByIgnore = 0;
  let mcpServersAudited = 0;

  const sortedPaths = [...paths].map(normalizeRelPath).sort();
  const knownSet = new Set(sortedPaths);

  for (const relPath of sortedPaths) {
    if (config.signal?.aborted === true) {
      throw new Error('agent-guard scan aborted');
    }
    if (relPath === config.baselinePath || relPath === PANOPTES_IGNORE_FILE) continue;
    if (isTestOrFixturePath(relPath) || isStaticAnalysisRulePath(relPath)) continue;

    const surface = classifyFileSurface(relPath);
    if (surface === null) continue;

    if (config.ignorePatterns.some((pattern) => matchesIgnoreGlob(relPath, pattern))) {
      filesSkippedByIgnore += 1;
      continue;
    }

    const text = await read(relPath);
    if (text === undefined || text.length === 0) continue;
    if (isStaticAnalysisRuleContent(relPath, text)) continue;
    filesScanned += 1;

    // 1. Unicode & steganography scan across all agent instruction, doc, MCP, and IDE surfaces
    if (isUnicodeScanSurface(relPath)) {
      rawFindings.push(
        ...analyzeUnicodeText(text, relPath, {
          scanEscapedUnicode: isMcpConfigPath(relPath),
        })
      );
    }

    // 2. Prompt smuggling, hidden directives, exfil & guardrail bypass on instruction & doc surfaces
    if (surface === 'agent-instruction' || surface === 'repo-doc') {
      rawFindings.push(...analyzePromptSmuggling(text, relPath, surface));
    }

    // 3. MCP config, tool poisoning & tool schema fingerprinting
    if (isMcpConfigPath(relPath)) {
      const mcp = auditMcpFile(text, relPath);
      rawFindings.push(...mcp.findings);
      discoveredTools.push(...mcp.tools);
      mcpServersAudited += mcp.serversAudited;
    }

    // 4. IDE, devcontainer, agent lifecycle & git/husky hooks
    if (isIdeHookPath(relPath)) {
      rawFindings.push(...auditIdeHookFile(text, relPath));
    }
  }

  // Cross-file multi-server MCP tool shadowing detection across all discovered MCP tools.
  rawFindings.push(...detectCrossServerToolShadowing(discoveredTools));

  // Compute canonical MCP lock snapshot and optional rug-pull baseline comparison.
  const mcpLockSnapshot = fingerprintMcpTools(discoveredTools);
  let baseline = config.mcpBaseline;
  if (baseline === undefined && knownSet.has(config.baselinePath)) {
    const rawLock = await read(config.baselinePath);
    if (rawLock !== undefined) {
      baseline = parseMcpLockSnapshot(rawLock);
    }
  }
  const baselineCompared = baseline !== undefined;
  if (baseline !== undefined) {
    rawFindings.push(...diffMcpSnapshots(baseline, mcpLockSnapshot));
  }

  const filtered =
    suppressedSet.size === 0
      ? rawFindings
      : rawFindings.filter((f) => !isRuleSuppressed(f.ruleId, suppressedSet));

  const findings = deduplicateAndSortFindings(filtered, config.maxFindings);

  return {
    scanner: 'panoptes-agent-guard',
    schemaVersion: 1,
    rootDir: config.rootDir,
    findings,
    mcpLockSnapshot,
    stats: summarizeStats(findings, {
      filesDiscovered: config.walkCounts.filesDiscovered,
      filesScanned,
      filesSkippedByLimit: config.walkCounts.filesSkippedByLimit,
      filesSkippedByIgnore,
      symlinksSkipped: config.walkCounts.symlinksSkipped,
      truncated: config.walkCounts.truncated,
      mcpServersAudited,
      mcpToolsFingerprinted: mcpLockSnapshot.tools.length,
      baselineCompared,
    }),
  };
}

/**
 * Runs Agent Guard over an already-materialized file list + reader (used inside Panoptes's
 * `code.scan` and `pulls.scan` pipelines so nothing touches disk outside the scratch tree).
 */
export async function scanAgentSupplyChainTree(
  input: AgentGuardTreeInput
): Promise<AgentGuardReport> {
  const baselinePath = normalizeRelPath(input.baselinePath ?? MCP_LOCKFILE_NAME);
  const ignorePatterns: string[] = [...(input.ignorePatterns ?? [])];
  if (input.respectIgnoreFile === true) {
    const rawIgnore = await input.read(PANOPTES_IGNORE_FILE);
    if (rawIgnore !== undefined) ignorePatterns.push(...parseIgnoreFile(rawIgnore));
  }
  return analyzeDiscoveredPaths(input.paths, input.read, {
    rootDir: input.rootDir ?? '.',
    ignorePatterns,
    suppressRules: input.suppressRules ?? [],
    ...(input.mcpBaseline === undefined ? {} : { mcpBaseline: input.mcpBaseline }),
    baselinePath,
    maxFindings: input.maxFindings ?? AGENT_GUARD_MAX_FINDINGS,
    ...(input.signal === undefined ? {} : { signal: input.signal }),
    walkCounts: {
      filesDiscovered: input.paths.length,
      filesSkippedByLimit: 0,
      symlinksSkipped: 0,
      truncated: false,
    },
  });
}

function isInsideRoot(realRoot: string, candidate: string): boolean {
  const prefix = realRoot.endsWith(path.sep) ? realRoot : `${realRoot}${path.sep}`;
  return candidate.startsWith(prefix);
}

function isCandidateScanFile(relPath: string, baselinePath: string): boolean {
  return (
    relPath === baselinePath ||
    relPath === PANOPTES_IGNORE_FILE ||
    classifyFileSurface(relPath) !== null
  );
}

/**
 * Reads a regular file safely inside `realRoot`:
 * 1. Verifies every intermediate directory component via `lstat` (rejecting intermediate symlinks)
 *    and checks `realpath` containment inside `realRoot`.
 * 2. Opens the leaf with `O_NOFOLLOW` so leaf symlinks cannot escape.
 * 3. Re-verifies `realpath` containment and `(dev, ino)` identity against the open file descriptor
 *    to close intermediate-directory TOCTOU races, and enforces `maxFileBytes`.
 */
export async function readSafeFile(
  realRoot: string,
  relPath: string,
  maxFileBytes: number
): Promise<{ text: string; bytes: number } | undefined> {
  const normalized = normalizeRelPath(relPath);
  if (normalized.length === 0 || normalized.startsWith('/') || normalized.includes('\0')) {
    return undefined;
  }
  const segments = normalized.split('/');
  if (segments.some((s) => s.length === 0 || s === '.' || s === '..')) {
    return undefined;
  }

  let handle;
  try {
    let currentDir = realRoot;
    for (let i = 0; i < segments.length - 1; i += 1) {
      currentDir = path.join(currentDir, segments[i]!);
      const dirStat = await lstat(currentDir);
      if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) return undefined;
    }

    const realParent = await realpath(currentDir);
    if (realParent !== realRoot && !isInsideRoot(realRoot, realParent)) {
      return undefined;
    }

    const targetPath = path.join(realParent, segments[segments.length - 1]!);
    if (!isInsideRoot(realRoot, targetPath)) return undefined;

    const flags = fsConstants.O_RDONLY | fsConstants.O_NOFOLLOW;
    handle = await open(targetPath, flags);
    const statAfterOpen = await handle.stat();
    if (!statAfterOpen.isFile() || statAfterOpen.size > maxFileBytes) return undefined;

    const realTarget = await realpath(targetPath);
    if (!isInsideRoot(realRoot, realTarget)) return undefined;
    const postStat = await lstat(realTarget);
    if (postStat.dev !== statAfterOpen.dev || postStat.ino !== statAfterOpen.ino) {
      return undefined;
    }

    const buf = await handle.readFile();
    if (buf.length > maxFileBytes) return undefined;
    return { text: buf.toString('utf8'), bytes: buf.length };
  } catch {
    return undefined;
  } finally {
    await handle?.close().catch(() => undefined);
  }
}

/**
 * Scans a local repository directory for AI agent, MCP, instruction-file, and IDE hook
 * supply-chain vulnerabilities with strict symlink traversal guards and resource bounds.
 */
export async function scanAgentSupplyChain(
  rootDir: string,
  options: AgentGuardScanOptions = {}
): Promise<AgentGuardReport> {
  const realRoot = await realpath(rootDir);
  const maxFiles = options.maxFiles ?? AGENT_GUARD_MAX_FILES;
  const maxFileBytes = options.maxFileBytes ?? AGENT_GUARD_MAX_FILE_BYTES;
  const maxTotalBytes = options.maxTotalBytes ?? AGENT_GUARD_MAX_TOTAL_BYTES;
  const maxFindings = options.maxFindings ?? AGENT_GUARD_MAX_FINDINGS;
  const baselinePath = normalizeRelPath(options.baselinePath ?? MCP_LOCKFILE_NAME);
  const respectIgnoreFile = options.respectIgnoreFile ?? true;

  const discoveredPaths: string[] = [];
  let filesDiscovered = 0;
  let filesSkippedByLimit = 0;
  let symlinksSkipped = 0;
  let truncated = false;
  // Generous safety traversal cap so giant non-scannable trees cannot DoS while preventing
  // large monorepos from starving late agent/doc/config/hook files against `maxFiles`.
  const maxTraversedEntries = Math.max(maxFiles * 20, 500_000);
  let traversedEntries = 0;

  const recordCandidateFile = (relChild: string, size: number): void => {
    if (filesDiscovered >= maxFiles) {
      truncated = true;
      filesSkippedByLimit += 1;
      return;
    }
    filesDiscovered += 1;
    if (size > maxFileBytes) {
      filesSkippedByLimit += 1;
      return;
    }
    discoveredPaths.push(relChild);
  };

  const checkAborted = (): void => {
    if (options.signal?.aborted === true) {
      throw new Error('agent-guard scan aborted');
    }
  };

  const walk = async (absDir: string, relPrefix: string, depth: number): Promise<void> => {
    checkAborted();
    if (depth > 32) {
      truncated = true;
      return;
    }

    let entries;
    try {
      entries = await readdir(absDir, { withFileTypes: true });
    } catch {
      return;
    }
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      checkAborted();
      traversedEntries += 1;
      if (traversedEntries > maxTraversedEntries) {
        truncated = true;
        return;
      }

      const name = entry.name;
      const absChild = path.join(absDir, name);
      const relChild = relPrefix.length === 0 ? name : `${relPrefix}/${name}`;

      // Strict symlink check via both Dirent and lstat -- never follow symlinks!
      if (entry.isSymbolicLink()) {
        symlinksSkipped += 1;
        continue;
      }
      let statInfo;
      try {
        statInfo = await lstat(absChild);
      } catch {
        continue;
      }
      if (statInfo.isSymbolicLink()) {
        symlinksSkipped += 1;
        continue;
      }

      if (statInfo.isDirectory()) {
        const lowerName = name.toLowerCase();
        // Inside `.git`, inspect ONLY `.git/config` and `.git/hooks/*`.
        if (lowerName === '.git') {
          let realGitDir: string | undefined;
          try {
            realGitDir = await realpath(absChild);
          } catch {
            realGitDir = undefined;
          }
          if (realGitDir !== undefined && isInsideRoot(realRoot, realGitDir)) {
            const configPath = path.join(realGitDir, 'config');
            try {
              const cfgStat = await lstat(configPath);
              if (cfgStat.isSymbolicLink()) {
                symlinksSkipped += 1;
              } else if (cfgStat.isFile()) {
                const realCfg = await realpath(configPath);
                if (isInsideRoot(realRoot, realCfg)) {
                  recordCandidateFile(`${relChild}/config`, cfgStat.size);
                } else {
                  symlinksSkipped += 1;
                }
              }
            } catch {
              // No `.git/config` file present.
            }

            const hooksDir = path.join(realGitDir, 'hooks');
            try {
              const hooksStat = await lstat(hooksDir);
              if (hooksStat.isSymbolicLink()) {
                symlinksSkipped += 1;
              } else if (hooksStat.isDirectory()) {
                const realHooks = await realpath(hooksDir);
                if (isInsideRoot(realRoot, realHooks)) {
                  await walk(realHooks, `${relChild}/hooks`, depth + 2);
                } else {
                  symlinksSkipped += 1;
                }
              }
            } catch {
              // No hooks directory present.
            }
          }
          continue;
        }
        if (SKIPPED_WALK_DIRS.has(lowerName)) continue;

        let realChild: string;
        try {
          realChild = await realpath(absChild);
        } catch {
          continue;
        }
        if (!isInsideRoot(realRoot, realChild)) {
          symlinksSkipped += 1;
          continue;
        }
        await walk(realChild, relChild, depth + 1);
        continue;
      }

      if (!statInfo.isFile()) continue;
      if (!isCandidateScanFile(relChild, baselinePath)) continue;
      recordCandidateFile(relChild, statInfo.size);
    }
  };

  await walk(realRoot, '', 0);

  let totalBytesRead = 0;
  const readBounded = async (relPath: string): Promise<string | undefined> => {
    if (totalBytesRead >= maxTotalBytes) {
      truncated = true;
      filesSkippedByLimit += 1;
      return undefined;
    }
    const remaining = maxTotalBytes - totalBytesRead;
    const result = await readSafeFile(realRoot, relPath, Math.min(maxFileBytes, remaining));
    if (result === undefined) return undefined;
    totalBytesRead += result.bytes;
    return result.text;
  };

  const ignorePatterns: string[] = [...(options.ignorePatterns ?? [])];
  if (respectIgnoreFile && discoveredPaths.includes(PANOPTES_IGNORE_FILE)) {
    const rawIgnore = await readBounded(PANOPTES_IGNORE_FILE);
    if (rawIgnore !== undefined) {
      ignorePatterns.push(...parseIgnoreFile(rawIgnore));
    }
  }

  return analyzeDiscoveredPaths(discoveredPaths, readBounded, {
    rootDir: realRoot,
    ignorePatterns,
    suppressRules: options.suppressRules ?? [],
    ...(options.mcpBaseline === undefined ? {} : { mcpBaseline: options.mcpBaseline }),
    baselinePath,
    maxFindings,
    ...(options.signal === undefined ? {} : { signal: options.signal }),
    walkCounts: {
      filesDiscovered,
      filesSkippedByLimit,
      symlinksSkipped,
      truncated,
    },
  });
}
