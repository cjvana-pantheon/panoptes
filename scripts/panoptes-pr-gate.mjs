// Shared zero-dependency PR Security Gate helpers for Panoptes CLI and GitHub Action:
//   - Safe git changed-files resolution (--diff <ref> & --staged) using execFileSync argv arrays
//   - Changed-file + lockfile/manifest finding filtering
//   - Deterministic zero-LLM Suggested Fix hints wired to packages/core/src/remediation-recipes.ts
//   - Strict adversarial-safe PR Markdown formatter (--format pr-markdown) with sticky marker,
//     honest Pass / Fail / Degraded-Coverage headers, and collapsible <details> overflow (>15 items)

import { execFileSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { posix, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');

export const PR_GATE_STICKY_MARKER = '<!-- panoptes-pr-gate -->';
export const PR_GATE_MAX_INLINE_FINDINGS = 15;
export const PR_GATE_MAX_COLLAPSIBLE_FINDINGS = 200;

const SAFE_DIFF_REF_RE = /^[A-Za-z0-9][A-Za-z0-9._/@~^-]{0,255}$/;

export const LOCKFILE_BASENAMES = Object.freeze([
  'pnpm-lock.yaml',
  'package-lock.json',
  'npm-shrinkwrap.json',
  'yarn.lock',
  'bun.lock',
  'bun.lockb',
  'cargo.lock',
  'go.sum',
  'poetry.lock',
  'uv.lock',
  'pipfile.lock',
  'gemfile.lock',
  'composer.lock',
  'packages.lock.json',
  'gradle.lockfile',
  'flake.lock',
  'pubspec.lock',
  'podfile.lock',
  'package.resolved',
  'mix.lock',
]);

export const MANIFEST_BASENAMES = Object.freeze([
  'package.json',
  'pnpm-workspace.yaml',
  'cargo.toml',
  'go.mod',
  'pyproject.toml',
  'requirements.txt',
  'setup.py',
  'setup.cfg',
  'pipfile',
  'gemfile',
  'composer.json',
  'pom.xml',
  'build.gradle',
  'build.gradle.kts',
  'pubspec.yaml',
  'mix.exs',
]);

const LOCKFILE_BASENAME_SET = new Set(LOCKFILE_BASENAMES);
const MANIFEST_BASENAME_SET = new Set(MANIFEST_BASENAMES);

const SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

const SECRET_TEXT_PATTERNS = [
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
  /\b(Bearer\s+)[A-Za-z0-9._~+/=-]{16,}\b/gi,
  /([a-z][a-z0-9+.-]*:\/\/[^/\s:@]+:)([^/\s@]+)(@)/gi,
  /\b((?:api[_-]?key|secret|token|password|passwd|access[_-]?key|client[_-]?secret)\s*[:=]\s*["']?)([^\s"',;}{]{8,})(["']?)/gi,
];

export class PrGateUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PrGateUsageError';
    this.exitCode = 2;
  }
}

/**
 * Redacts credential-like substrings and strips control characters.
 */
export function redactPrGateSecrets(value) {
  if (typeof value !== 'string' || value.length === 0) return '';
  let text = value.replace(/\r\n?/g, '\n');
  let cleaned = '';
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code === 9 || code === 10 || (code >= 32 && code !== 127)) {
      cleaned += text[i];
    }
  }
  text = cleaned;
  text = text.replace(SECRET_TEXT_PATTERNS[0], '[REDACTED_PRIVATE_KEY]');
  for (let i = 1; i <= 9; i += 1) {
    text = text.replace(SECRET_TEXT_PATTERNS[i], '[REDACTED]');
  }
  text = text.replace(SECRET_TEXT_PATTERNS[10], '$1[REDACTED]');
  text = text.replace(SECRET_TEXT_PATTERNS[11], '$1[REDACTED]$3');
  text = text.replace(SECRET_TEXT_PATTERNS[12], '$1[REDACTED]$3');
  return text.trim();
}

function toPrintableAsciiLine(value, maxLen) {
  const redacted = redactPrGateSecrets(String(value ?? ''));
  if (!redacted) return '';
  let ascii = '';
  for (let i = 0; i < redacted.length; i += 1) {
    const code = redacted.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      ascii += redacted[i];
    } else if (code === 0x09 || code === 0x0a || code === 0x0d) {
      ascii += ' ';
    }
  }
  const collapsed = ascii.replace(/\s+/g, ' ').trim();
  if (!collapsed) return '';
  return collapsed.length > maxLen
    ? `${collapsed.slice(0, Math.max(1, maxLen - 3)).trimEnd()}...`
    : collapsed;
}

/**
 * Strict Markdown/HTML sanitizer for untrusted prose and table cells in PR comments.
 * Redacts secrets, strips non-ASCII / BiDi / control characters, collapses newlines,
 * escapes HTML tags, Markdown links/images, emphasis, backticks, and GFM table pipes.
 */
export function sanitizePrMarkdownText(value, maxLen = 180) {
  const bounded = toPrintableAsciiLine(value, maxLen);
  if (!bounded) return '';
  return bounded
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('\\', '\\\\')
    .replaceAll('`', '\\`')
    .replaceAll('|', '\\|')
    .replaceAll('[', '\\[')
    .replaceAll(']', '\\]')
    .replaceAll('(', '\\(')
    .replaceAll(')', '\\)')
    .replaceAll('*', '\\*')
    .replaceAll('_', '\\_')
    .replaceAll('~', '\\~')
    .replaceAll('!', '\\!');
}

/**
 * Strict sanitizer for untrusted identifiers or paths inside inline Markdown code spans
 * within GFM tables. Prevents backtick breakouts, backslash-pipe table breakouts, HTML tags,
 * and BiDi spoofing.
 */
export function sanitizePrMarkdownCodeSpan(value, maxLen = 140) {
  const bounded = toPrintableAsciiLine(value, maxLen);
  if (!bounded) return '';
  return bounded
    .replaceAll('\\', '/')
    .replaceAll('`', "'")
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('|', '\\|');
}

// Optional load of the canonical deterministic remediation engine from packages/core.
// Uses native Node 24+ TypeScript type stripping when available, falls back to compiled
// dist/remediation-recipes.js if present, and gracefully falls back to a built-in
// zero-dependency deterministic resolver on older Node runtimes.
async function loadRemediationRecipesModule() {
  const candidates = [
    resolve(REPO_ROOT, 'packages', 'core', 'src', 'remediation-recipes.ts'),
    resolve(REPO_ROOT, 'packages', 'core', 'dist', 'remediation-recipes.js'),
  ];
  for (const candidate of candidates) {
    if (!existsSync(candidate)) continue;
    try {
      const mod = await import(pathToFileURL(candidate).href);
      if (mod && typeof mod.buildRemediationRecipe === 'function') {
        return mod;
      }
    } catch {
      // Try next candidate or built-in deterministic fallback.
    }
  }
  return null;
}

const remediationRecipesModule = await loadRemediationRecipesModule();

/**
 * Validates a git base ref for --diff / --diff-base against flag injection and range syntax.
 * Rejects leading '-' flags (e.g. --upload-pack, --exec, -c), '..', '//', '@{', whitespace,
 * control chars, and shell metacharacters.
 */
export function validateGitDiffRef(rawRef, flagLabel = '--diff') {
  const value = String(rawRef ?? '').trim();
  if (
    !value ||
    value.startsWith('-') ||
    value.startsWith(':') ||
    value.includes('..') ||
    value.includes('//') ||
    value.includes('@{') ||
    !SAFE_DIFF_REF_RE.test(value)
  ) {
    throw new PrGateUsageError(
      `Invalid ${flagLabel} value. Provide a single git ref or commit SHA without leading "-", "..", or whitespace.`
    );
  }
  return value;
}

/**
 * Normalizes a workspace-relative POSIX path for consistent diff matching.
 */
export function normalizeGitDiffPath(rawPath) {
  if (typeof rawPath !== 'string') return '';
  const cleaned = rawPath.trim().replaceAll('\\', '/').replace(/^\/+/, '');
  if (!cleaned) return '';
  const normalized = posix.normalize(cleaned).replace(/^\.\//, '');
  if (!normalized || normalized === '.' || normalized === '..' || normalized.startsWith('../')) {
    return '';
  }
  return normalized;
}

/**
 * Returns true if the given path is a dependency lockfile.
 */
export function isLockfilePath(filePath) {
  const normalized = normalizeGitDiffPath(filePath);
  if (!normalized) return false;
  const base = posix.basename(normalized).toLowerCase();
  return LOCKFILE_BASENAME_SET.has(base);
}

/**
 * Returns true if the given path is a package/dependency manifest.
 */
export function isManifestPath(filePath) {
  const normalized = normalizeGitDiffPath(filePath);
  if (!normalized) return false;
  const base = posix.basename(normalized).toLowerCase();
  if (MANIFEST_BASENAME_SET.has(base)) return true;
  if (
    (base.startsWith('requirements-') && base.endsWith('.txt')) ||
    base.endsWith('.requirements.txt') ||
    base.endsWith('.csproj')
  ) {
    return true;
  }
  return false;
}

/**
 * Returns true if the given path is either a lockfile or a dependency manifest.
 */
export function isLockfileOrManifestPath(filePath) {
  return isLockfilePath(filePath) || isManifestPath(filePath);
}

function defaultGitExecFile(rootDir, args) {
  return execFileSync('git', ['-c', `safe.directory=${rootDir}`, ...args], {
    cwd: rootDir,
    encoding: 'utf8',
    maxBuffer: 16 * 1024 * 1024,
    timeout: 30_000,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
}

function runGitChecked(rootDir, args, execGit) {
  try {
    const stdout = execGit(rootDir, args);
    return { ok: true, stdout: typeof stdout === 'string' ? stdout : '' };
  } catch (error) {
    const stderr =
      error && typeof error === 'object' && 'stderr' in error ? String(error.stderr ?? '') : '';
    const message = error instanceof Error ? error.message : 'git command failed';
    return { ok: false, stdout: '', error: stderr || message };
  }
}

/**
 * Safely resolves added, copied, modified, or renamed files using execFileSync('git', [...])
 * with strictly validated argument arrays and zero shell interpolation.
 */
export function resolveGitChangedFiles(rootDir, options = {}) {
  const absRoot = resolve(rootDir || process.cwd());
  const mode = options.mode === 'staged' ? 'staged' : 'diff';
  const flagLabel = options.flagLabel || (mode === 'staged' ? '--staged' : '--diff');
  const execGit = options.execGit ?? defaultGitExecFile;

  const inside = runGitChecked(absRoot, ['rev-parse', '--is-inside-work-tree'], execGit);
  if (!inside.ok || inside.stdout.trim() !== 'true') {
    throw new PrGateUsageError(`${flagLabel} requires a git repository at "${absRoot}".`);
  }

  const prefixRes = runGitChecked(absRoot, ['rev-parse', '--show-prefix'], execGit);
  const rawPrefix = prefixRes.ok ? prefixRes.stdout.trim().replaceAll('\\', '/') : '';
  const subdirPrefix = rawPrefix ? `${rawPrefix.replace(/\/+$/, '')}/` : '';

  let validatedRef = null;
  let baseCommit = null;
  let diffStdout;

  if (mode === 'staged') {
    const stagedRes = runGitChecked(
      absRoot,
      ['diff', '--cached', '--name-only', '--diff-filter=ACMR', '-z'],
      execGit
    );
    if (!stagedRes.ok) {
      throw new PrGateUsageError(
        `Unable to read staged git diff in "${absRoot}": ${toPrintableAsciiLine(stagedRes.error, 160)}`
      );
    }
    diffStdout = stagedRes.stdout;
  } else {
    validatedRef = validateGitDiffRef(options.ref, flagLabel);
    const verified = runGitChecked(
      absRoot,
      ['rev-parse', '--verify', `${validatedRef}^{commit}`],
      execGit
    );
    if (!verified.ok || !verified.stdout.trim()) {
      throw new PrGateUsageError(
        `Unable to resolve ${flagLabel} ref "${validatedRef}" in git repository "${absRoot}".`
      );
    }
    const refCommit = verified.stdout.trim();
    baseCommit = refCommit;

    const headCheck = runGitChecked(absRoot, ['rev-parse', '--verify', 'HEAD^{commit}'], execGit);
    if (headCheck.ok && headCheck.stdout.trim()) {
      const mb = runGitChecked(absRoot, ['merge-base', refCommit, 'HEAD'], execGit);
      if (mb.ok && mb.stdout.trim()) {
        baseCommit = mb.stdout.trim();
      }
    }

    const diffRes = runGitChecked(
      absRoot,
      ['diff', '--name-only', '--diff-filter=ACMR', '-z', baseCommit],
      execGit
    );
    if (!diffRes.ok) {
      throw new PrGateUsageError(
        `Unable to compute git diff against "${validatedRef}" in "${absRoot}": ${toPrintableAsciiLine(diffRes.error, 160)}`
      );
    }
    diffStdout = diffRes.stdout;
  }

  const uniquePaths = new Set();
  const rawTokens = diffStdout.includes('\0') ? diffStdout.split('\0') : diffStdout.split(/\r?\n/);
  for (const token of rawTokens) {
    const normalizedRepoPath = normalizeGitDiffPath(token);
    if (!normalizedRepoPath) continue;
    if (subdirPrefix) {
      if (!normalizedRepoPath.startsWith(subdirPrefix)) continue;
      const scoped = normalizeGitDiffPath(normalizedRepoPath.slice(subdirPrefix.length));
      if (scoped) uniquePaths.add(scoped);
    } else {
      uniquePaths.add(normalizedRepoPath);
    }
  }

  const changedFiles = [...uniquePaths].sort((a, b) => a.localeCompare(b));
  const hasLockfileChange = changedFiles.some((filePath) => isLockfilePath(filePath));

  return {
    mode,
    ref: validatedRef,
    baseCommit,
    changedFiles,
    changedFilesScanned: changedFiles.length,
    hasLockfileChange,
  };
}

/**
 * Filters findings down to changed files while always retaining lockfile/manifest findings
 * when any lockfile changed in the diff.
 */
export function filterFindingsByChangedFiles(findings, changedFiles, options = {}) {
  const list = Array.isArray(findings) ? findings : [];
  const normalizedChanged = (Array.isArray(changedFiles) ? changedFiles : [])
    .map((p) => normalizeGitDiffPath(p))
    .filter(Boolean);
  const changedSet = new Set(normalizedChanged);
  const hasLockfileChange =
    typeof options.hasLockfileChange === 'boolean'
      ? options.hasLockfileChange
      : normalizedChanged.some((p) => isLockfilePath(p));

  const getPath =
    typeof options.getPath === 'function'
      ? options.getPath
      : (item) =>
          typeof item?.path === 'string'
            ? item.path
            : item?.locations?.[0]?.physicalLocation?.artifactLocation?.uri;

  const kept = [];
  for (const item of list) {
    const findingPath = normalizeGitDiffPath(String(getPath(item) ?? ''));
    if (!findingPath) continue;
    if (
      changedSet.has(findingPath) ||
      (hasLockfileChange && isLockfileOrManifestPath(findingPath))
    ) {
      kept.push(item);
    }
  }

  return {
    findings: kept,
    totalBeforeFilter: list.length,
    filteredOutCount: list.length - kept.length,
    changedFilesScanned: normalizedChanged.length,
    hasLockfileChange,
  };
}

function fallbackDeterministicFixHint(finding) {
  const explicit = toPrintableAsciiLine(finding?.remediation, 180);
  if (explicit) return explicit;
  const rule = String(finding?.ruleId ?? finding?.rule_id ?? '').toLowerCase();
  if (
    rule.startsWith('gitleaks:') ||
    rule.startsWith('kingfisher:') ||
    rule.startsWith('secret:')
  ) {
    return 'Revoke and rotate the exposed credential, purge it from git history, and mount it via a 0400 secret file.';
  }
  if (
    rule.startsWith('osv:') ||
    rule.startsWith('trivy_vuln:') ||
    rule.startsWith('cve-') ||
    rule.startsWith('ghsa-')
  ) {
    return 'Upgrade the affected dependency to a patched version, regenerate the lockfile, and re-run dependency verification.';
  }
  if (rule.startsWith('zizmor:') || rule.startsWith('actionlint:')) {
    return 'Pin third-party actions to immutable 40-char commit SHAs, declare minimal permissions, and pass untrusted inputs via env vars.';
  }
  if (rule.startsWith('pqc:') || rule.startsWith('pqc_hndl:') || rule.startsWith('hndl-pqc:')) {
    return 'Migrate deprecated or quantum-vulnerable cryptography to TLS 1.3 + X25519MLKEM768 or NIST FIPS 203/204 algorithms.';
  }
  if (
    rule.startsWith('agent:') ||
    rule.startsWith('agent-') ||
    rule.startsWith('mcp-') ||
    rule.startsWith('mcp:') ||
    rule.startsWith('panoptes:agent')
  ) {
    return 'Pin agent/MCP server versions, avoid unverified remote execution flags, and load bearer tokens from an OS secret store.';
  }
  if (rule.startsWith('auth-parity:')) {
    return 'Add the missing authentication and authorization middleware to match sibling routes and enforce RLS on protected tables.';
  }
  if (rule.startsWith('supply:') || rule.startsWith('intent-drift:')) {
    return 'Verify the lockfile/workflow diff against official registries and revert unverified tarball URLs or postinstall script drift.';
  }
  if (rule.startsWith('attack-delta:') || rule.startsWith('panoptes-attack-delta:')) {
    return 'Break the newly introduced attack-path edge by restoring authentication, MFA, or least-privilege boundaries before merging.';
  }
  return 'Review the finding at the reported location, apply a scoped fix, and add a regression test.';
}

/**
 * Resolves a concise, deterministic, zero-LLM suggested fix hint for a finding,
 * wired directly to packages/core/src/remediation-recipes.ts when available.
 */
export function resolveDeterministicFixHint(finding) {
  const ruleId = String(finding?.ruleId ?? finding?.rule_id ?? '').trim();
  const explicitRemediation = toPrintableAsciiLine(finding?.remediation, 220);

  // The recipe for a license names neither the package nor what the policy asks for.
  const licenseAction = finding?.licenseAction ?? finding?.properties?.licenseAction;
  if (licenseAction === 'deny' || licenseAction === 'warn') {
    const next =
      licenseAction === 'deny'
        ? 'Replace it, or ask for a license ignore rule.'
        : 'Read its license, then allow it or replace it.';
    return toPrintableAsciiLine(`${finding.message ?? ''} ${next}`, 220);
  }

  if (
    remediationRecipesModule &&
    typeof remediationRecipesModule.buildRemediationRecipe === 'function'
  ) {
    try {
      const recipe = remediationRecipesModule.buildRemediationRecipe({
        rule_id: ruleId || 'unknown-rule',
        title: typeof finding?.title === 'string' ? finding.title : null,
        message: typeof finding?.message === 'string' ? finding.message : null,
        remediation: explicitRemediation || null,
        severity: typeof finding?.severity === 'string' ? finding.severity : null,
        engine: typeof finding?.engine === 'string' ? finding.engine : null,
        path: typeof finding?.path === 'string' ? finding.path : null,
        start_line:
          typeof finding?.startLine === 'number' && Number.isInteger(finding.startLine)
            ? finding.startLine
            : null,
        properties:
          finding?.properties && typeof finding.properties === 'object' ? finding.properties : null,
      });

      if (recipe && typeof recipe === 'object') {
        const firstCommand =
          Array.isArray(recipe.commands) && typeof recipe.commands[0] === 'string'
            ? toPrintableAsciiLine(recipe.commands[0], 110)
            : '';
        const title = toPrintableAsciiLine(recipe.title, 100);
        const firstStep =
          Array.isArray(recipe.steps) && typeof recipe.steps[0] === 'string'
            ? toPrintableAsciiLine(recipe.steps[0], 160)
            : '';

        if (firstCommand) {
          return toPrintableAsciiLine(`${title}: run "${firstCommand}"`, 180);
        }
        if (recipe.recipe_id !== 'general-security-remediation') {
          if (title && firstStep) {
            return toPrintableAsciiLine(`${title} -- ${firstStep}`, 180);
          }
          if (firstStep) return firstStep;
          if (title) return title;
        }
        if (explicitRemediation) {
          return toPrintableAsciiLine(explicitRemediation, 180);
        }
        if (firstStep) {
          return firstStep;
        }
      }
    } catch {
      // Fall through to deterministic fallback below.
    }
  }

  return toPrintableAsciiLine(fallbackDeterministicFixHint(finding), 180);
}

function normalizeSeverityKey(raw) {
  const lower = String(raw ?? 'medium')
    .trim()
    .toLowerCase();
  if (
    lower === 'critical' ||
    lower === 'high' ||
    lower === 'medium' ||
    lower === 'low' ||
    lower === 'info'
  ) {
    return lower;
  }
  return 'medium';
}

function positiveLineNumber(value) {
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 && num <= 2_147_483_647 ? num : 1;
}

function formatEngineStatusLabel(status) {
  const lower = String(status ?? '')
    .trim()
    .toLowerCase();
  if (lower === 'executed' || lower === 'ran') return 'ran';
  if (lower === 'failed') return 'failed';
  if (lower === 'skipped') return 'skipped';
  if (lower === 'not_run') return 'skipped (not_run)';
  return sanitizePrMarkdownCodeSpan(lower || 'skipped', 24);
}

function sortFindingsDeterministically(findings) {
  return [...findings].sort((a, b) => {
    const rankA = SEVERITY_RANK[normalizeSeverityKey(a.severity)] ?? 0;
    const rankB = SEVERITY_RANK[normalizeSeverityKey(b.severity)] ?? 0;
    if (rankA !== rankB) return rankB - rankA;
    const pathA = String(a.path ?? 'repository');
    const pathB = String(b.path ?? 'repository');
    if (pathA !== pathB) return pathA.localeCompare(pathB);
    const lineA = positiveLineNumber(a.startLine);
    const lineB = positiveLineNumber(b.startLine);
    if (lineA !== lineB) return lineA - lineB;
    return String(a.ruleId ?? '').localeCompare(String(b.ruleId ?? ''));
  });
}

function formatFindingTableRows(items, includeFixHints) {
  const rows = [];
  for (const item of items) {
    const safeSev = sanitizePrMarkdownCodeSpan(
      normalizeSeverityKey(item.severity).toUpperCase(),
      16
    );
    const safeRule = sanitizePrMarkdownCodeSpan(item.ruleId || 'finding', 96);
    const safeLoc = sanitizePrMarkdownCodeSpan(
      `${item.path || 'repository'}:${positiveLineNumber(item.startLine)}`,
      120
    );
    const fourthCol = includeFixHints
      ? sanitizePrMarkdownText(resolveDeterministicFixHint(item), 180)
      : sanitizePrMarkdownText(item.message || item.title || item.ruleId || 'Finding', 160);
    rows.push(`| **${safeSev}** | \`${safeRule}\` | \`${safeLoc}\` | ${fourthCol || '-'} |`);
  }
  return rows;
}

function formatMicrosUsd(micros) {
  const num = typeof micros === 'number' && Number.isFinite(micros) && micros >= 0 ? micros : 0;
  return `$${(num / 1_000_000).toFixed(2)}`;
}

function formatLlmAuditStatusPill(llmAudit) {
  const raw = String(llmAudit?.status ?? llmAudit?.state ?? llmAudit?.action ?? '')
    .trim()
    .toLowerCase();
  if (raw === 'done') return '2-pass verified';
  if (raw === 'cached') return 'Diff-cached ($0.00)';
  if (raw === 'skipped') return 'Skipped';
  if (raw === 'budget_capped') return 'Budget capped';
  if (raw === 'budget_exhausted') return 'Monthly budget exhausted';
  if (raw === 'timeout') return 'Timed out (advisory)';
  if (raw === 'failed') return 'Failed (advisory)';
  if (raw === 'queued' || raw === 'running' || raw === 'in_progress') return 'In progress';
  return sanitizePrMarkdownCodeSpan(raw || 'unknown', 40);
}

function formatLlmAuditSection(llmAudit) {
  if (!llmAudit || typeof llmAudit !== 'object') return [];
  const rawStatus = String(llmAudit.status ?? llmAudit.state ?? llmAudit.action ?? '')
    .trim()
    .toLowerCase();
  const statusPill = formatLlmAuditStatusPill(llmAudit);
  const rawVerdict = String(llmAudit.verdict ?? '')
    .trim()
    .toLowerCase();
  const verdictPart = rawVerdict
    ? ` (verdict: \`${sanitizePrMarkdownCodeSpan(rawVerdict, 32)}\`)`
    : '';
  const runIdPart =
    typeof llmAudit.run_id === 'string' && llmAudit.run_id.trim()
      ? ` -- run \`${sanitizePrMarkdownCodeSpan(llmAudit.run_id.trim(), 48)}\``
      : '';

  const lines = [
    '',
    '### Deep Security Audit (`cloudflare/security-audit-skill`)',
    '',
    `- **Status:** \`${statusPill}\`${verdictPart}${runIdPart}`,
  ];

  const hasBudgetInfo =
    typeof llmAudit.spent_micros === 'number' ||
    typeof llmAudit.budget_micros === 'number' ||
    typeof llmAudit.monthly_spent_micros === 'number' ||
    typeof llmAudit.monthly_budget_micros === 'number';
  if (hasBudgetInfo) {
    const spent = formatMicrosUsd(llmAudit.spent_micros);
    const prCap = formatMicrosUsd(llmAudit.budget_micros);
    const monthlySpent = formatMicrosUsd(llmAudit.monthly_spent_micros);
    const monthlyCap = formatMicrosUsd(llmAudit.monthly_budget_micros);
    lines.push(
      `- **Spend:** \`${spent} / ${prCap} PR cap | ${monthlySpent} / ${monthlyCap} monthly repo cap\``
    );
  }

  if (typeof llmAudit.reason === 'string' && llmAudit.reason.trim()) {
    lines.push(`- **Detail:** ${sanitizePrMarkdownText(llmAudit.reason, 180)}`);
  }

  const rawFindings = Array.isArray(llmAudit.findings) ? llmAudit.findings : [];
  const confirmedFindings = rawFindings
    .filter(
      (item) =>
        item &&
        typeof item === 'object' &&
        String(item.verdict ?? '')
          .trim()
          .toLowerCase() === 'confirmed'
    )
    .sort((a, b) => {
      const rankA = SEVERITY_RANK[normalizeSeverityKey(a.severity)] ?? 0;
      const rankB = SEVERITY_RANK[normalizeSeverityKey(b.severity)] ?? 0;
      if (rankA !== rankB) return rankB - rankA;
      const pathA = String(a.file_path ?? a.path ?? 'repository');
      const pathB = String(b.file_path ?? b.path ?? 'repository');
      if (pathA !== pathB) return pathA.localeCompare(pathB);
      const lineA = positiveLineNumber(a.line);
      const lineB = positiveLineNumber(b.line);
      if (lineA !== lineB) return lineA - lineB;
      return String(a.title ?? '').localeCompare(String(b.title ?? ''));
    });

  const confirmedCount =
    typeof llmAudit.confirmed_count === 'number' && Number.isFinite(llmAudit.confirmed_count)
      ? Math.max(Math.floor(llmAudit.confirmed_count), confirmedFindings.length)
      : confirmedFindings.length;
  const primitiveCount =
    typeof llmAudit.primitive_count === 'number' && Number.isFinite(llmAudit.primitive_count)
      ? Math.max(0, Math.floor(llmAudit.primitive_count))
      : rawFindings.filter(
          (item) =>
            String(item?.verdict ?? '')
              .trim()
              .toLowerCase() === 'primitive'
        ).length;
  const refutedCount =
    typeof llmAudit.refuted_count === 'number' && Number.isFinite(llmAudit.refuted_count)
      ? Math.max(0, Math.floor(llmAudit.refuted_count))
      : rawFindings.filter((item) => {
          const v = String(item?.verdict ?? '')
            .trim()
            .toLowerCase();
          return v === 'refuted' || v === 'not_security';
        }).length;
  const unclearCount =
    typeof llmAudit.unclear_count === 'number' && Number.isFinite(llmAudit.unclear_count)
      ? Math.max(0, Math.floor(llmAudit.unclear_count))
      : rawFindings.filter(
          (item) =>
            String(item?.verdict ?? '')
              .trim()
              .toLowerCase() === 'unclear'
        ).length;

  lines.push(
    `- **Candidates reviewed:** ${confirmedCount} confirmed, ${primitiveCount} primitive, ${refutedCount} refuted, ${unclearCount} unclear`
  );

  if (typeof llmAudit.warning === 'string' && llmAudit.warning.trim()) {
    lines.push('', '> [!WARNING]', `> ${sanitizePrMarkdownText(llmAudit.warning, 240)}`);
  }

  if (confirmedFindings.length > 0) {
    lines.push(
      '',
      '| Severity | Category | Location | Title |',
      '| -------- | -------- | -------- | ----- |'
    );
    for (const item of confirmedFindings) {
      const safeSev = sanitizePrMarkdownCodeSpan(
        normalizeSeverityKey(item.severity).toUpperCase(),
        16
      );
      const safeCategory = sanitizePrMarkdownCodeSpan(item.category || 'security', 64);
      const rawPath = String(item.file_path ?? item.path ?? 'repository');
      const hasLine =
        typeof item.line === 'number' && Number.isInteger(item.line) && item.line >= 1;
      const loc = hasLine ? `${rawPath}:${item.line}` : rawPath;
      const safeLoc = sanitizePrMarkdownCodeSpan(loc, 120);
      const safeTitle = sanitizePrMarkdownText(item.title || 'Confirmed finding', 180);
      lines.push(`| **${safeSev}** | \`${safeCategory}\` | \`${safeLoc}\` | ${safeTitle || '-'} |`);
    }
  } else if (rawStatus === 'done' || rawStatus === 'cached' || rawStatus === 'budget_capped') {
    lines.push('', '_No confirmed deep-audit findings in this diff._');
  }

  return lines;
}

function formatAcceptedExceptionsSection(acceptedExceptions) {
  if (!Array.isArray(acceptedExceptions) || acceptedExceptions.length === 0) return [];
  const valid = acceptedExceptions.filter((item) => item && typeof item === 'object');
  if (valid.length === 0) return [];

  const lines = [
    '',
    '### Honored Formal Risk Exceptions',
    '',
    '<details>',
    `<summary>Show ${valid.length} finding(s) exempted by active Panoptes Risk Exceptions</summary>`,
    '',
    '| Rule | Location | Expires | Reason |',
    '| ---- | -------- | ------- | ------ |',
  ];
  for (const ex of valid) {
    const safeRule = sanitizePrMarkdownCodeSpan(ex.rule_id || ex.ruleId || 'rule', 96);
    const safePath = sanitizePrMarkdownCodeSpan(ex.path || 'repository', 120);
    const safeExpires = sanitizePrMarkdownCodeSpan(ex.expires_at || 'unknown', 40);
    const safeReason = sanitizePrMarkdownText(ex.reason || 'Approved risk exception', 160);
    lines.push(`| \`${safeRule}\` | \`${safePath}\` | \`${safeExpires}\` | ${safeReason || '-'} |`);
  }
  lines.push('', '</details>');
  return lines;
}

/**
 * Formats a crisp, deterministic, zero-secret-leaking PR Markdown report starting with
 * the stable sticky marker `<!-- panoptes-pr-gate -->`.
 */
const LICENSE_GAPS = {
  no_report: 'OSV-Scanner left no report',
  unreadable_report: 'the OSV-Scanner report could not be read',
  invalid_policy: 'the license policy could not be read',
  no_packages: 'OSV-Scanner found no lockfile or manifest with packages',
  no_license_data: 'no license was read for any package that ships',
  ecosystem_without_licenses: 'no license was read for any package of an ecosystem',
  mostly_without_license: 'more packages have no license than have one',
  partial_report: 'the OSV-Scanner report leaves packages out',
  missing_report: 'the scanner image wrote no license report',
  invalid_report: 'the license report could not be read',
  findings_lost: 'the SARIF report no longer holds every denied license',
};

/** One plain-text line on the license gate, or '' when it is off. */
export function describeLicenseGate(licenseGate) {
  if (!licenseGate || licenseGate.enabled !== true) return '';
  if (licenseGate.status !== 'evaluated') {
    const state = licenseGate.status === 'incomplete' ? 'INCOMPLETE' : 'NOT RUN';
    const unread = licenseGate.ecosystemsWithoutLicenses ?? [];
    const gap =
      licenseGate.reason === 'ecosystem_without_licenses' && unread.length > 0
        ? `no license was read for any ${unread.join(' or ')} package`
        : Object.hasOwn(LICENSE_GAPS, licenseGate.reason ?? '')
          ? LICENSE_GAPS[licenseGate.reason]
          : 'no license data';
    return `${state} (${gap}). Licenses were not fully checked, so this does not pass.`;
  }
  const policy = `${licenseGate.policySource === 'built_in' ? 'built-in' : licenseGate.policySource} policy, ${licenseGate.distributionContext}`;
  const counts = [
    `${licenseGate.denyCount} denied`,
    `${licenseGate.warnCount} to review${
      licenseGate.warnListed < licenseGate.warnCount
        ? ` (${licenseGate.warnListed} of them listed)`
        : ''
    }`,
    `${licenseGate.ignoredCount} ignored`,
    `${licenseGate.withoutLicense} without a license`,
  ];
  return `${licenseGate.passed ? 'PASS' : 'FAIL'} (${counts.join(', ')} of ${licenseGate.packages} packages; ${policy})`;
}

export function formatPrMarkdownReport(report, options = {}) {
  const includeFixHints = options.includeFixHints !== false;
  const maxInline =
    typeof options.maxInlineFindings === 'number' && options.maxInlineFindings >= 1
      ? Math.floor(options.maxInlineFindings)
      : PR_GATE_MAX_INLINE_FINDINGS;
  const maxCollapsible =
    typeof options.maxCollapsibleFindings === 'number' && options.maxCollapsibleFindings >= 0
      ? Math.floor(options.maxCollapsibleFindings)
      : PR_GATE_MAX_COLLAPSIBLE_FINDINGS;

  const llmAudit = report?.llmAudit ?? options?.llmAudit ?? null;
  const acceptedExceptions = report?.acceptedExceptions ?? options?.acceptedExceptions ?? [];
  const llmAuditVerdict =
    typeof llmAudit?.verdict === 'string' ? llmAudit.verdict.trim().toLowerCase() : '';

  const engineStatuses = Array.isArray(report?.engineStatuses) ? report.engineStatuses : [];
  const failedEngines = engineStatuses
    .filter((row) => row && row.status === 'failed')
    .map((row) => String(row.engine));
  const notRunEngines = engineStatuses
    .filter((row) => row && row.status === 'not_run')
    .map((row) => String(row.engine));
  const partialEngineCount =
    typeof report?.partialEngineCount === 'number'
      ? report.partialEngineCount
      : failedEngines.length + notRunEngines.length;
  const partialEngine =
    typeof report?.partialEngine === 'boolean' ? report.partialEngine : partialEngineCount > 0;
  const partialEngineBlocked = Boolean(report?.partialEngineBlocked);
  const passed = Boolean(report?.passed) && llmAuditVerdict !== 'fail';
  const failOn = sanitizePrMarkdownCodeSpan(report?.failOn ?? 'none', 32);
  const failOnPartialEngine = Boolean(report?.failOnPartialEngine);

  let headerText;
  let statusBadge;
  if (passed && !partialEngine) {
    headerText = '## Panoptes Security Gate: PASS';
    statusBadge = 'PASS';
  } else if (passed && partialEngine) {
    headerText = '## Panoptes Security Gate: DEGRADED COVERAGE (Partial Scan)';
    statusBadge = 'DEGRADED COVERAGE';
  } else if (!passed && partialEngine) {
    headerText = '## Panoptes Security Gate: FAIL (Degraded Coverage)';
    statusBadge = 'FAIL (DEGRADED COVERAGE)';
  } else {
    headerText = '## Panoptes Security Gate: FAIL';
    statusBadge = 'FAIL';
  }

  const findings = sortFindingsDeterministically(
    Array.isArray(report?.findings) ? report.findings : []
  );
  const counts = report?.counts ?? {
    critical: findings.filter((f) => normalizeSeverityKey(f.severity) === 'critical').length,
    high: findings.filter((f) => normalizeSeverityKey(f.severity) === 'high').length,
    medium: findings.filter((f) => normalizeSeverityKey(f.severity) === 'medium').length,
    low: findings.filter((f) => normalizeSeverityKey(f.severity) === 'low').length,
    info: findings.filter((f) => normalizeSeverityKey(f.severity) === 'info').length,
  };
  const totalFindings =
    typeof report?.totalFindings === 'number' ? report.totalFindings : findings.length;
  const blockingFindings =
    typeof report?.blockingFindings === 'number' ? report.blockingFindings : 0;

  const lines = [
    PR_GATE_STICKY_MARKER,
    '',
    headerText,
    '',
    `- **Gate verdict:** \`${statusBadge}\` (\`fail-on: ${failOn}\`${failOnPartialEngine ? ', `fail-on-partial-engine: true`' : ''})`,
    `- **Findings:** ${totalFindings} total (${blockingFindings} blocking)`,
  ];

  const diffScope = report?.diffScope ?? null;
  if (diffScope && typeof diffScope === 'object') {
    const modeLabel = diffScope.mode === 'staged' ? 'staged' : 'diff';
    const refPart = diffScope.ref
      ? ` against \`${sanitizePrMarkdownCodeSpan(diffScope.ref, 120)}\``
      : '';
    const commitPart =
      diffScope.baseCommit && typeof diffScope.baseCommit === 'string'
        ? ` (\`${sanitizePrMarkdownCodeSpan(diffScope.baseCommit.slice(0, 12), 16)}\`)`
        : '';
    const lockfileNote = diffScope.hasLockfileChange
      ? '; lockfile changed (lockfile/manifest findings included)'
      : '';
    const filteredNote =
      typeof diffScope.filteredOutFindings === 'number' && diffScope.filteredOutFindings > 0
        ? `; ${diffScope.filteredOutFindings} finding(s) outside diff excluded`
        : '';
    lines.push(
      `- **Diff scope:** \`${modeLabel}\`${refPart}${commitPart} -- ${diffScope.changedFilesScanned ?? 0} changed file(s) scanned${lockfileNote}${filteredNote}`
    );
  }

  if (report?.sarifOutput) {
    lines.push(
      `- **SARIF 2.1.0 report:** \`${sanitizePrMarkdownCodeSpan(report.sarifOutput, 200)}\``
    );
  }

  const licenseLine = describeLicenseGate(report?.licenseGate);
  if (licenseLine) {
    lines.push(`- **License gate:** ${sanitizePrMarkdownText(licenseLine, 320)}`);
  }

  if (partialEngine) {
    const detailParts = [];
    if (failedEngines.length > 0) {
      detailParts.push(
        `failed: ${failedEngines.map((eng) => `\`${sanitizePrMarkdownCodeSpan(eng, 40)}\``).join(', ')}`
      );
    }
    if (notRunEngines.length > 0) {
      detailParts.push(
        `not_run: ${notRunEngines.map((eng) => `\`${sanitizePrMarkdownCodeSpan(eng, 40)}\``).join(', ')}`
      );
    }
    const alertType = partialEngineBlocked ? '[!CAUTION]' : '[!WARNING]';
    const enforcement = partialEngineBlocked
      ? 'Gate blocked because `fail-on-partial-engine` is enabled.'
      : 'Coverage is incomplete and must NOT be treated as a clean pass. Enable `--fail-on-partial-engine` / `fail-on-partial-engine: true` to block merges on incomplete runs.';
    lines.push(
      '',
      `> ${alertType}`,
      `> **Degraded coverage:** ${partialEngineCount} requested engine(s) did not complete cleanly (${detailParts.join('; ')}). ${enforcement}`
    );
  }

  lines.push(
    '',
    '### Severity Breakdown',
    '',
    '| Severity | Count |',
    '| -------- | ----- |',
    `| Critical | ${counts.critical ?? 0} |`,
    `| High | ${counts.high ?? 0} |`,
    `| Medium | ${counts.medium ?? 0} |`,
    `| Low | ${counts.low ?? 0} |`,
    `| Info | ${counts.info ?? 0} |`
  );

  if (engineStatuses.length > 0) {
    lines.push(
      '',
      '### Engine Status',
      '',
      '| Engine | Status | Findings | Detail |',
      '| ------ | ------ | -------- | ------ |'
    );
    for (const row of engineStatuses) {
      if (!row || typeof row !== 'object') continue;
      const statusLabel = formatEngineStatusLabel(row.status);
      const detailParts = [];
      if (typeof row.exitCode === 'number') detailParts.push(`exit ${row.exitCode}`);
      if (row.error) detailParts.push(String(row.error));
      else if (row.note) detailParts.push(String(row.note));
      const safeDetail =
        detailParts.length > 0 ? sanitizePrMarkdownText(detailParts.join(': '), 160) : '-';
      lines.push(
        `| \`${sanitizePrMarkdownCodeSpan(row.engine, 48)}\` | \`${statusLabel}\` | ${row.findings ?? 0} | ${safeDetail} |`
      );
    }
  }

  if (findings.length > 0) {
    const colHeader = includeFixHints ? 'Suggested Fix' : 'Message';
    const colDelim = includeFixHints ? '-------------' : '-------';
    const topItems = findings.slice(0, maxInline);
    const remainingItems = findings.slice(maxInline);

    lines.push(
      '',
      '### Top Findings',
      '',
      `| Severity | Rule | Location | ${colHeader} |`,
      `| -------- | ---- | -------- | ${colDelim} |`,
      ...formatFindingTableRows(topItems, includeFixHints)
    );

    if (remainingItems.length > 0) {
      const shownOverflow = remainingItems.slice(0, maxCollapsible);
      const truncatedOverflow = remainingItems.length - shownOverflow.length;
      lines.push(
        '',
        '<details>',
        `<summary>Show remaining ${remainingItems.length} finding(s)</summary>`,
        '',
        `| Severity | Rule | Location | ${colHeader} |`,
        `| -------- | ---- | -------- | ${colDelim} |`,
        ...formatFindingTableRows(shownOverflow, includeFixHints)
      );
      if (truncatedOverflow > 0) {
        lines.push(
          '',
          `_... and ${truncatedOverflow} additional finding(s) omitted to keep PR comments compact. Inspect the SARIF 2.1.0 artifact for the full list._`
        );
      }
      lines.push('', '</details>');
    }
  } else if (diffScope?.fastPathEmptyDiff) {
    lines.push(
      '',
      '_No changed files in diff scope; security scan skipped (empty-diff fast path)._'
    );
  } else if (partialEngine) {
    lines.push(
      '',
      '_Zero findings reported by completed engines, but one or more requested engines did not finish._'
    );
  } else {
    lines.push('', '_No security findings detected in scanned scope._');
  }

  if (typeof options.attackDeltaMarkdown === 'string' && options.attackDeltaMarkdown.trim()) {
    lines.push(options.attackDeltaMarkdown.replace(/^\n+/, '\n'));
  }

  const llmAuditLines = formatLlmAuditSection(llmAudit);
  if (llmAuditLines.length > 0) {
    lines.push(...llmAuditLines);
  }

  const acceptedExceptionLines = formatAcceptedExceptionsSection(acceptedExceptions);
  if (acceptedExceptionLines.length > 0) {
    lines.push(...acceptedExceptionLines);
  }

  if (findings.length > 0 && includeFixHints) {
    lines.push(
      '',
      '_Deterministic offline fix hints generated without LLM calls. Run `panoptes fix-preview --sarif <file>` for full grouped remediation commands and patch previews._'
    );
  }

  return `${lines.join('\n')}\n`;
}
