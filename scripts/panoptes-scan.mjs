#!/usr/bin/env node
// Unified zero-DB CLI entrypoint for Panoptes's 5 flagship novel scanners
// (agent-guard, auth-parity, intent-drift, attack-delta, hndl-pqc).
// Loads apps/scanner/src/bin/scan.ts via tsx in source checkouts or the bundled
// dist/bin/scan.js artifact in built/container installations.

import { appendFileSync, existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { isCommand } from './entrypoint.mjs';
import {
  filterFindingsByChangedFiles,
  formatPrMarkdownReport,
  resolveGitChangedFiles,
  validateGitDiffRef,
} from './panoptes-pr-gate.mjs';
import {
  redactSecretsInText,
  sanitizeMarkdownCodeSpan,
  sanitizeMarkdownText,
} from './panoptes-sarif-gate.mjs';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');
const SCAN_SRC_ENTRY = resolve(REPO_ROOT, 'apps', 'scanner', 'src', 'bin', 'scan.ts');
const SCAN_DIST_ENTRY = resolve(REPO_ROOT, 'apps', 'scanner', 'dist', 'bin', 'scan.js');
const CONTAINER_DIST_ENTRY = '/opt/desk/scanner/bin/scan.js';

let runnerPromise = null;
let tsxRegistered = false;

export const CLI_VERSION = '1.0.0';
export const SUPPORTED_SCAN_FORMATS = Object.freeze([
  'table',
  'json',
  'markdown',
  'pr-markdown',
  'sarif',
]);

const SARIF_SCHEMA_URI = 'https://json.schemastore.org/sarif-2.1.0.json';
const SARIF_VERSION = '2.1.0';
const TOOL_NAME = 'Panoptes Scan';
const TOOL_INFO_URI = 'https://github.com/eventools-io/panoptes';
const DEFAULT_FULL_TREE_ENGINES = Object.freeze(['agent-guard', 'auth-parity', 'hndl-pqc']);
const DEFAULT_ALL_ENGINES = Object.freeze([
  'agent-guard',
  'auth-parity',
  'intent-drift',
  'attack-delta',
  'hndl-pqc',
]);
const SCAN_SEVERITY_RANK = Object.freeze({
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
});

export class ScanWrapperUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScanWrapperUsageError';
    this.exitCode = 2;
  }
}

function isInVitestWorker() {
  return typeof globalThis.__vitest_worker__ !== 'undefined';
}

async function ensureTsxRegistered() {
  if (tsxRegistered || isInVitestWorker()) return true;
  try {
    const tsx = await import('tsx/esm/api');
    if (typeof tsx.register === 'function') {
      tsx.register();
      tsxRegistered = true;
      return true;
    }
  } catch {
    // tsx is a devDependency and may not exist in production/container installs.
  }
  return false;
}

export async function loadScanRunner() {
  if (runnerPromise !== null) return runnerPromise;
  runnerPromise = (async () => {
    if (existsSync(SCAN_SRC_ENTRY)) {
      const canLoadTs = isInVitestWorker() || (await ensureTsxRegistered());
      if (canLoadTs) {
        return import(pathToFileURL(SCAN_SRC_ENTRY).href);
      }
    }
    if (existsSync(SCAN_DIST_ENTRY)) {
      return import(pathToFileURL(SCAN_DIST_ENTRY).href);
    }
    if (existsSync(CONTAINER_DIST_ENTRY)) {
      return import(pathToFileURL(CONTAINER_DIST_ENTRY).href);
    }
    throw new Error(
      `Unable to locate Panoptes scan runner at ${SCAN_SRC_ENTRY}, ${SCAN_DIST_ENTRY}, or ${CONTAINER_DIST_ENTRY}. Run "pnpm --filter @panoptes/scanner run build" first.`
    );
  })();
  return runnerPromise;
}

function sanitizePlainLine(value, maxLen = 140) {
  const redacted = redactSecretsInText(String(value ?? ''));
  if (!redacted) return '';
  const singleLine = redacted
    .replace(/[\r\n\t]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  return singleLine.length > maxLen
    ? `${singleLine.slice(0, Math.max(1, maxLen - 3))}...`
    : singleLine;
}

function positiveLine(value) {
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 && num <= 2_147_483_647 ? num : 1;
}

export function parseScanWrapperArgs(argv = []) {
  const coreArgv = [];
  let format = null;
  let hasJsonFlag = false;
  let summaryMarkdown = '';
  let githubStepSummary = false;
  let failOnPartialEngine = false;
  let diffRef = '';
  let staged = false;
  let includeFixHints = true;
  let help = false;
  let version = false;

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eqIdx = token.indexOf('=');
    const flag = eqIdx >= 0 ? token.slice(0, eqIdx) : token;
    const inlineVal = eqIdx >= 0 ? token.slice(eqIdx + 1) : null;

    const nextValue = () => {
      if (inlineVal !== null) return inlineVal;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new ScanWrapperUsageError(`Missing value for ${flag}.`);
      }
      return val;
    };

    if (flag === '--format') {
      const rawFmt = nextValue().trim().toLowerCase();
      if (!SUPPORTED_SCAN_FORMATS.includes(rawFmt)) {
        throw new ScanWrapperUsageError(
          `Unsupported --format "${rawFmt}". Expected one of: ${SUPPORTED_SCAN_FORMATS.join(', ')}.`
        );
      }
      format = rawFmt;
      continue;
    }

    if (flag === '--diff') {
      let rawRef;
      if (inlineVal !== null) {
        rawRef = inlineVal;
      } else {
        i += 1;
        rawRef = argv[i];
        if (rawRef === undefined) {
          throw new ScanWrapperUsageError('Missing value for --diff.');
        }
      }
      try {
        diffRef = validateGitDiffRef(rawRef, '--diff');
      } catch (error) {
        throw new ScanWrapperUsageError(
          error instanceof Error ? error.message : 'Invalid --diff value.'
        );
      }
      continue;
    }

    if (flag === '--staged') {
      staged = true;
      continue;
    }

    if (flag === '--include-fix-hints') {
      includeFixHints = true;
      continue;
    }

    if (flag === '--no-include-fix-hints') {
      includeFixHints = false;
      continue;
    }

    if (flag === '--summary-markdown') {
      const file = nextValue().trim();
      if (!file) {
        throw new ScanWrapperUsageError('Missing value for --summary-markdown.');
      }
      summaryMarkdown = file;
      continue;
    }

    if (flag === '--github-step-summary') {
      githubStepSummary = true;
      continue;
    }

    if (flag === '--fail-on-partial-engine') {
      failOnPartialEngine = true;
      continue;
    }

    if (flag === '--json') {
      hasJsonFlag = true;
      coreArgv.push(token);
      continue;
    }

    if (flag === '--help' || flag === '-h') {
      help = true;
      coreArgv.push(token);
      continue;
    }

    if (flag === '--version' || flag === '-v') {
      version = true;
      coreArgv.push(token);
      continue;
    }

    coreArgv.push(token);
  }

  if (hasJsonFlag && format !== null && format !== 'json') {
    throw new ScanWrapperUsageError(
      `Cannot combine --json with --format ${format}. Use --format json or omit --json.`
    );
  }

  if (diffRef && staged) {
    throw new ScanWrapperUsageError(
      'Cannot combine --diff and --staged. Use either --diff <ref> or --staged.'
    );
  }

  return {
    coreArgv,
    format: format ?? (hasJsonFlag ? 'json' : 'table'),
    diffRef,
    staged,
    includeFixHints,
    summaryMarkdown,
    githubStepSummary,
    failOnPartialEngine,
    help,
    version,
  };
}

export function evaluateScanPartialEngines(engineStatuses = [], failOnPartialEngine = false) {
  const failedEngines = [];
  const notRunEngines = [];
  const partialEngineReasons = [];

  for (const row of engineStatuses) {
    if (!row || typeof row !== 'object') continue;
    if (row.status === 'failed') {
      failedEngines.push(row.engine);
      const exitSuffix = typeof row.exitCode === 'number' ? ` (exit ${row.exitCode})` : '';
      const detail =
        row.error || row.note ? `: ${sanitizePlainLine(row.error || row.note, 160)}` : '';
      partialEngineReasons.push(`Engine ${row.engine} failed${exitSuffix}${detail}`);
    } else if (row.status === 'not_run') {
      notRunEngines.push(row.engine);
      const detail = row.note ? `: ${sanitizePlainLine(row.note, 160)}` : '';
      partialEngineReasons.push(`Engine ${row.engine} did not run${detail}`);
    }
  }

  const partialEngineCount = failedEngines.length + notRunEngines.length;
  const partialEngine = partialEngineCount > 0;
  const partialEngineBlocked = Boolean(failOnPartialEngine) && partialEngine;

  return {
    partialEngine,
    partialEngineCount,
    failedEngines,
    notRunEngines,
    partialEngineBlocked,
    partialEngineReasons,
  };
}

export function extractScanFindings(sarif, maxItems = Number.POSITIVE_INFINITY) {
  const run = sarif?.runs?.[0];
  const results = run?.results;
  if (!Array.isArray(results) || results.length === 0) return [];
  const rulesById = new Map();
  const driverRules = run?.tool?.driver?.rules;
  if (Array.isArray(driverRules)) {
    for (const rule of driverRules) {
      if (rule && typeof rule === 'object' && typeof rule.id === 'string' && rule.id.trim()) {
        rulesById.set(rule.id.trim(), rule);
      }
    }
  }
  const limit = Number.isFinite(maxItems) ? Math.max(0, Math.floor(maxItems)) : results.length;
  const extracted = [];
  for (const item of results.slice(0, limit)) {
    if (!item || typeof item !== 'object') continue;
    const props = item.properties && typeof item.properties === 'object' ? item.properties : {};
    const severity =
      typeof props.severity === 'string' && props.severity.trim()
        ? props.severity.trim().toLowerCase()
        : item.level === 'error'
          ? 'high'
          : item.level === 'warning'
            ? 'medium'
            : 'low';
    const engine =
      typeof props.engine === 'string' && props.engine.trim() ? props.engine.trim() : 'scan';
    const loc = item.locations?.[0]?.physicalLocation;
    const path =
      typeof loc?.artifactLocation?.uri === 'string' && loc.artifactLocation.uri.trim()
        ? loc.artifactLocation.uri.trim()
        : 'repository';
    const startLine = positiveLine(loc?.region?.startLine);
    const ruleId = typeof item.ruleId === 'string' ? item.ruleId : 'finding';
    const ruleMeta = rulesById.get(ruleId);
    const title =
      typeof ruleMeta?.shortDescription?.text === 'string' && ruleMeta.shortDescription.text.trim()
        ? ruleMeta.shortDescription.text.trim()
        : undefined;
    const remediation =
      typeof props.remediation === 'string' && props.remediation.trim()
        ? props.remediation.trim()
        : typeof ruleMeta?.help?.text === 'string' && ruleMeta.help.text.trim()
          ? ruleMeta.help.text.trim()
          : undefined;
    const message =
      typeof item.message?.text === 'string' && item.message.text.trim()
        ? item.message.text.trim()
        : ruleId;
    extracted.push({
      severity,
      engine,
      ruleId,
      path,
      startLine,
      ...(title ? { title } : {}),
      message,
      ...(remediation ? { remediation } : {}),
      properties: props,
    });
  }
  return extracted;
}

export function extractScanTopFindings(sarif, maxItems = 15) {
  return extractScanFindings(sarif, maxItems).map(
    ({ severity, engine, ruleId, path, startLine, message }) => ({
      severity,
      engine,
      ruleId,
      path,
      startLine,
      message,
    })
  );
}

export function formatScanPrMarkdown(result, options = {}) {
  const partial = evaluateScanPartialEngines(
    result.engineStatuses ?? [],
    Boolean(result.failOnPartialEngine ?? options.failOnPartialEngine)
  );
  const findings = extractScanFindings(result.sarif);
  let attackDeltaMarkdown = '';
  if (result.attackDeltaSummary) {
    const d = result.attackDeltaSummary;
    const signedRisk = d.netRiskDelta > 0 ? `+${d.netRiskDelta}` : String(d.netRiskDelta);
    attackDeltaMarkdown = [
      '',
      '### Pre-Merge Attack-Path Delta',
      '',
      '| Metric | Value |',
      '| ------ | ----- |',
      `| Verdict | \`${sanitizeMarkdownCodeSpan(String(d.verdict).toUpperCase(), 32)}\` |`,
      `| New attack paths | ${d.newPathCount} |`,
      `| Shortened paths | ${d.shortenedPathCount} |`,
      `| Elevated paths | ${d.elevatedPathCount} |`,
      `| New toxic combinations | ${d.newToxicCombinationCount} |`,
      `| Newly reachable crown jewels | ${d.newlyReachableCrownJewelCount} |`,
      `| Net risk delta | ${signedRisk} |`,
    ].join('\n');
  }
  return formatPrMarkdownReport(
    {
      passed: Boolean(result.passed),
      failOn: result.failOn ?? 'none',
      failOnPartialEngine: Boolean(result.failOnPartialEngine ?? options.failOnPartialEngine),
      partialEngine: partial.partialEngine,
      partialEngineCount: partial.partialEngineCount,
      partialEngineBlocked: partial.partialEngineBlocked,
      totalFindings: result.totalFindings ?? findings.length,
      blockingFindings: result.blockingFindings ?? 0,
      counts: result.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      engineStatuses: result.engineStatuses ?? [],
      findings,
      sarifOutput: result.sarifOutput ?? null,
      diffScope: result.diffScope ?? null,
    },
    {
      includeFixHints: options.includeFixHints !== false,
      ...(typeof options.maxFindings === 'number'
        ? { maxInlineFindings: options.maxFindings }
        : {}),
      ...(attackDeltaMarkdown ? { attackDeltaMarkdown } : {}),
    }
  );
}

export function formatScanMarkdownSummary(result, options = {}) {
  const partial = evaluateScanPartialEngines(
    result.engineStatuses ?? [],
    Boolean(result.failOnPartialEngine ?? options.failOnPartialEngine)
  );
  const safeFailOn = sanitizeMarkdownCodeSpan(result.failOn ?? 'none', 32);
  const lines = [
    '## Panoptes Scan Summary',
    '',
    `- **Outcome:** ${result.passed ? 'Pass' : 'Fail'} (\`fail-on: ${safeFailOn}\`${result.failOnPartialEngine ? ', `fail-on-partial-engine: true`' : ''})`,
    `- **Findings:** ${result.totalFindings} total (${result.blockingFindings} blocking)`,
  ];

  if (result.diffScope) {
    const scope = result.diffScope;
    const modeLabel = scope.mode === 'staged' ? 'staged' : 'diff';
    const refPart = scope.ref ? ` against \`${sanitizeMarkdownCodeSpan(scope.ref, 120)}\`` : '';
    const filteredPart =
      scope.filteredOutFindings > 0 ? `, ${scope.filteredOutFindings} outside diff excluded` : '';
    lines.push(
      `- **Diff scope:** \`${modeLabel}\`${refPart} (${scope.changedFilesScanned} changed file(s) scanned${filteredPart})`
    );
  }
  if (result.baseRef) {
    const commitPart = result.resolvedBaseCommit
      ? ` (${sanitizeMarkdownCodeSpan(result.resolvedBaseCommit.slice(0, 12), 16)})`
      : '';
    lines.push(`- **Base ref:** \`${sanitizeMarkdownCodeSpan(result.baseRef, 120)}\`${commitPart}`);
  }
  if (result.sarifOutput) {
    lines.push(
      `- **SARIF 2.1.0 report:** \`${sanitizeMarkdownCodeSpan(result.sarifOutput, 200)}\``
    );
  }
  if (result.attackDeltaOutput) {
    lines.push(
      `- **Attack-Path Delta JSON:** \`${sanitizeMarkdownCodeSpan(result.attackDeltaOutput, 200)}\``
    );
  }

  if (partial.partialEngine) {
    const parts = [];
    if (partial.failedEngines.length > 0) {
      parts.push(
        `failed: ${partial.failedEngines.map((eng) => `\`${sanitizeMarkdownCodeSpan(eng, 40)}\``).join(', ')}`
      );
    }
    if (partial.notRunEngines.length > 0) {
      parts.push(
        `not_run: ${partial.notRunEngines.map((eng) => `\`${sanitizeMarkdownCodeSpan(eng, 40)}\``).join(', ')}`
      );
    }
    const enforcement = partial.partialEngineBlocked
      ? 'Scan blocked because `--fail-on-partial-engine` is enabled.'
      : 'Warning only (pass `--fail-on-partial-engine` to block on incomplete engine coverage).';
    lines.push(
      '',
      '> [!WARNING]',
      `> **Partial engine coverage:** ${partial.partialEngineCount} requested engine(s) did not complete cleanly (${parts.join('; ')}). ${enforcement}`
    );
  }

  const counts = result.counts ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  lines.push(
    '',
    '| Severity | Count |',
    '| -------- | ----- |',
    `| critical | ${counts.critical} |`,
    `| high | ${counts.high} |`,
    `| medium | ${counts.medium} |`,
    `| low | ${counts.low} |`,
    `| info | ${counts.info} |`
  );

  if (Array.isArray(result.engineStatuses) && result.engineStatuses.length > 0) {
    lines.push(
      '',
      '### Engine Coverage',
      '',
      '| Engine | Status | Findings | Duration | Detail |',
      '| ------ | ------ | -------- | -------- | ------ |'
    );
    for (const row of result.engineStatuses) {
      const detailText = row.error || row.note || '';
      const safeDetail = detailText ? sanitizeMarkdownText(detailText, 160) : '-';
      const durationLabel = typeof row.durationMs === 'number' ? `${row.durationMs}ms` : '-';
      lines.push(
        `| \`${sanitizeMarkdownCodeSpan(row.engine, 48)}\` | \`${sanitizeMarkdownCodeSpan(row.status, 24)}\` | ${row.findings} | ${durationLabel} | ${safeDetail} |`
      );
    }
  }

  const topFindings = extractScanTopFindings(result.sarif, options.maxFindings ?? 15);
  if (topFindings.length > 0) {
    lines.push(
      '',
      '### Top Findings',
      '',
      '| Severity | Engine | Rule | Location | Message |',
      '| -------- | ------ | ---- | -------- | ------- |'
    );
    for (const item of topFindings) {
      const safeSev = sanitizeMarkdownCodeSpan(item.severity.toUpperCase(), 16);
      const safeEngine = sanitizeMarkdownCodeSpan(item.engine, 40);
      const safeRule = sanitizeMarkdownCodeSpan(item.ruleId, 96);
      const safeLoc = sanitizeMarkdownCodeSpan(`${item.path}:${item.startLine}`, 120);
      const safeMsg = sanitizeMarkdownText(item.message, 140);
      lines.push(
        `| **${safeSev}** | \`${safeEngine}\` | \`${safeRule}\` | \`${safeLoc}\` | ${safeMsg} |`
      );
    }
    const total = result.totalFindings ?? topFindings.length;
    if (total > topFindings.length) {
      lines.push(
        '',
        `_Showing top ${topFindings.length} of ${total} finding(s). Use \`--format sarif\` or \`--sarif <file>\` for the complete list._`
      );
    }
  }

  if (result.attackDeltaSummary) {
    const d = result.attackDeltaSummary;
    const signedRisk = d.netRiskDelta > 0 ? `+${d.netRiskDelta}` : String(d.netRiskDelta);
    lines.push(
      '',
      '### Pre-Merge Attack-Path Delta',
      '',
      '| Metric | Value |',
      '| ------ | ----- |',
      `| Verdict | \`${sanitizeMarkdownCodeSpan(String(d.verdict).toUpperCase(), 32)}\` |`,
      `| New attack paths | ${d.newPathCount} |`,
      `| Shortened paths | ${d.shortenedPathCount} |`,
      `| Elevated paths | ${d.elevatedPathCount} |`,
      `| New toxic combinations | ${d.newToxicCombinationCount} |`,
      `| Newly reachable crown jewels | ${d.newlyReachableCrownJewelCount} |`,
      `| Net risk delta | ${signedRisk} |`
    );
  }

  return `${lines.join('\n')}\n`;
}

export function formatScanTableSummary(result) {
  const partial = evaluateScanPartialEngines(
    result.engineStatuses ?? [],
    Boolean(result.failOnPartialEngine)
  );
  const lines = [
    `Panoptes Scan (v${result.version})`,
    `Target:     ${result.rootDir}`,
    ...(result.diffScope
      ? [
          `Diff scope: ${result.diffScope.mode}${result.diffScope.ref ? ` (${result.diffScope.ref})` : ''} -- ${result.diffScope.changedFilesScanned} changed file(s) scanned${result.diffScope.filteredOutFindings > 0 ? `, ${result.diffScope.filteredOutFindings} outside diff excluded` : ''}${result.diffScope.fastPathEmptyDiff ? ' [empty-diff fast path]' : ''}`,
        ]
      : []),
    ...(result.baseRef
      ? [`Base ref:   ${result.baseRef} (${result.resolvedBaseCommit?.slice(0, 12) ?? ''})`]
      : []),
    `Result:     ${result.passed ? 'PASS' : 'FAIL'} (fail-on: ${result.failOn}${result.failOnPartialEngine ? ', fail-on-partial-engine: on' : ''})`,
    `Findings:   ${result.totalFindings} total, ${result.blockingFindings} blocking`,
  ];

  if (partial.partialEngine) {
    const label = partial.partialEngineBlocked ? 'BLOCKED' : 'WARNING';
    const parts = [];
    if (partial.failedEngines.length > 0) parts.push(`failed: ${partial.failedEngines.join(', ')}`);
    if (partial.notRunEngines.length > 0)
      parts.push(`not_run: ${partial.notRunEngines.join(', ')}`);
    lines.push(`Coverage:   ${label} partial engine coverage (${parts.join('; ')})`);
  }

  lines.push(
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
    '-------------+----------+----------+---------'
  );

  for (const row of result.engineStatuses) {
    lines.push(
      `${row.engine.padEnd(12)} | ${row.status.padEnd(8)} | ${String(row.findings).padEnd(8)} | ${row.durationMs}ms`
    );
    const detail = row.error || row.note;
    if (detail) {
      lines.push(`  Note: ${sanitizePlainLine(detail, 160)}`);
    }
  }

  const topFindings = extractScanTopFindings(result.sarif, 10);
  if (topFindings.length > 0) {
    lines.push('', 'Top Findings', '------------');
    for (const item of topFindings) {
      const loc = `${sanitizePlainLine(item.path, 100)}:${item.startLine}`;
      const msg = sanitizePlainLine(item.message, 110);
      lines.push(
        `[${item.severity.toUpperCase().padEnd(8)}] ${item.engine.padEnd(12)} ${sanitizePlainLine(item.ruleId, 48)} ${loc} -- ${msg}`
      );
    }
    if (result.totalFindings > topFindings.length) {
      lines.push(`... and ${result.totalFindings - topFindings.length} more finding(s)`);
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
  if (result.summaryMarkdownOutput) {
    lines.push(`Markdown summary written to: ${result.summaryMarkdownOutput}`);
  }

  return `${lines.join('\n')}\n`;
}

function buildUsageText(runnerUsage) {
  const extraOptions = [
    '  --diff <git-ref>             Scope findings to files changed vs <git-ref> (plus lockfiles/manifests when a lockfile changes)',
    '  --staged                     Scope findings to git staged files (git diff --cached)',
    '  --format <fmt>               Output format: table | json | markdown | pr-markdown | sarif (default: table)',
    '  --include-fix-hints          Include deterministic offline suggested fix hints in pr-markdown output (default: on)',
    '  --no-include-fix-hints       Omit suggested fix hints in pr-markdown output',
    '  --summary-markdown <file>    Write strictly sanitized Markdown summary table to file',
    '  --github-step-summary        Append Markdown summary to $GITHUB_STEP_SUMMARY when set',
    '  --fail-on-partial-engine     Fail (exit 1) when any requested engine fails or does not run',
  ].join('\n');
  const marker = '  --json                       Emit structured JSON summary to stdout';
  if (runnerUsage.includes(marker)) {
    return runnerUsage.replace(marker, `${marker}\n${extraOptions}`);
  }
  return `${runnerUsage}\n\nAdditional output & gate options:\n${extraOptions}`;
}

function severityFromSarifResultItem(item) {
  const props = item?.properties && typeof item.properties === 'object' ? item.properties : {};
  if (typeof props.severity === 'string') {
    const lower = props.severity.trim().toLowerCase();
    if (Object.hasOwn(SCAN_SEVERITY_RANK, lower)) return lower;
  }
  if (item?.level === 'error') return 'high';
  if (item?.level === 'warning') return 'medium';
  return 'low';
}

function buildEmptyDiffSarif(requestedEngines, diffInfo) {
  return {
    $schema: SARIF_SCHEMA_URI,
    version: SARIF_VERSION,
    runs: [
      {
        tool: {
          driver: {
            name: TOOL_NAME,
            version: CLI_VERSION,
            informationUri: TOOL_INFO_URI,
            rules: [],
          },
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              enginesRequested: [...requestedEngines],
              enginesExecuted: [],
              enginesNotRun: [],
              enginesSkipped: [...requestedEngines],
              baseRef: diffInfo.ref,
              diffMode: diffInfo.mode,
              diffRef: diffInfo.ref,
              changedFilesScanned: 0,
              fastPathEmptyDiff: true,
            },
          },
        ],
        results: [],
      },
    ],
  };
}

export async function runUnifiedScan(options) {
  const {
    failOnPartialEngine = false,
    diffRef = '',
    staged = false,
    execGit,
    ...coreOptions
  } = options ?? {};

  if (diffRef && staged) {
    throw new ScanWrapperUsageError(
      'Cannot combine --diff and --staged. Use either --diff <ref> or --staged.'
    );
  }

  const rootDir = resolve(coreOptions.dir || process.cwd());
  const requestedEngines =
    coreOptions.enginesExplicit &&
    Array.isArray(coreOptions.engines) &&
    coreOptions.engines.length > 0
      ? [...coreOptions.engines]
      : coreOptions.baseRef || coreOptions.attackDeltaOut
        ? [...DEFAULT_ALL_ENGINES]
        : [...DEFAULT_FULL_TREE_ENGINES];

  let gitDiff = null;
  if (staged || diffRef) {
    try {
      gitDiff = resolveGitChangedFiles(rootDir, {
        mode: staged ? 'staged' : 'diff',
        ref: diffRef,
        flagLabel: staged ? '--staged' : '--diff',
        ...(typeof execGit === 'function' ? { execGit } : {}),
      });
    } catch (error) {
      if (error && typeof error === 'object' && 'exitCode' in error && error.exitCode === 2) {
        throw new ScanWrapperUsageError(
          error instanceof Error ? error.message : 'Invalid diff options.'
        );
      }
      throw error;
    }
  }

  // Empty-diff fast path: return immediately without full-tree scanner walks.
  if (gitDiff && gitDiff.changedFilesScanned === 0) {
    const emptySarif = buildEmptyDiffSarif(requestedEngines, gitDiff);
    let sarifOutput = null;
    if (coreOptions.sarifOut) {
      const absSarif = resolve(coreOptions.sarifOut);
      mkdirSync(dirname(absSarif), { recursive: true });
      writeFileSync(absSarif, `${JSON.stringify(emptySarif, null, 2)}\n`, 'utf8');
      sarifOutput = absSarif;
    }
    const engineStatuses = requestedEngines.map((engine) => ({
      engine,
      status: 'skipped',
      findings: 0,
      durationMs: 0,
      note: 'No changed files in diff scope (fast path).',
    }));
    const diffScope = {
      mode: gitDiff.mode,
      ref: gitDiff.ref,
      baseCommit: gitDiff.baseCommit,
      changedFiles: [],
      changedFilesScanned: 0,
      hasLockfileChange: false,
      totalUnfilteredFindings: 0,
      filteredOutFindings: 0,
      fastPathEmptyDiff: true,
    };
    return {
      command: 'scan',
      version: CLI_VERSION,
      rootDir,
      baseRef: gitDiff.ref,
      resolvedBaseCommit: gitDiff.baseCommit,
      passed: true,
      exitCode: 0,
      failOn: coreOptions.failOn ?? 'none',
      failOnPartialEngine: Boolean(failOnPartialEngine),
      partialEngine: false,
      partialEngineCount: 0,
      failedEngines: [],
      notRunEngines: [],
      partialEngineBlocked: false,
      partialEngineReasons: [],
      totalFindings: 0,
      blockingFindings: 0,
      counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
      engineStatuses,
      sarifOutput,
      attackDeltaOutput: null,
      attackDeltaSummary: null,
      sarif: emptySarif,
      attackDeltaReport: null,
      summaryMarkdownOutput: null,
      diffScope,
      diffMode: gitDiff.mode,
      diffRef: gitDiff.ref,
      changedFiles: [],
      changedFilesScanned: 0,
      changed_files_scanned: 0,
      totalUnfilteredFindings: 0,
      filteredOutFindings: 0,
      fastPathEmptyDiff: true,
    };
  }

  const runner = await loadScanRunner();
  const effectiveCoreOptions = {
    ...coreOptions,
    ...(gitDiff ? { sarifOut: '' } : {}),
  };
  if (
    gitDiff &&
    gitDiff.mode === 'diff' &&
    !effectiveCoreOptions.baseRef &&
    requestedEngines.some((eng) => eng === 'intent-drift' || eng === 'attack-delta')
  ) {
    effectiveCoreOptions.baseRef = gitDiff.ref;
  }

  const baseResult = await runner.runUnifiedScan(effectiveCoreOptions);
  let sarif = baseResult.sarif;
  let counts = baseResult.counts;
  let totalFindings = baseResult.totalFindings;
  let blockingFindings = baseResult.blockingFindings;
  let engineStatuses = baseResult.engineStatuses;
  let sarifOutput = baseResult.sarifOutput;
  let diffScope = null;

  if (gitDiff) {
    const run = sarif?.runs?.[0];
    const allResults = Array.isArray(run?.results) ? run.results : [];
    const filtered = filterFindingsByChangedFiles(allResults, gitDiff.changedFiles, {
      hasLockfileChange: gitDiff.hasLockfileChange,
    });

    const filteredCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    const perEngineFiltered = new Map();
    const minRank =
      baseResult.failOn === 'none'
        ? Number.POSITIVE_INFINITY
        : (SCAN_SEVERITY_RANK[baseResult.failOn] ?? Number.POSITIVE_INFINITY);
    let filteredBlocking = 0;

    for (const item of filtered.findings) {
      const sev = severityFromSarifResultItem(item);
      filteredCounts[sev] = (filteredCounts[sev] ?? 0) + 1;
      if ((SCAN_SEVERITY_RANK[sev] ?? 0) >= minRank) {
        filteredBlocking += 1;
      }
      const eng =
        typeof item?.properties?.engine === 'string' && item.properties.engine.trim()
          ? item.properties.engine.trim()
          : '';
      if (eng) {
        perEngineFiltered.set(eng, (perEngineFiltered.get(eng) ?? 0) + 1);
      }
    }

    counts = filteredCounts;
    totalFindings = filtered.findings.length;
    blockingFindings = filteredBlocking;
    engineStatuses = baseResult.engineStatuses.map((row) =>
      row.status === 'executed' ? { ...row, findings: perEngineFiltered.get(row.engine) ?? 0 } : row
    );

    if (run) {
      const existingInv = run.invocations?.[0];
      sarif = {
        ...sarif,
        runs: [
          {
            ...run,
            invocations: existingInv
              ? [
                  {
                    ...existingInv,
                    properties: {
                      ...(existingInv.properties ?? {}),
                      diffMode: gitDiff.mode,
                      diffRef: gitDiff.ref,
                      changedFilesScanned: gitDiff.changedFilesScanned,
                      totalUnfilteredFindings: filtered.totalBeforeFilter,
                      filteredOutFindings: filtered.filteredOutCount,
                    },
                  },
                ]
              : run.invocations,
            results: filtered.findings,
          },
        ],
      };
    }

    if (coreOptions.sarifOut) {
      const absSarif = resolve(coreOptions.sarifOut);
      mkdirSync(dirname(absSarif), { recursive: true });
      writeFileSync(absSarif, `${JSON.stringify(sarif, null, 2)}\n`, 'utf8');
      sarifOutput = absSarif;
    }

    diffScope = {
      mode: gitDiff.mode,
      ref: gitDiff.ref,
      baseCommit: gitDiff.baseCommit,
      changedFiles: gitDiff.changedFiles,
      changedFilesScanned: gitDiff.changedFilesScanned,
      hasLockfileChange: gitDiff.hasLockfileChange,
      totalUnfilteredFindings: filtered.totalBeforeFilter,
      filteredOutFindings: filtered.filteredOutCount,
      fastPathEmptyDiff: false,
    };
  }

  const partial = evaluateScanPartialEngines(engineStatuses, Boolean(failOnPartialEngine));
  const passed = blockingFindings === 0 && !partial.partialEngineBlocked;
  return {
    ...baseResult,
    sarif,
    counts,
    totalFindings,
    blockingFindings,
    engineStatuses,
    sarifOutput,
    failOnPartialEngine: Boolean(failOnPartialEngine),
    partialEngine: partial.partialEngine,
    partialEngineCount: partial.partialEngineCount,
    failedEngines: partial.failedEngines,
    notRunEngines: partial.notRunEngines,
    partialEngineBlocked: partial.partialEngineBlocked,
    partialEngineReasons: partial.partialEngineReasons,
    passed,
    exitCode: passed ? 0 : 1,
    summaryMarkdownOutput: null,
    diffScope,
    ...(diffScope
      ? {
          diffMode: diffScope.mode,
          diffRef: diffScope.ref,
          changedFiles: diffScope.changedFiles,
          changedFilesScanned: diffScope.changedFilesScanned,
          changed_files_scanned: diffScope.changedFilesScanned,
          totalUnfilteredFindings: diffScope.totalUnfilteredFindings,
          filteredOutFindings: diffScope.filteredOutFindings,
          fastPathEmptyDiff: false,
        }
      : {}),
  };
}

export async function runScanCli(argv = process.argv.slice(2), io = {}) {
  const stdout = io.stdout ?? process.stdout;
  const stderr = io.stderr ?? process.stderr;
  const env = io.env ?? process.env;

  try {
    const wrapper = parseScanWrapperArgs(argv);
    const runner = await loadScanRunner();

    if (wrapper.help) {
      stdout.write(`${buildUsageText(runner.usageText())}\n`);
      return 0;
    }
    if (wrapper.version) {
      stdout.write(`panoptes-scan ${runner.PANOPTES_SCAN_VERSION}\n`);
      return 0;
    }

    const coreOptions = runner.parseScanArgs(wrapper.coreArgv);
    if (coreOptions.help) {
      stdout.write(`${buildUsageText(runner.usageText())}\n`);
      return 0;
    }
    if (coreOptions.version) {
      stdout.write(`panoptes-scan ${runner.PANOPTES_SCAN_VERSION}\n`);
      return 0;
    }

    const result = await runUnifiedScan({
      dir: coreOptions.dir,
      engines: coreOptions.engines,
      enginesExplicit: coreOptions.enginesExplicit,
      baseRef: coreOptions.baseRef,
      sarifOut: coreOptions.sarifOut,
      attackDeltaOut: coreOptions.attackDeltaOut,
      perEngineDir: coreOptions.perEngineDir,
      failOn: coreOptions.failOn,
      failOnPartialEngine: wrapper.failOnPartialEngine,
      diffRef: wrapper.diffRef,
      staged: wrapper.staged,
    });

    const isPrMarkdown = wrapper.format === 'pr-markdown';
    const needsMarkdown =
      isPrMarkdown ||
      wrapper.format === 'markdown' ||
      Boolean(wrapper.summaryMarkdown) ||
      Boolean(wrapper.githubStepSummary && env.GITHUB_STEP_SUMMARY);
    const markdownSummary = needsMarkdown
      ? isPrMarkdown
        ? formatScanPrMarkdown(result, { includeFixHints: wrapper.includeFixHints })
        : formatScanMarkdownSummary(result)
      : '';

    if (wrapper.summaryMarkdown) {
      const absMd = resolve(wrapper.summaryMarkdown);
      mkdirSync(dirname(absMd), { recursive: true });
      writeFileSync(absMd, markdownSummary, 'utf8');
      result.summaryMarkdownOutput = absMd;
    }

    if (wrapper.githubStepSummary && env.GITHUB_STEP_SUMMARY) {
      appendFileSync(env.GITHUB_STEP_SUMMARY, markdownSummary, 'utf8');
    }

    if (wrapper.format === 'sarif') {
      stdout.write(`${JSON.stringify(result.sarif, null, 2)}\n`);
    } else if (wrapper.format === 'markdown' || wrapper.format === 'pr-markdown') {
      stdout.write(markdownSummary);
    } else if (wrapper.format === 'json') {
      const jsonSummary = {
        command: result.command,
        version: result.version,
        format: 'json',
        rootDir: result.rootDir,
        baseRef: result.baseRef,
        resolvedBaseCommit: result.resolvedBaseCommit,
        ...(result.diffScope
          ? {
              diffMode: result.diffScope.mode,
              diffRef: result.diffScope.ref,
              changedFilesScanned: result.diffScope.changedFilesScanned,
              changed_files_scanned: result.diffScope.changedFilesScanned,
              changedFiles: result.diffScope.changedFiles,
              hasLockfileChange: result.diffScope.hasLockfileChange,
              totalUnfilteredFindings: result.diffScope.totalUnfilteredFindings,
              filteredOutFindings: result.diffScope.filteredOutFindings,
              fastPathEmptyDiff: result.diffScope.fastPathEmptyDiff,
            }
          : {}),
        passed: result.passed,
        exitCode: result.exitCode,
        failOn: result.failOn,
        failOnPartialEngine: result.failOnPartialEngine,
        partialEngine: result.partialEngine,
        partialEngineCount: result.partialEngineCount,
        failedEngines: result.failedEngines,
        notRunEngines: result.notRunEngines,
        partialEngineBlocked: result.partialEngineBlocked,
        partialEngineReasons: result.partialEngineReasons,
        totalFindings: result.totalFindings,
        blockingFindings: result.blockingFindings,
        counts: result.counts,
        engineStatuses: result.engineStatuses,
        sarifOutput: result.sarifOutput,
        attackDeltaOutput: result.attackDeltaOutput,
        summaryMarkdownOutput: result.summaryMarkdownOutput,
        attackDeltaSummary: result.attackDeltaSummary,
      };
      stdout.write(`${JSON.stringify(jsonSummary, null, 2)}\n`);
    } else {
      stdout.write(formatScanTableSummary(result));
    }

    return result.exitCode;
  } catch (error) {
    if (error && typeof error === 'object' && 'exitCode' in error && error.exitCode === 2) {
      const msg =
        error instanceof Error ? sanitizePlainLine(error.message, 240) : 'Invalid arguments.';
      stderr.write(`panoptes scan: ${msg}\n`);
      return 2;
    }
    const msg =
      error instanceof Error ? sanitizePlainLine(error.message, 240) : 'Unexpected scan failure.';
    stderr.write(`panoptes scan: ${msg}\n`);
    return 1;
  }
}

if (isCommand(import.meta)) {
  process.exitCode = await runScanCli(process.argv.slice(2));
}
