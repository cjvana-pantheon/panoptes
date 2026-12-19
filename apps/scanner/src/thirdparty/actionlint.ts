// Actionlint v1.7.12 (MIT) adapter: static GitHub Actions workflow linter and expression checker
// (`actionlint -format '{{json .}}' -no-color -shellcheck= -pyflakes=`), strictly offline.

import { readdir } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { runEngineCapture } from '../code/engine.js';
import {
  type NormalizedThirdPartyFinding,
  type ThirdPartyRunResult,
  boundText,
  normalizeTreePath,
  sanitizeRuleSuffix,
} from './types.js';

export const ACTIONLINT_VERSION = '1.7.12';
export const ACTIONLINT_TIMEOUT_MS = 5 * 60_000;
export const ACTIONLINT_MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
export const ACTIONLINT_MAX_FINDINGS = 2_000;

export function actionlintArgs(options: { workflowFiles: readonly string[] }): string[] {
  return [
    '-format',
    '{{json .}}',
    '-no-color',
    '-shellcheck=',
    '-pyflakes=',
    ...options.workflowFiles,
  ];
}

const actionlintEntrySchema = z.object({
  message: z.string().min(1),
  filepath: z.string().min(1),
  line: z.number().int().min(1),
  column: z.number().int().min(0).optional(),
  kind: z.string().min(1),
  snippet: z.string().optional(),
});

const MEDIUM_KINDS: ReadonlySet<string> = new Set([
  'credentials',
  'expression',
  'permissions',
  'syntax-check',
  'events',
]);

export interface ParsedActionlintReport {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  truncated: boolean;
}

export function parseActionlintReport(
  report: unknown,
  rootDir?: string,
  maxFindings = ACTIONLINT_MAX_FINDINGS
): ParsedActionlintReport {
  if (!Array.isArray(report)) {
    throw new Error('the actionlint report is not a list');
  }
  const findings: NormalizedThirdPartyFinding[] = [];
  const occurrences = new Map<string, number>();
  let malformed = 0;
  let truncated = false;

  for (const raw of report) {
    const parsed = actionlintEntrySchema.safeParse(raw);
    if (!parsed.success) {
      malformed += 1;
      continue;
    }
    const suffix = sanitizeRuleSuffix(parsed.data.kind);
    const relative = normalizeTreePath(parsed.data.filepath, rootDir);
    if (suffix === undefined || relative === undefined) {
      malformed += 1;
      continue;
    }
    if (findings.length >= maxFindings) {
      truncated = true;
      continue;
    }
    const occKey = `${suffix}\0${relative}\0${parsed.data.message}`;
    const occ = occurrences.get(occKey) ?? 0;
    occurrences.set(occKey, occ + 1);
    const severity = MEDIUM_KINDS.has(parsed.data.kind) ? 'medium' : 'low';
    findings.push({
      source: 'actionlint',
      findingSource: 'scanner',
      namespace: 'actionlint',
      ruleId: `actionlint:${suffix}`,
      severity,
      title: boundText(`Actionlint ${suffix} issue in ${relative}`, 500),
      anchor: boundText(`${relative}#${suffix}#${parsed.data.line}#${occ}`, 2_000),
      path: relative,
      startLine: parsed.data.line,
      endLine: parsed.data.line,
      description: boundText(parsed.data.message, 10_000),
      remediation: boundText(
        `Fix the workflow syntax or expression issue (${suffix}) in ${relative} at line ${parsed.data.line}.`,
        10_000
      ),
      location: {
        path: boundText(relative, 1_000),
        start_line: parsed.data.line,
        end_line: parsed.data.line,
        ...(parsed.data.column === undefined ? {} : { column: parsed.data.column }),
      },
      evidence: {
        engine: 'actionlint',
        engine_version: ACTIONLINT_VERSION,
        kind: suffix,
        path: boundText(relative, 1_000),
        line: parsed.data.line,
        column: parsed.data.column ?? null,
      },
    });
  }

  return { findings, malformed, truncated };
}

export interface ActionlintRunOptions {
  command?: string;
  treeDir: string;
  home: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  signal: AbortSignal;
}

export async function runActionlint(options: ActionlintRunOptions): Promise<ThirdPartyRunResult> {
  if (options.command === undefined) {
    return {
      outcome: 'not_run',
      reason: 'not_configured',
      findings: [],
      malformed: 0,
      durationMs: 0,
    };
  }
  const workflowsDir = path.join(options.treeDir, '.github', 'workflows');
  let workflowFiles: string[];
  try {
    workflowFiles = (await readdir(workflowsDir, { withFileTypes: true }))
      .filter((entry) => entry.isFile() && /\.ya?ml$/i.test(entry.name))
      .map((entry) => path.posix.join('.github/workflows', entry.name))
      .sort();
  } catch {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs: 0 };
  }
  if (workflowFiles.length === 0) {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs: 0 };
  }
  const start = performance.now();
  const exit = await runEngineCapture({
    command: options.command,
    args: actionlintArgs({ workflowFiles }),
    cwd: options.treeDir,
    home: options.home,
    timeoutMs: options.timeoutMs ?? ACTIONLINT_TIMEOUT_MS,
    maxOutputBytes: options.maxOutputBytes ?? ACTIONLINT_MAX_OUTPUT_BYTES,
    signal: options.signal,
  });
  const durationMs = Math.round(performance.now() - start);
  if (exit.kind === 'missing') {
    return { outcome: 'not_run', reason: 'binary_missing', findings: [], malformed: 0, durationMs };
  }
  if (exit.kind === 'timed_out') {
    return { outcome: 'timed_out', reason: 'timeout', findings: [], malformed: 0, durationMs };
  }
  if (exit.kind === 'oversize') {
    return {
      outcome: 'oversize',
      reason: 'output_too_large',
      findings: [],
      malformed: 0,
      durationMs,
    };
  }
  if (exit.kind !== 'exited' || (exit.code !== 0 && exit.code !== 1)) {
    return {
      outcome: 'failed',
      reason: exit.kind === 'exited' ? `exit_${exit.code}` : exit.kind,
      findings: [],
      malformed: 0,
      durationMs,
    };
  }
  const trimmed = exit.stdout.trim();
  if (trimmed === '' || trimmed === 'null') {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs };
  }
  try {
    const raw: unknown = JSON.parse(trimmed);
    const parsed = parseActionlintReport(raw, options.treeDir);
    return {
      outcome: parsed.malformed > 0 || parsed.truncated ? 'partial' : 'ok',
      findings: parsed.findings,
      malformed: parsed.malformed,
      durationMs,
    };
  } catch {
    return {
      outcome: 'failed',
      reason: 'unreadable_report',
      findings: [],
      malformed: 0,
      durationMs,
    };
  }
}
