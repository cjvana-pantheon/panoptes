// Zizmor v1.33.1 (MIT) adapter: offline GitHub Actions static security analysis
// (`zizmor --format json --offline --no-progress --no-config`) producing normalized findings.

import { access } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { runEngineCapture } from '../code/engine.js';
import {
  type NormalizedThirdPartyFinding,
  type ThirdPartyRunResult,
  boundText,
  normalizeSeverity,
  normalizeTreePath,
  sanitizeRuleSuffix,
} from './types.js';

export const ZIZMOR_VERSION = '1.33.1';
export const ZIZMOR_TIMEOUT_MS = 5 * 60_000;
export const ZIZMOR_MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
export const ZIZMOR_MAX_FINDINGS = 2_000;

export function zizmorArgs(options: { workflowsDir: string }): string[] {
  return ['--format', 'json', '--offline', '--no-progress', '--no-config', options.workflowsDir];
}

const zizmorLocationSchema = z.object({
  symbolic: z
    .object({
      key: z
        .object({
          Local: z
            .object({
              given_path: z.string().optional(),
              verbatim_path: z.string().optional(),
            })
            .optional(),
        })
        .optional(),
      kind: z.string().optional(),
      annotation: z.string().optional(),
      location: z
        .object({
          start_point: z.object({ row: z.number().int().min(0) }).optional(),
          end_point: z.object({ row: z.number().int().min(0) }).optional(),
        })
        .optional(),
    })
    .optional(),
  concrete: z
    .object({
      location: z
        .object({
          start_point: z.object({ row: z.number().int().min(0) }).optional(),
          end_point: z.object({ row: z.number().int().min(0) }).optional(),
        })
        .optional(),
    })
    .optional(),
});

const zizmorFindingSchema = z.object({
  ident: z.string().min(1),
  desc: z.string().optional(),
  url: z.string().optional(),
  determinations: z
    .object({
      confidence: z.string().optional(),
      severity: z.string().optional(),
      persona: z.string().optional(),
    })
    .optional(),
  locations: z.array(zizmorLocationSchema).optional(),
});

export interface ParsedZizmorReport {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  truncated: boolean;
}

export function parseZizmorReport(
  report: unknown,
  rootDir?: string,
  maxFindings = ZIZMOR_MAX_FINDINGS
): ParsedZizmorReport {
  if (!Array.isArray(report)) {
    throw new Error('the zizmor report is not a list');
  }
  const findings: NormalizedThirdPartyFinding[] = [];
  const occurrences = new Map<string, number>();
  let malformed = 0;
  let truncated = false;

  for (const raw of report) {
    const parsed = zizmorFindingSchema.safeParse(raw);
    if (!parsed.success) {
      malformed += 1;
      continue;
    }
    const suffix = sanitizeRuleSuffix(parsed.data.ident);
    const primary =
      parsed.data.locations?.find((loc) => loc.symbolic?.kind === 'Primary') ??
      parsed.data.locations?.[0];
    const givenPath =
      primary?.symbolic?.key?.Local?.verbatim_path ?? primary?.symbolic?.key?.Local?.given_path;
    const relative = givenPath === undefined ? undefined : normalizeTreePath(givenPath, rootDir);
    if (suffix === undefined || relative === undefined) {
      malformed += 1;
      continue;
    }
    if (findings.length >= maxFindings) {
      truncated = true;
      continue;
    }
    // Zizmor point rows are 0-based in tree-sitter spans; convert to 1-based line numbers.
    const rowStart =
      primary?.symbolic?.location?.start_point?.row ??
      primary?.concrete?.location?.start_point?.row ??
      0;
    const rowEnd =
      primary?.symbolic?.location?.end_point?.row ??
      primary?.concrete?.location?.end_point?.row ??
      rowStart;
    const startLine = rowStart + 1;
    const endLine = Math.max(startLine, rowEnd + 1);
    const annotation = primary?.symbolic?.annotation?.trim() ?? null;
    const occKey = `${suffix}\0${relative}\0${annotation ?? startLine}`;
    const occ = occurrences.get(occKey) ?? 0;
    occurrences.set(occKey, occ + 1);
    const desc = parsed.data.desc ?? `Zizmor audit ${suffix} triggered.`;

    findings.push({
      source: 'zizmor',
      findingSource: 'scanner',
      namespace: 'zizmor',
      ruleId: `zizmor:${suffix}`,
      severity: normalizeSeverity(parsed.data.determinations?.severity),
      title: boundText(`${desc} (${relative})`, 500),
      anchor: boundText(`${relative}#${suffix}#${annotation ?? startLine}#${occ}`, 2_000),
      path: relative,
      startLine,
      endLine,
      description: boundText(annotation === null ? desc : `${desc} Detail: ${annotation}`, 10_000),
      remediation: boundText(
        parsed.data.url === undefined
          ? `Harden ${relative} to resolve the Zizmor ${suffix} security finding.`
          : `Harden ${relative} per Zizmor guidance (${parsed.data.url}).`,
        10_000
      ),
      location: { path: boundText(relative, 1_000), start_line: startLine, end_line: endLine },
      evidence: {
        engine: 'zizmor',
        engine_version: ZIZMOR_VERSION,
        audit: suffix,
        confidence: parsed.data.determinations?.confidence ?? null,
        url: parsed.data.url === undefined ? null : boundText(parsed.data.url, 500),
        path: boundText(relative, 1_000),
        start_line: startLine,
        end_line: endLine,
      },
    });
  }

  return { findings, malformed, truncated };
}

export interface ZizmorRunOptions {
  command?: string;
  treeDir: string;
  home: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  signal: AbortSignal;
}

export async function runZizmor(options: ZizmorRunOptions): Promise<ThirdPartyRunResult> {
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
  try {
    await access(workflowsDir);
  } catch {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs: 0 };
  }
  const start = performance.now();
  const exit = await runEngineCapture({
    command: options.command,
    args: zizmorArgs({ workflowsDir }),
    cwd: options.treeDir,
    home: options.home,
    timeoutMs: options.timeoutMs ?? ZIZMOR_TIMEOUT_MS,
    maxOutputBytes: options.maxOutputBytes ?? ZIZMOR_MAX_OUTPUT_BYTES,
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
  // Zizmor returns 0 (clean) or 10..14 (findings by highest severity).
  if (exit.kind !== 'exited' || (exit.code !== 0 && (exit.code < 10 || exit.code > 14))) {
    return {
      outcome: 'failed',
      reason: exit.kind === 'exited' ? `exit_${exit.code}` : exit.kind,
      findings: [],
      malformed: 0,
      durationMs,
    };
  }
  const trimmed = exit.stdout.trim();
  if (trimmed === '') {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs };
  }
  try {
    const raw: unknown = JSON.parse(trimmed);
    const parsed = parseZizmorReport(raw, options.treeDir);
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
