// Kingfisher v2.23.0 (Apache-2.0) adapter: strictly offline secret detection (`--no-validate` by
// default) with immediate redaction via Panoptes secret redaction before any finding leaves the
// parser. Plaintext matched secrets are never returned, logged, or persisted.

import { rm } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { readReport, runEngine } from '../code/engine.js';
import { redactedPrefix } from '../code/gitleaks.js';
import {
  DEFAULT_PUBLIC_VALUES,
  type PublicKind,
  type PublicValue,
  judgeSecret,
  publicDigests,
  secretFormat,
  valueDigest,
} from '../code/secrets.js';
import {
  type NormalizedThirdPartyFinding,
  type ThirdPartyRunResult,
  boundText,
  normalizeTreePath,
  sanitizeRuleSuffix,
} from './types.js';

export const KINGFISHER_VERSION = '2.23.0';
export const KINGFISHER_TIMEOUT_MS = 10 * 60_000;
export const KINGFISHER_MAX_REPORT_BYTES = 16 * 1024 * 1024;
export const KINGFISHER_MAX_FINDINGS = 5_000;

export function kingfisherArgs(options: { targetDir: string; reportPath: string }): string[] {
  return [
    'scan',
    options.targetDir,
    '--no-validate',
    '--format',
    'json',
    '--output',
    options.reportPath,
    '--no-update-check',
    '--quiet',
  ];
}

const entropyField = z.union([z.number(), z.string()]).optional();

function parseEntropy(raw: number | string | undefined): number | null {
  if (raw === undefined) return null;
  const num = typeof raw === 'number' ? raw : Number(raw);
  return Number.isFinite(num) ? Math.round(num * 100) / 100 : null;
}

const kingfisherMatchSchema = z.object({
  rule: z
    .object({
      id: z.string().min(1),
      name: z.string().optional(),
      confidence: z.string().optional(),
    })
    .optional(),
  rule_id: z.string().optional(),
  rule_name: z.string().optional(),
  finding: z
    .object({
      snippet: z.string().optional(),
      secret: z.string().optional(),
      entropy: entropyField,
      path: z.string().optional(),
      line: z.number().int().min(0).optional(),
      end_line: z.number().int().min(0).optional(),
    })
    .optional(),
  path: z.string().optional(),
  file: z.string().optional(),
  line: z.number().int().min(0).optional(),
  start_line: z.number().int().min(0).optional(),
  end_line: z.number().int().min(0).optional(),
  secret: z.string().optional(),
  match: z.string().optional(),
  entropy: entropyField,
});

export interface ParsedKingfisherReport {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  skippedPublic: number;
  truncated: boolean;
}

function extractEntries(report: unknown): unknown[] {
  if (Array.isArray(report)) return report;
  if (typeof report === 'object' && report !== null) {
    const obj = report as Record<string, unknown>;
    if (Array.isArray(obj.findings)) return obj.findings;
    if (Array.isArray(obj.results)) return obj.results;
    if (Array.isArray(obj.matches)) return obj.matches;
  }
  throw new Error('the kingfisher report does not have the expected shape');
}

export function parseKingfisherReport(
  report: unknown,
  rootDir: string,
  publicValues: ReadonlyMap<string, PublicKind> = publicDigests(DEFAULT_PUBLIC_VALUES),
  maxFindings = KINGFISHER_MAX_FINDINGS
): ParsedKingfisherReport {
  const entries = extractEntries(report);
  const findings: NormalizedThirdPartyFinding[] = [];
  const occurrences = new Map<string, number>();
  let malformed = 0;
  let skippedPublic = 0;
  let truncated = false;

  for (const raw of entries) {
    const parsed = kingfisherMatchSchema.safeParse(raw);
    if (!parsed.success) {
      malformed += 1;
      continue;
    }
    const data = parsed.data;
    const rawRule = data.rule?.id ?? data.rule_id;
    const rawPath = data.finding?.path ?? data.path ?? data.file;
    const rawSecret = data.finding?.secret ?? data.finding?.snippet ?? data.secret ?? data.match;
    if (
      rawRule === undefined ||
      rawPath === undefined ||
      rawSecret === undefined ||
      rawSecret === ''
    ) {
      malformed += 1;
      continue;
    }
    const suffix = sanitizeRuleSuffix(rawRule);
    const relative = normalizeTreePath(rawPath, rootDir);
    if (suffix === undefined || relative === undefined) {
      malformed += 1;
      continue;
    }

    const digest = valueDigest(rawSecret);
    const prefix = redactedPrefix(rawSecret);
    const length = [...rawSecret].length;
    const format = secretFormat(rawSecret);
    const publicKind = publicValues.size === 0 ? null : (publicValues.get(digest) ?? null);
    const judged = judgeSecret({
      rule: suffix,
      path: relative,
      format,
      publicKind,
    });
    if (judged.action === 'skip') {
      skippedPublic += 1;
      continue;
    }
    if (findings.length >= maxFindings) {
      truncated = true;
      continue;
    }

    const startLine = Math.max(1, data.finding?.line ?? data.start_line ?? data.line ?? 1);
    const endLine = Math.max(startLine, data.finding?.end_line ?? data.end_line ?? startLine);
    const entropy = parseEntropy(data.finding?.entropy ?? data.entropy);
    const redacted = `${prefix}#${length}`;
    const occKey = `${suffix}\0${relative}\0${digest.slice(0, 16)}`;
    const occ = occurrences.get(occKey) ?? 0;
    occurrences.set(occKey, occ + 1);
    const ruleLabel = data.rule?.name ?? data.rule_name ?? suffix;

    findings.push({
      source: 'kingfisher',
      findingSource: 'scanner',
      namespace: 'kingfisher',
      ruleId: `kingfisher:${suffix}`,
      severity: judged.severity,
      title: boundText(`Kingfisher detected a ${suffix} secret in ${relative}`, 500),
      anchor: boundText(`${relative}#${redacted}#${digest.slice(0, 12)}#${occ}`, 2_000),
      path: relative,
      startLine,
      endLine,
      description: boundText(
        `Kingfisher rule ${ruleLabel} matched a secret candidate (redacted prefix "${prefix}", length ${length}, sha256 ${digest.slice(0, 12)}). ${judged.reason}`,
        10_000
      ),
      remediation:
        'Revoke and rotate the credential where it was issued, remove it from source control, ' +
        'and load it from a secret store or mounted secret file.',
      location: { path: boundText(relative, 1_000), start_line: startLine, end_line: endLine },
      evidence: {
        engine: 'kingfisher',
        engine_version: KINGFISHER_VERSION,
        rule: suffix,
        path: boundText(relative, 1_000),
        start_line: startLine,
        end_line: endLine,
        secret_prefix: boundText(prefix, 16),
        secret_length: length,
        secret_sha256: digest,
        entropy,
        secret_format: format,
        validated_live: false,
      },
    });
  }

  return { findings, malformed, skippedPublic, truncated };
}

export interface KingfisherRunOptions {
  command?: string;
  treeDir: string;
  home: string;
  outDir: string;
  publicValues?: readonly PublicValue[];
  timeoutMs?: number;
  maxReportBytes?: number;
  signal: AbortSignal;
}

export async function runKingfisher(options: KingfisherRunOptions): Promise<ThirdPartyRunResult> {
  if (options.command === undefined) {
    return {
      outcome: 'not_run',
      reason: 'not_configured',
      findings: [],
      malformed: 0,
      durationMs: 0,
    };
  }
  const reportPath = path.join(options.outDir, 'kingfisher.json');
  const start = performance.now();
  try {
    const exit = await runEngine({
      command: options.command,
      args: kingfisherArgs({ targetDir: options.treeDir, reportPath }),
      cwd: options.home,
      home: options.home,
      timeoutMs: options.timeoutMs ?? KINGFISHER_TIMEOUT_MS,
      signal: options.signal,
    });
    const durationMs = Math.round(performance.now() - start);
    if (exit.kind === 'missing') {
      return {
        outcome: 'not_run',
        reason: 'binary_missing',
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
    if (exit.kind === 'timed_out') {
      return { outcome: 'timed_out', reason: 'timeout', findings: [], malformed: 0, durationMs };
    }
    // Kingfisher exits 0 (no findings), 200 (unvalidated findings), or 205 (validated findings).
    if (exit.kind !== 'exited' || ![0, 1, 200, 205].includes(exit.code)) {
      return {
        outcome: 'failed',
        reason: exit.kind === 'exited' ? `exit_${exit.code}` : exit.kind,
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
    try {
      const raw = await readReport(
        reportPath,
        options.maxReportBytes ?? KINGFISHER_MAX_REPORT_BYTES
      );
      const parsed = parseKingfisherReport(
        raw,
        options.treeDir,
        publicDigests(options.publicValues ?? DEFAULT_PUBLIC_VALUES)
      );
      return {
        outcome: parsed.malformed > 0 || parsed.truncated ? 'partial' : 'ok',
        findings: parsed.findings,
        malformed: parsed.malformed,
        durationMs,
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'unreadable report';
      const oversize = msg.includes('size limit');
      return {
        outcome: oversize ? 'oversize' : 'failed',
        reason: oversize ? 'report_too_large' : 'unreadable_report',
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
  } finally {
    // Always delete the raw report containing plaintext matches immediately.
    await rm(reportPath, { force: true });
  }
}
