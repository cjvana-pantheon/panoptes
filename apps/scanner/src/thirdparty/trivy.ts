// Trivy v0.77.0 (Apache-2.0) adapter: filesystem CVE + IaC misconfiguration (`trivy fs`) and
// container image (`trivy image`) JSON parser and bounded subprocess runner.

import { rm } from 'node:fs/promises';
import path from 'node:path';
import { z } from 'zod';
import { readReport, runEngine } from '../code/engine.js';
import {
  type NormalizedThirdPartyFinding,
  type ThirdPartyRunResult,
  boundText,
  normalizeSeverity,
  normalizeTreePath,
  sanitizeRuleSuffix,
} from './types.js';

export const TRIVY_VERSION = '0.77.0';
export const TRIVY_TIMEOUT_MS = 10 * 60_000;
export const TRIVY_MAX_REPORT_BYTES = 16 * 1024 * 1024;
export const TRIVY_MAX_FINDINGS = 5_000;

export function trivyFsArgs(options: {
  targetDir: string;
  reportPath: string;
  cacheDir: string;
  dbUpdate?: boolean;
}): string[] {
  const args = [
    'fs',
    '--scanners',
    'vuln,misconfig',
    '--format',
    'json',
    '--output',
    options.reportPath,
    '--quiet',
    '--cache-dir',
    options.cacheDir,
    '--skip-check-update',
  ];
  if (options.dbUpdate !== true) {
    args.push('--skip-db-update', '--offline-scan');
  }
  args.push(options.targetDir);
  return args;
}

export function trivyImageArgs(options: {
  imageRef: string;
  reportPath: string;
  cacheDir: string;
  dbUpdate?: boolean;
}): string[] {
  const args = [
    'image',
    '--scanners',
    'vuln,misconfig',
    '--format',
    'json',
    '--output',
    options.reportPath,
    '--quiet',
    '--cache-dir',
    options.cacheDir,
    '--skip-check-update',
  ];
  if (options.dbUpdate !== true) {
    args.push('--skip-db-update');
  }
  args.push(options.imageRef);
  return args;
}

const trivyVulnSchema = z.object({
  VulnerabilityID: z.string().min(1),
  PkgName: z.string().min(1),
  InstalledVersion: z.string().optional(),
  FixedVersion: z.string().optional(),
  Title: z.string().optional(),
  Description: z.string().optional(),
  Severity: z.string().optional(),
  PrimaryURL: z.string().optional(),
});

const trivyMisconfigSchema = z.object({
  ID: z.string().min(1),
  AVDID: z.string().optional(),
  Title: z.string().optional(),
  Description: z.string().optional(),
  Message: z.string().optional(),
  Resolution: z.string().optional(),
  Severity: z.string().optional(),
  Status: z.string().optional(),
  PrimaryURL: z.string().optional(),
  CauseMetadata: z
    .object({
      StartLine: z.number().int().min(0).optional(),
      EndLine: z.number().int().min(0).optional(),
      Resource: z.string().optional(),
    })
    .optional(),
});

const trivyResultSchema = z.object({
  Target: z.string().min(1),
  Class: z.string().optional(),
  Type: z.string().optional(),
  Vulnerabilities: z.array(z.unknown()).nullable().optional(),
  Misconfigurations: z.array(z.unknown()).nullable().optional(),
});

const trivyReportSchema = z.object({
  SchemaVersion: z.number().optional(),
  ArtifactName: z.string().optional(),
  ArtifactType: z.string().optional(),
  Results: z.array(z.unknown()).nullable().optional(),
});

export interface ParsedTrivyReport {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  vulnCount: number;
  misconfigCount: number;
  truncated: boolean;
}

export function parseTrivyReport(
  report: unknown,
  options: { mode?: 'fs' | 'image'; rootDir?: string; maxFindings?: number } = {}
): ParsedTrivyReport {
  const parsed = trivyReportSchema.safeParse(report);
  if (!parsed.success) {
    throw new Error('the trivy report does not have the expected shape');
  }
  const mode = options.mode ?? 'fs';
  const maxFindings = options.maxFindings ?? TRIVY_MAX_FINDINGS;
  const findings: NormalizedThirdPartyFinding[] = [];
  let malformed = 0;
  let vulnCount = 0;
  let misconfigCount = 0;
  let truncated = false;

  for (const rawResult of parsed.data.Results ?? []) {
    const res = trivyResultSchema.safeParse(rawResult);
    if (!res.success) {
      malformed += 1;
      continue;
    }
    const targetPath =
      mode === 'image'
        ? boundText(res.data.Target, 400)
        : normalizeTreePath(res.data.Target, options.rootDir);
    if (targetPath === undefined || targetPath === '') {
      malformed += 1;
      continue;
    }

    for (const rawVuln of res.data.Vulnerabilities ?? []) {
      const vuln = trivyVulnSchema.safeParse(rawVuln);
      if (!vuln.success) {
        malformed += 1;
        continue;
      }
      const suffix = sanitizeRuleSuffix(vuln.data.VulnerabilityID);
      if (suffix === undefined) {
        malformed += 1;
        continue;
      }
      vulnCount += 1;
      if (findings.length >= maxFindings) {
        truncated = true;
        continue;
      }
      const installed = vuln.data.InstalledVersion ?? 'unknown';
      const fixed = vuln.data.FixedVersion ?? null;
      const pkg = boundText(vuln.data.PkgName, 200);
      findings.push({
        source: 'trivy',
        findingSource: 'scanner',
        namespace: 'trivy_vuln',
        ruleId: `trivy_vuln:${suffix}`,
        severity: normalizeSeverity(vuln.data.Severity),
        title: boundText(
          `${vuln.data.VulnerabilityID} in ${pkg}@${installed} (${targetPath})`,
          500
        ),
        anchor: boundText(`${targetPath}#${pkg}@${installed}#${suffix}`, 2_000),
        path: targetPath,
        startLine: 1,
        endLine: 1,
        description: boundText(
          vuln.data.Description ??
            vuln.data.Title ??
            `Trivy reported ${vuln.data.VulnerabilityID} affecting ${pkg}@${installed}.`,
          10_000
        ),
        remediation: boundText(
          fixed === null
            ? `Review ${vuln.data.VulnerabilityID} in ${pkg} and apply upstream mitigations or upgrade when a patched release is available.`
            : `Upgrade ${pkg} from ${installed} to ${fixed} or later.`,
          10_000
        ),
        location: { path: boundText(targetPath, 1_000), start_line: 1, end_line: 1 },
        evidence: {
          engine: 'trivy',
          engine_version: TRIVY_VERSION,
          mode,
          target_type: res.data.Type ?? null,
          vulnerability_id: suffix,
          package: pkg,
          installed_version: boundText(installed, 120),
          fixed_version: fixed === null ? null : boundText(fixed, 120),
          primary_url:
            vuln.data.PrimaryURL === undefined ? null : boundText(vuln.data.PrimaryURL, 500),
        },
      });
    }

    for (const rawMisconfig of res.data.Misconfigurations ?? []) {
      const mis = trivyMisconfigSchema.safeParse(rawMisconfig);
      if (!mis.success) {
        malformed += 1;
        continue;
      }
      // Skip passing misconfiguration entries when Trivy emits non-failing rows.
      if (mis.data.Status !== undefined && mis.data.Status.toUpperCase() !== 'FAIL') {
        continue;
      }
      const idRaw = mis.data.AVDID ?? mis.data.ID;
      const suffix = sanitizeRuleSuffix(idRaw);
      if (suffix === undefined) {
        malformed += 1;
        continue;
      }
      misconfigCount += 1;
      if (findings.length >= maxFindings) {
        truncated = true;
        continue;
      }
      const startLine = Math.max(1, mis.data.CauseMetadata?.StartLine ?? 1);
      const endLine = Math.max(startLine, mis.data.CauseMetadata?.EndLine ?? startLine);
      const resource = mis.data.CauseMetadata?.Resource ?? null;
      const titleText = mis.data.Title ?? mis.data.Message ?? idRaw;
      findings.push({
        source: 'trivy',
        findingSource: 'scanner',
        namespace: 'trivy_config',
        ruleId: `trivy_config:${suffix}`,
        severity: normalizeSeverity(mis.data.Severity),
        title: boundText(`${titleText} (${targetPath})`, 500),
        anchor: boundText(`${targetPath}#${suffix}#${resource ?? startLine}`, 2_000),
        path: targetPath,
        startLine,
        endLine,
        description: boundText(
          mis.data.Message ??
            mis.data.Description ??
            `Trivy IaC check ${idRaw} failed in ${targetPath}.`,
          10_000
        ),
        remediation: boundText(
          mis.data.Resolution ??
            'Harden the infrastructure or container manifest so the Trivy misconfiguration check passes.',
          10_000
        ),
        location: {
          path: boundText(targetPath, 1_000),
          start_line: startLine,
          end_line: endLine,
        },
        evidence: {
          engine: 'trivy',
          engine_version: TRIVY_VERSION,
          mode,
          target_type: res.data.Type ?? null,
          check_id: suffix,
          resource: resource === null ? null : boundText(resource, 200),
          primary_url:
            mis.data.PrimaryURL === undefined ? null : boundText(mis.data.PrimaryURL, 500),
        },
      });
    }
  }

  return { findings, malformed, vulnCount, misconfigCount, truncated };
}

export interface TrivyRunOptions {
  command?: string;
  target: string;
  mode: 'fs' | 'image';
  home: string;
  outDir: string;
  dbUpdate?: boolean;
  timeoutMs?: number;
  maxReportBytes?: number;
  signal: AbortSignal;
}

const TRIVY_DB_UNAVAILABLE_RE =
  /cannot be specified on the first run|failed to download vulnerability db|failed to initialize db|db error|vulnerability db|metadata\.json.*no such file|trivy\.db.*no such file|offline.*db/i;
const TRIVY_CACHE_UNWRITABLE_RE =
  /(?:read-only file system|permission denied).*(?:trivy|cache|db)|(?:trivy|cache|db).*(?:read-only file system|permission denied)/i;

function classifyTrivyStderr(text: string): string | undefined {
  if (TRIVY_DB_UNAVAILABLE_RE.test(text)) return 'trivy_db_unavailable';
  if (TRIVY_CACHE_UNWRITABLE_RE.test(text)) return 'trivy_cache_unwritable';
  return undefined;
}

export async function runTrivy(options: TrivyRunOptions): Promise<ThirdPartyRunResult> {
  if (options.command === undefined) {
    return {
      outcome: 'not_run',
      reason: 'not_configured',
      findings: [],
      malformed: 0,
      durationMs: 0,
    };
  }
  const reportPath = path.join(options.outDir, `trivy-${options.mode}.json`);
  const cacheDir = path.join(options.home, 'trivy-cache');
  const start = performance.now();
  try {
    const args =
      options.mode === 'image'
        ? trivyImageArgs({
            imageRef: options.target,
            reportPath,
            cacheDir,
            ...(options.dbUpdate === undefined ? {} : { dbUpdate: options.dbUpdate }),
          })
        : trivyFsArgs({
            targetDir: options.target,
            reportPath,
            cacheDir,
            ...(options.dbUpdate === undefined ? {} : { dbUpdate: options.dbUpdate }),
          });
    const exit = await runEngine({
      command: options.command,
      args,
      cwd: options.mode === 'fs' ? options.target : options.home,
      home: options.home,
      timeoutMs: options.timeoutMs ?? TRIVY_TIMEOUT_MS,
      signal: options.signal,
      classifyStderr: classifyTrivyStderr,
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
      return {
        outcome: 'timed_out',
        reason: 'trivy_timeout',
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
    if (exit.kind !== 'exited' || (exit.code !== 0 && exit.code !== 1)) {
      return {
        outcome: 'failed',
        reason:
          exit.kind === 'exited'
            ? (exit.stderrTag ?? `trivy_exit_${exit.code}`)
            : `trivy_${exit.kind}`,
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
    try {
      const raw = await readReport(reportPath, options.maxReportBytes ?? TRIVY_MAX_REPORT_BYTES);
      const parsed = parseTrivyReport(raw, {
        mode: options.mode,
        ...(options.mode === 'fs' ? { rootDir: options.target } : {}),
      });
      const partialReason =
        parsed.malformed > 0
          ? 'trivy_malformed_entries'
          : parsed.truncated
            ? 'trivy_findings_capped'
            : undefined;
      return {
        outcome: parsed.malformed > 0 || parsed.truncated ? 'partial' : 'ok',
        ...(partialReason === undefined ? {} : { reason: partialReason }),
        findings: parsed.findings,
        malformed: parsed.malformed,
        durationMs,
      };
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'unreadable report';
      const oversize = msg.includes('size limit');
      if (oversize) {
        return {
          outcome: 'oversize',
          reason: 'trivy_report_too_large',
          findings: [],
          malformed: 0,
          durationMs,
        };
      }
      const noReport = msg.includes('wrote no report');
      const reason =
        exit.stderrTag ??
        (noReport && exit.code !== 0 ? `trivy_exit_${exit.code}` : 'trivy_invalid_output');
      return {
        outcome: 'failed',
        reason,
        findings: [],
        malformed: 0,
        durationMs,
      };
    }
  } finally {
    await rm(reportPath, { force: true });
  }
}
