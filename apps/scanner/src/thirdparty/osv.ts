// OSV-Scanner v2.8.0 (Apache-2.0) adapter: parses lockfile and SBOM vulnerability and license
// reports into normalized Panoptes findings (`source: 'osv_scanner'`, `ruleId: 'osv:<ID>'`).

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

export const OSV_SCANNER_VERSION = '2.8.0';
export const OSV_TIMEOUT_MS = 10 * 60_000;
export const OSV_MAX_OUTPUT_BYTES = 16 * 1024 * 1024;
export const OSV_MAX_FINDINGS = 5_000;

export function osvScannerArgs(options: {
  targetDir?: string;
  sbomPath?: string;
  offline?: boolean;
}): string[] {
  const args = ['scan', 'source', '--format', 'json'];
  if (options.offline === true) {
    args.push('--offline');
  }
  if (options.sbomPath !== undefined) {
    args.push('--sbom', options.sbomPath);
  } else if (options.targetDir !== undefined) {
    args.push('-r', options.targetDir);
  }
  return args;
}

const osvVulnSchema = z.object({
  id: z.string().min(1),
  summary: z.string().optional(),
  details: z.string().optional(),
  aliases: z.array(z.string()).optional(),
  database_specific: z
    .object({
      severity: z.string().optional(),
    })
    .loose()
    .optional(),
  severity: z
    .array(
      z.object({
        type: z.string().optional(),
        score: z.string().optional(),
      })
    )
    .optional(),
});

const osvGroupSchema = z.object({
  ids: z.array(z.string()),
  max_severity: z.string().optional(),
});

const osvPackageSchema = z.object({
  package: z.object({
    name: z.string().min(1),
    version: z.string().optional(),
    ecosystem: z.string().optional(),
  }),
  vulnerabilities: z.array(z.unknown()).optional(),
  groups: z.array(osvGroupSchema).optional(),
  licenses: z.array(z.string()).optional(),
  license_violations: z.array(z.string()).optional(),
});

const osvResultSchema = z.object({
  source: z.object({
    path: z.string().min(1),
    type: z.string().optional(),
  }),
  packages: z.array(z.unknown()),
});

const osvReportSchema = z.object({
  results: z.array(z.unknown()).nullable().optional(),
});

function severityFromCvssScore(
  scoreText: string | undefined
): NormalizedThirdPartyFinding['severity'] | undefined {
  if (scoreText === undefined) return undefined;
  const num = Number(scoreText);
  if (!Number.isFinite(num)) return undefined;
  if (num >= 9.0) return 'critical';
  if (num >= 7.0) return 'high';
  if (num >= 4.0) return 'medium';
  if (num > 0) return 'low';
  return 'info';
}

export interface ParsedOsvReport {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  licenseCounts: Record<string, number>;
  truncated: boolean;
}

export function parseOsvReport(
  report: unknown,
  rootDir?: string,
  maxFindings = OSV_MAX_FINDINGS
): ParsedOsvReport {
  const parsed = osvReportSchema.safeParse(report);
  if (!parsed.success) {
    throw new Error('the osv-scanner report does not have the expected shape');
  }
  const findings: NormalizedThirdPartyFinding[] = [];
  const licenseCounts: Record<string, number> = {};
  let malformed = 0;
  let truncated = false;

  for (const rawResult of parsed.data.results ?? []) {
    const res = osvResultSchema.safeParse(rawResult);
    if (!res.success) {
      malformed += 1;
      continue;
    }
    const sourcePath = normalizeTreePath(res.data.source.path, rootDir);
    if (sourcePath === undefined) {
      malformed += 1;
      continue;
    }
    for (const rawPkg of res.data.packages) {
      const pkgParsed = osvPackageSchema.safeParse(rawPkg);
      if (!pkgParsed.success) {
        malformed += 1;
        continue;
      }
      const pkg = pkgParsed.data.package;
      const version = pkg.version ?? 'unknown';
      const ecosystem = pkg.ecosystem ?? 'unknown';
      for (const lic of pkgParsed.data.licenses ?? []) {
        const cleanLic = lic.trim();
        if (cleanLic !== '') licenseCounts[cleanLic] = (licenseCounts[cleanLic] ?? 0) + 1;
      }

      const maxById = new Map<string, string>();
      for (const group of pkgParsed.data.groups ?? []) {
        if (group.max_severity === undefined) continue;
        for (const id of group.ids) maxById.set(id, group.max_severity);
      }

      for (const rawVuln of pkgParsed.data.vulnerabilities ?? []) {
        const vuln = osvVulnSchema.safeParse(rawVuln);
        if (!vuln.success) {
          malformed += 1;
          continue;
        }
        const suffix = sanitizeRuleSuffix(vuln.data.id);
        if (suffix === undefined) {
          malformed += 1;
          continue;
        }
        if (findings.length >= maxFindings) {
          truncated = true;
          continue;
        }
        const groupSeverity = severityFromCvssScore(maxById.get(vuln.data.id));
        const dbSeverity =
          vuln.data.database_specific?.severity === undefined
            ? undefined
            : normalizeSeverity(vuln.data.database_specific.severity);
        const severity = groupSeverity ?? dbSeverity ?? 'medium';
        const aliases = (vuln.data.aliases ?? []).slice(0, 8).join(', ');
        findings.push({
          source: 'osv_scanner',
          findingSource: 'scanner',
          namespace: 'osv',
          ruleId: `osv:${suffix}`,
          severity,
          title: boundText(`${vuln.data.id} in ${pkg.name}@${version} (${sourcePath})`, 500),
          anchor: boundText(`${sourcePath}#${ecosystem}:${pkg.name}@${version}#${suffix}`, 2_000),
          path: sourcePath,
          startLine: 1,
          endLine: 1,
          description: boundText(
            vuln.data.summary ??
              vuln.data.details ??
              `OSV-Scanner matched ${vuln.data.id} in ${ecosystem} package ${pkg.name}@${version}.`,
            10_000
          ),
          remediation: boundText(
            `Upgrade ${pkg.name} (${ecosystem}) to a non-vulnerable release and regenerate ${sourcePath}.`,
            10_000
          ),
          location: { path: boundText(sourcePath, 1_000), start_line: 1, end_line: 1 },
          evidence: {
            engine: 'osv_scanner',
            engine_version: OSV_SCANNER_VERSION,
            advisory_id: suffix,
            aliases: aliases === '' ? null : boundText(aliases, 300),
            ecosystem: boundText(ecosystem, 80),
            package: boundText(pkg.name, 200),
            version: boundText(version, 120),
          },
        });
      }

      for (const violation of pkgParsed.data.license_violations ?? []) {
        const suffix = sanitizeRuleSuffix(`license_${violation}`);
        if (suffix === undefined) continue;
        if (findings.length >= maxFindings) {
          truncated = true;
          continue;
        }
        findings.push({
          source: 'osv_scanner',
          findingSource: 'scanner',
          namespace: 'osv',
          ruleId: `osv:${suffix}`,
          severity: 'medium',
          title: boundText(
            `Disallowed license ${violation} on ${pkg.name}@${version} (${sourcePath})`,
            500
          ),
          anchor: boundText(`${sourcePath}#${ecosystem}:${pkg.name}@${version}#${suffix}`, 2_000),
          path: sourcePath,
          startLine: 1,
          endLine: 1,
          description: boundText(
            `OSV-Scanner flagged license ${violation} on ${ecosystem} package ${pkg.name}@${version}.`,
            10_000
          ),
          remediation:
            'Replace the dependency with a permissively licensed alternative (MIT, Apache-2.0, BSD, or ISC).',
          location: { path: boundText(sourcePath, 1_000), start_line: 1, end_line: 1 },
          evidence: {
            engine: 'osv_scanner',
            engine_version: OSV_SCANNER_VERSION,
            ecosystem: boundText(ecosystem, 80),
            package: boundText(pkg.name, 200),
            version: boundText(version, 120),
            license_violation: boundText(violation, 120),
          },
        });
      }
    }
  }

  return { findings, malformed, licenseCounts, truncated };
}

export interface OsvRunOptions {
  command?: string;
  targetDir?: string;
  sbomPath?: string;
  offline?: boolean;
  home: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  signal: AbortSignal;
}

export async function runOsvScanner(options: OsvRunOptions): Promise<ThirdPartyRunResult> {
  if (options.command === undefined) {
    return {
      outcome: 'not_run',
      reason: 'not_configured',
      findings: [],
      malformed: 0,
      durationMs: 0,
    };
  }
  const start = performance.now();
  const exit = await runEngineCapture({
    command: options.command,
    args: osvScannerArgs({
      ...(options.targetDir === undefined ? {} : { targetDir: options.targetDir }),
      ...(options.sbomPath === undefined ? {} : { sbomPath: options.sbomPath }),
      ...(options.offline === undefined ? {} : { offline: options.offline }),
    }),
    cwd: options.targetDir ?? options.home,
    home: options.home,
    timeoutMs: options.timeoutMs ?? OSV_TIMEOUT_MS,
    maxOutputBytes: options.maxOutputBytes ?? OSV_MAX_OUTPUT_BYTES,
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
  if (exit.kind !== 'exited') {
    return { outcome: 'failed', reason: exit.kind, findings: [], malformed: 0, durationMs };
  }
  // Exit code 128 means no lockfiles/packages found in target directory.
  if (exit.code === 128) {
    return { outcome: 'ok', findings: [], malformed: 0, durationMs };
  }
  if (exit.code !== 0 && exit.code !== 1) {
    return {
      outcome: 'failed',
      reason: `exit_${exit.code}`,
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
    const parsed = parseOsvReport(raw, options.targetDir);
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
