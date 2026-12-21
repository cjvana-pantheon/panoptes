// Strictly passive, opt-in Nuclei v3.11.1 (MIT) surface adapter (`surface.nuclei_passive`).
//
// HARD DEFENSIVE INVARIANTS:
// 1. OFF by default: requires PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=true AND a non-empty public
//    hostname allowlist (PANOPTES_SCANNER_NUCLEI_HOSTS).
// 2. Passive/safe templates ONLY: restricts `-tags` to the closed passive allowlist and always
//    passes `-etags` excluding intrusive, fuzz, dos, brute, exploit, rce, sqli, xss, lfi, ssrf,
//    cve-active, takeover, auth-bypass, and injection tags.
// 3. Disables Interactsh (`-no-interactsh`), disables update checks (`-disable-update-check`),
//    disables HTTP redirect following (`-disable-redirects`), blocks local/private network access
//    inside Nuclei (`-restrict-local-network-access`), and caps rate limit (5 req/s), concurrency
//    (2), and request timeout (5s).
// 4. Rejects custom template directories outside `/opt/desk/rules/nuclei-passive`.
// 5. Enforces Panoptes's SSRF guard (`validateExternalUrl`) before execution, rejecting non-HTTPS,
//    non-443 ports, IP literals, localhost/.local/.internal names, and private/loopback/link-local/
//    metadata IPv4 and IPv6 addresses.

import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import { NUCLEI_PASSIVE_SCAN, domainNameSchema, fileFinding } from '@panoptes/capabilities';
import { z } from 'zod';
import { closeFinding, cutText } from '../close.js';
import { runEngineCapture } from '../code/engine.js';
import {
  formatEngineReason,
  recordScanEngineRun,
  safeEngineErrorReason,
} from '../engine-health.js';
import type { JobHandler } from '../loop.js';
import { type ResolveHost, SsrfRefusedError, validateExternalUrl } from '../parity/net.js';
import { readPayload } from '../payload.js';
import {
  type NormalizedThirdPartyFinding,
  type ThirdPartyRunResult,
  boundText,
  normalizeSeverity,
  sanitizeRuleSuffix,
} from './types.js';

export const NUCLEI_VERSION = '3.11.1';
export const NUCLEI_TIMEOUT_MS = 3 * 60_000;
export const NUCLEI_MAX_OUTPUT_BYTES = 8 * 1024 * 1024;
export const NUCLEI_MAX_FINDINGS = 500;
export const NUCLEI_TRUSTED_TEMPLATES_ROOT = '/opt/desk/rules/nuclei-passive';

export const NUCLEI_ALLOWED_PASSIVE_TAGS = [
  'headers',
  'ssl',
  'tls',
  'dns',
  'http-missing-security-headers',
  'misconfig',
  'tech',
  'exposure',
  'exposure-passive',
] as const;
export type NucleiPassiveTag = (typeof NUCLEI_ALLOWED_PASSIVE_TAGS)[number];

export const NUCLEI_EXCLUDED_INTRUSIVE_TAGS = [
  'intrusive',
  'dos',
  'fuzz',
  'brute',
  'rce',
  'sqli',
  'xss',
  'lfi',
  'ssrf',
  'exploit',
  'cve-active',
  'takeover',
  'auth-bypass',
  'injection',
] as const;

const ALLOWED_TAG_SET: ReadonlySet<string> = new Set(NUCLEI_ALLOWED_PASSIVE_TAGS);
const EXCLUDED_TAG_SET: ReadonlySet<string> = new Set(NUCLEI_EXCLUDED_INTRUSIVE_TAGS);

/** Filters requested tags strictly to the closed passive-only allowlist. */
export function sanitizePassiveTags(requested?: readonly string[]): NucleiPassiveTag[] {
  if (requested === undefined || requested.length === 0) {
    return [...NUCLEI_ALLOWED_PASSIVE_TAGS];
  }
  const safe: NucleiPassiveTag[] = [];
  for (const raw of requested) {
    const tag = raw.trim().toLowerCase();
    if (EXCLUDED_TAG_SET.has(tag)) continue;
    if (ALLOWED_TAG_SET.has(tag) && !safe.includes(tag as NucleiPassiveTag)) {
      safe.push(tag as NucleiPassiveTag);
    }
  }
  return safe.length > 0 ? safe : [...NUCLEI_ALLOWED_PASSIVE_TAGS];
}

/** Validates that a custom templates directory sits inside the trusted passive templates root. */
export function validateTemplatesDir(
  dir: string,
  trustedRoot = NUCLEI_TRUSTED_TEMPLATES_ROOT
): string {
  if (dir.includes('\0') || !path.isAbsolute(dir)) {
    throw new Error(
      'nuclei templates directory must be an absolute path inside the passive rules root'
    );
  }
  const resolvedRoot = path.posix.resolve(trustedRoot);
  const resolved = path.posix.resolve(dir);
  if (resolved !== resolvedRoot && !resolved.startsWith(`${resolvedRoot}/`)) {
    throw new Error(
      'nuclei custom templates outside the trusted passive rules directory are refused'
    );
  }
  return resolved;
}

export function buildNucleiPassiveArgs(options: {
  targetUrl: string;
  tags?: readonly string[];
  templatesDir?: string;
  trustedTemplatesRoot?: string;
}): string[] {
  const safeTags = sanitizePassiveTags(options.tags);
  const args = [
    '-u',
    options.targetUrl,
    '-tags',
    safeTags.join(','),
    '-etags',
    NUCLEI_EXCLUDED_INTRUSIVE_TAGS.join(','),
    '-no-interactsh',
    '-disable-update-check',
    '-disable-redirects',
    '-restrict-local-network-access',
    '-no-color',
    '-silent',
    '-jsonl',
    '-rate-limit',
    '5',
    '-concurrency',
    '2',
    '-timeout',
    '5',
  ];
  if (options.templatesDir !== undefined) {
    const verifiedDir = validateTemplatesDir(
      options.templatesDir,
      options.trustedTemplatesRoot ?? NUCLEI_TRUSTED_TEMPLATES_ROOT
    );
    args.push('-t', verifiedDir);
  }
  return args;
}

const nucleiRecordSchema = z.object({
  'template-id': z.string().min(1),
  'matched-at': z.string().optional(),
  host: z.string().optional(),
  type: z.string().optional(),
  'matcher-name': z.string().optional(),
  info: z.object({
    name: z.string().optional(),
    severity: z.string().optional(),
    description: z.string().optional(),
    remediation: z.string().optional(),
    tags: z.union([z.array(z.string()), z.string()]).optional(),
  }),
});

function parseTagsField(raw: string | string[] | undefined): string[] {
  if (raw === undefined) return [];
  if (Array.isArray(raw)) {
    return raw.map((t) => t.trim().toLowerCase()).filter((t) => t !== '');
  }
  return raw
    .split(',')
    .map((t) => t.trim().toLowerCase())
    .filter((t) => t !== '');
}

export interface ParsedNucleiOutput {
  findings: NormalizedThirdPartyFinding[];
  malformed: number;
  droppedIntrusive: number;
  truncated: boolean;
}

export function parseNucleiPassiveOutput(
  jsonlText: string,
  hostname: string,
  maxFindings = NUCLEI_MAX_FINDINGS
): ParsedNucleiOutput {
  const findings: NormalizedThirdPartyFinding[] = [];
  let malformed = 0;
  let droppedIntrusive = 0;
  let truncated = false;

  for (const rawLine of jsonlText.split('\n')) {
    const line = rawLine.trim();
    if (line === '') continue;
    let obj: unknown;
    try {
      obj = JSON.parse(line);
    } catch {
      malformed += 1;
      continue;
    }
    const parsed = nucleiRecordSchema.safeParse(obj);
    if (!parsed.success) {
      malformed += 1;
      continue;
    }
    const tags = parseTagsField(parsed.data.info.tags);
    // Defense in depth: drop any record carrying an excluded active/intrusive tag.
    if (tags.some((tag) => EXCLUDED_TAG_SET.has(tag))) {
      droppedIntrusive += 1;
      continue;
    }
    const suffix = sanitizeRuleSuffix(parsed.data['template-id']);
    if (suffix === undefined) {
      malformed += 1;
      continue;
    }
    if (findings.length >= maxFindings) {
      truncated = true;
      continue;
    }
    const matcher = parsed.data['matcher-name'] ?? null;
    const matchedAt = parsed.data['matched-at'] ?? `https://${hostname}/`;
    const titleBase = parsed.data.info.name ?? suffix;
    findings.push({
      source: 'nuclei_passive',
      findingSource: 'posture',
      namespace: 'nuclei_passive',
      ruleId: `nuclei_passive:${suffix}`,
      severity: normalizeSeverity(parsed.data.info.severity),
      title: boundText(`${titleBase} (${hostname})`, 500),
      anchor: boundText(`${hostname}#${suffix}${matcher === null ? '' : `#${matcher}`}`, 2_000),
      path: hostname,
      startLine: 1,
      endLine: 1,
      description: boundText(
        parsed.data.info.description ?? `Passive Nuclei template ${suffix} matched on ${hostname}.`,
        10_000
      ),
      remediation: boundText(
        parsed.data.info.remediation ??
          `Review the passive exposure or header/TLS posture finding (${suffix}) on ${hostname} and harden the public service configuration.`,
        10_000
      ),
      location: { domain: boundText(hostname, 255) },
      evidence: {
        engine: 'nuclei_passive',
        engine_version: NUCLEI_VERSION,
        template_id: suffix,
        matcher_name: matcher === null ? null : boundText(matcher, 120),
        matched_at: boundText(matchedAt, 500),
        tags: tags.slice(0, 12).join(','),
        passive_only: true,
      },
    });
  }

  return { findings, malformed, droppedIntrusive, truncated };
}

export interface NucleiPassiveRunOptions {
  enabled: boolean;
  command?: string;
  targetUrl: string;
  allowlist: readonly string[];
  tags?: readonly string[];
  templatesDir?: string;
  trustedTemplatesRoot?: string;
  home: string;
  timeoutMs?: number;
  maxOutputBytes?: number;
  resolve?: ResolveHost;
  signal: AbortSignal;
}

export async function runNucleiPassive(
  options: NucleiPassiveRunOptions
): Promise<ThirdPartyRunResult> {
  if (!options.enabled) {
    return { outcome: 'not_run', reason: 'disabled', findings: [], malformed: 0, durationMs: 0 };
  }
  if (options.command === undefined) {
    return {
      outcome: 'not_run',
      reason: 'not_configured',
      findings: [],
      malformed: 0,
      durationMs: 0,
    };
  }
  let validated;
  try {
    validated = await validateExternalUrl(options.targetUrl, options.allowlist, options.resolve);
  } catch (error) {
    const code = error instanceof SsrfRefusedError ? error.code : 'ssrf_refused';
    return { outcome: 'not_run', reason: code, findings: [], malformed: 0, durationMs: 0 };
  }

  const normalizedUrl = `https://${validated.url.hostname.toLowerCase().replace(/\.$/, '')}/`;
  const hostname = validated.url.hostname.toLowerCase().replace(/\.$/, '');
  const args = buildNucleiPassiveArgs({
    targetUrl: normalizedUrl,
    ...(options.tags === undefined ? {} : { tags: options.tags }),
    ...(options.templatesDir === undefined ? {} : { templatesDir: options.templatesDir }),
    ...(options.trustedTemplatesRoot === undefined
      ? {}
      : { trustedTemplatesRoot: options.trustedTemplatesRoot }),
  });

  const start = performance.now();
  const exit = await runEngineCapture({
    command: options.command,
    args,
    cwd: options.home,
    home: options.home,
    timeoutMs: options.timeoutMs ?? NUCLEI_TIMEOUT_MS,
    maxOutputBytes: options.maxOutputBytes ?? NUCLEI_MAX_OUTPUT_BYTES,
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
  if (exit.kind !== 'exited' || exit.code !== 0) {
    return {
      outcome: 'failed',
      reason: exit.kind === 'exited' ? `exit_${exit.code}` : exit.kind,
      findings: [],
      malformed: 0,
      durationMs,
    };
  }
  const parsed = parseNucleiPassiveOutput(exit.stdout, hostname);
  return {
    outcome: parsed.malformed > 0 || parsed.truncated ? 'partial' : 'ok',
    findings: parsed.findings,
    malformed: parsed.malformed,
    durationMs,
  };
}

const payloadSchema = z.object({
  domain: domainNameSchema,
  tags: z.array(z.string()).max(16).optional(),
});

export interface NucleiPassiveLaneConfig {
  enabled: boolean;
  allowlist: readonly string[];
  scratchDir: string;
  nucleiBin?: string;
  templatesDir?: string;
  trustedTemplatesRoot?: string;
  timeoutMs?: number;
  resolve?: ResolveHost;
  now?: () => Date;
}

/** `surface.nuclei_passive` job handler: strictly opt-in passive surface checks on allowlisted domains. */
export function nucleiPassiveScan(config: NucleiPassiveLaneConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const startedAt = now();
    if (!config.enabled) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: NUCLEI_PASSIVE_SCAN,
        repoId: null,
        repoName: null,
        branch: null,
        engine: 'nuclei_passive',
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: 'disabled',
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      });
      return {
        not_run: 1,
        findings_created: 0,
        findings_closed: 0,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { nuclei_passive: 'not_run' },
      };
    }
    const { domain: hostname, tags } = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`select id from domains where name = ${hostname}`;
    if (found[0] === undefined) return { skipped: 1 };

    const work = await mkdtemp(path.join(config.scratchDir, 'nuclei-'));
    try {
      const home = path.join(work, 'home');
      await mkdir(home, { mode: 0o700 });
      const result = await runNucleiPassive({
        enabled: config.enabled,
        ...(config.nucleiBin === undefined ? {} : { command: config.nucleiBin }),
        targetUrl: `https://${hostname}/`,
        allowlist: config.allowlist,
        ...(tags === undefined ? {} : { tags }),
        ...(config.templatesDir === undefined ? {} : { templatesDir: config.templatesDir }),
        ...(config.trustedTemplatesRoot === undefined
          ? {}
          : { trustedTemplatesRoot: config.trustedTemplatesRoot }),
        home,
        ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
        ...(config.resolve === undefined ? {} : { resolve: config.resolve }),
        signal: ctx.signal,
      });
      await ctx.heartbeat();
      if (result.outcome === 'not_run') {
        const binaryMissing = result.reason === 'binary_missing';
        const outcome = binaryMissing ? 'failed' : 'not_run';
        await recordScanEngineRun(ctx.db, {
          jobId: job.id,
          jobKind: NUCLEI_PASSIVE_SCAN,
          repoId: null,
          repoName: hostname,
          branch: null,
          engine: 'nuclei_passive',
          outcome,
          findingsCount: 0,
          failureReason: binaryMissing
            ? 'binary_missing'
            : formatEngineReason('nuclei_passive', result.reason, 'not_run'),
          partialCoverage: false,
          startedAt,
          finishedAt: now(),
        });
        return {
          ...(binaryMissing ? { failed: 1 } : { not_run: 1 }),
          findings_created: 0,
          findings_closed: 0,
          partial_coverage: binaryMissing,
          failed_engines: binaryMissing ? ['nuclei_passive'] : [],
          engine_outcomes: { nuclei_passive: outcome },
        };
      }
      if (result.outcome !== 'ok' && result.outcome !== 'partial') {
        await recordScanEngineRun(ctx.db, {
          jobId: job.id,
          jobKind: NUCLEI_PASSIVE_SCAN,
          repoId: null,
          repoName: hostname,
          branch: null,
          engine: 'nuclei_passive',
          outcome: 'failed',
          findingsCount: 0,
          failureReason: formatEngineReason(
            'nuclei_passive',
            result.reason ?? result.outcome,
            'nuclei_passive_failed'
          ),
          partialCoverage: false,
          startedAt,
          finishedAt: now(),
        });
        return {
          failed: 1,
          findings_created: 0,
          findings_closed: 0,
          partial_coverage: true,
          failed_engines: ['nuclei_passive'],
          engine_outcomes: { nuclei_passive: 'failed' },
        };
      }

      const at = now();
      const assetKey = `domain:${hostname}`;
      let created = 0;
      let closed = 0;

      await ctx.db.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended(${`panoptes:surface.nuclei_passive:${hostname}`}::text, 0))`;
        await tx`
          insert into assets as a (kind, key, name, first_seen_at, last_seen_at)
          values ('domain', ${assetKey}, ${hostname}, ${at}, ${at})
          on conflict (key) do update set last_seen_at = excluded.last_seen_at, retired_at = null`;

        const reported = new Set<string>();
        for (const hit of result.findings) {
          const filed = await fileFinding(
            tx,
            at,
            {
              source: 'posture',
              rule_id: hit.ruleId,
              asset_key: assetKey,
              title: cutText(hit.title, 500),
              severity: hit.severity,
              anchor: cutText(hit.anchor, 2_000),
              location: hit.location,
              evidence: hit.evidence,
              description: cutText(hit.description, 10_000),
              remediation: cutText(hit.remediation, 10_000),
            },
            true
          );
          reported.add(filed.filed.id);
          if (filed.filed.created) created += 1;
        }

        if (result.outcome === 'ok') {
          const open = await tx<{ id: string }[]>`
            select f.id from findings f join assets a on a.id = f.asset_id
            where a.key = ${assetKey} and f.source = 'posture'
              and f.rule_id like 'nuclei_passive:%'
              and f.status in ('open', 'awaiting_promotion')`;
          for (const row of open) {
            if (reported.has(row.id)) continue;
            if (
              await closeFinding(
                tx,
                row.id,
                at,
                'Closed as fixed by the scanner: the passive Nuclei check no longer reports it.'
              )
            ) {
              closed += 1;
            }
          }
        }

        await recordScanEngineRun(tx, {
          jobId: job.id,
          jobKind: NUCLEI_PASSIVE_SCAN,
          repoId: null,
          repoName: hostname,
          branch: null,
          engine: 'nuclei_passive',
          outcome: result.outcome === 'partial' ? 'partial' : 'ok',
          findingsCount: result.findings.length,
          failureReason: result.outcome === 'partial' ? 'nuclei_passive_partial' : null,
          partialCoverage: result.outcome === 'partial',
          startedAt,
          finishedAt: now(),
        });
      });

      return {
        findings: result.findings.length,
        findings_created: created,
        findings_closed: closed,
        malformed: result.malformed,
        partial_coverage: result.outcome === 'partial',
        failed_engines: [],
        engine_outcomes: { nuclei_passive: result.outcome },
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: NUCLEI_PASSIVE_SCAN,
        repoId: null,
        repoName: hostname,
        branch: null,
        engine: 'nuclei_passive',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'nuclei_passive_failed'),
        partialCoverage: false,
        startedAt,
        finishedAt: now(),
      }).catch(() => undefined);
      throw error;
    } finally {
      await rm(work, { recursive: true, force: true });
    }
  };
}
