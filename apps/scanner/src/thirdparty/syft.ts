// Syft v1.58.0 (Apache-2.0) adapter and `sbom.generate` scan lane: generates CycloneDX 1.5/1.7
// and SPDX 2.3 SBOM snapshots for watched repositories (or container images) and persists them
// into `sbom_snapshots` with canonical SHA-256 digests and license/component summaries.

import { createHash } from 'node:crypto';
import { mkdir, mkdtemp, rm } from 'node:fs/promises';
import path from 'node:path';
import {
  SBOM_GENERATE,
  branchSchema,
  isWatchableUrl,
  repoNameSchema,
} from '@panoptes/capabilities';
import type { SbomFormat } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { readReport, runEngine } from '../code/engine.js';
import { writeTree } from '../code/tree.js';
import {
  formatEngineReason,
  recordScanEngineRun,
  safeEngineErrorReason,
} from '../engine-health.js';
import { fetchBranch } from '../inventory/git.js';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

export const SYFT_VERSION = '1.58.0';
export const SYFT_TIMEOUT_MS = 10 * 60_000;
export const SYFT_MAX_REPORT_BYTES = 12 * 1024 * 1024;

export function syftArgs(options: {
  target: string;
  format: 'cyclonedx_1_7' | 'spdx_2_3';
  outputPath: string;
}): string[] {
  const outputFlag =
    options.format === 'spdx_2_3'
      ? `spdx-json=${options.outputPath}`
      : `cyclonedx-json=${options.outputPath}`;
  return ['scan', options.target, '-o', outputFlag, '--scope', 'squashed', '-q'];
}

const cyclonedxLicenseItemSchema = z.object({
  expression: z.string().optional(),
  license: z
    .object({
      id: z.string().optional(),
      name: z.string().optional(),
    })
    .optional(),
});

const cyclonedxComponentSchema = z.object({
  name: z.string().min(1),
  version: z.string().optional(),
  purl: z.string().optional(),
  type: z.string().optional(),
  licenses: z.array(cyclonedxLicenseItemSchema).optional(),
});

const cyclonedxDocSchema = z
  .object({
    bomFormat: z.literal('CycloneDX'),
    specVersion: z.string().min(1),
    components: z.array(z.unknown()).optional(),
  })
  .loose();

const spdxPackageSchema = z.object({
  name: z.string().min(1),
  versionInfo: z.string().optional(),
  licenseConcluded: z.string().optional(),
  licenseDeclared: z.string().optional(),
});

const spdxDocSchema = z
  .object({
    spdxVersion: z.string().startsWith('SPDX-'),
    packages: z.array(z.unknown()).optional(),
  })
  .loose();

export interface ParsedSbomDocument {
  format: 'cyclonedx_1_7' | 'spdx_2_3';
  specVersion: string;
  digestSha256: string;
  componentCount: number;
  licenseSummary: Record<string, number>;
  document: Record<string, unknown>;
}

function recordLicense(summary: Record<string, number>, raw: string | undefined): void {
  if (raw === undefined) return;
  const trimmed = raw.trim();
  if (trimmed === '' || trimmed === 'NOASSERTION' || trimmed === 'NONE') return;
  summary[trimmed] = (summary[trimmed] ?? 0) + 1;
}

export function parseSyftSbom(
  raw: unknown,
  requestedFormat: 'cyclonedx_1_7' | 'spdx_2_3' = 'cyclonedx_1_7'
): ParsedSbomDocument {
  if (requestedFormat === 'spdx_2_3') {
    const parsed = spdxDocSchema.safeParse(raw);
    if (!parsed.success) {
      throw new Error('the syft SPDX report does not have the expected shape');
    }
    const licenseSummary: Record<string, number> = {};
    let componentCount = 0;
    for (const item of parsed.data.packages ?? []) {
      const pkg = spdxPackageSchema.safeParse(item);
      if (!pkg.success) continue;
      componentCount += 1;
      recordLicense(licenseSummary, pkg.data.licenseConcluded ?? pkg.data.licenseDeclared);
    }
    const serialized = JSON.stringify(parsed.data);
    return {
      format: 'spdx_2_3',
      specVersion: parsed.data.spdxVersion,
      digestSha256: createHash('sha256').update(serialized, 'utf8').digest('hex'),
      componentCount,
      licenseSummary,
      document: parsed.data,
    };
  }

  const parsed = cyclonedxDocSchema.safeParse(raw);
  if (!parsed.success) {
    throw new Error('the syft CycloneDX report does not have the expected shape');
  }
  const licenseSummary: Record<string, number> = {};
  let componentCount = 0;
  for (const item of parsed.data.components ?? []) {
    const comp = cyclonedxComponentSchema.safeParse(item);
    if (!comp.success) continue;
    componentCount += 1;
    for (const lic of comp.data.licenses ?? []) {
      recordLicense(licenseSummary, lic.expression ?? lic.license?.id ?? lic.license?.name);
    }
  }
  const serialized = JSON.stringify(parsed.data);
  return {
    format: 'cyclonedx_1_7',
    specVersion: parsed.data.specVersion,
    digestSha256: createHash('sha256').update(serialized, 'utf8').digest('hex'),
    componentCount,
    licenseSummary,
    document: parsed.data,
  };
}

export interface SyftRunResult {
  outcome: 'ok' | 'not_run' | 'timed_out' | 'oversize' | 'failed';
  reason?: string;
  sbom?: ParsedSbomDocument;
  durationMs: number;
}

export async function runSyft(options: {
  command?: string;
  target: string;
  format?: 'cyclonedx_1_7' | 'spdx_2_3';
  home: string;
  outDir: string;
  timeoutMs?: number;
  maxReportBytes?: number;
  signal: AbortSignal;
}): Promise<SyftRunResult> {
  if (options.command === undefined) {
    return { outcome: 'not_run', reason: 'not_configured', durationMs: 0 };
  }
  const format = options.format ?? 'cyclonedx_1_7';
  const outputPath = path.join(options.outDir, `syft-${format}.json`);
  const start = performance.now();
  try {
    const exit = await runEngine({
      command: options.command,
      args: syftArgs({ target: options.target, format, outputPath }),
      cwd: options.home,
      home: options.home,
      timeoutMs: options.timeoutMs ?? SYFT_TIMEOUT_MS,
      signal: options.signal,
    });
    const durationMs = Math.round(performance.now() - start);
    if (exit.kind === 'missing') {
      return { outcome: 'not_run', reason: 'binary_missing', durationMs };
    }
    if (exit.kind === 'timed_out') {
      return { outcome: 'timed_out', reason: 'timeout', durationMs };
    }
    if (exit.kind !== 'exited' || exit.code !== 0) {
      return {
        outcome: 'failed',
        reason: exit.kind === 'exited' ? `exit_${exit.code}` : exit.kind,
        durationMs,
      };
    }
    try {
      const raw = await readReport(outputPath, options.maxReportBytes ?? SYFT_MAX_REPORT_BYTES);
      const sbom = parseSyftSbom(raw, format);
      return { outcome: 'ok', sbom, durationMs };
    } catch (error) {
      const msg = error instanceof Error ? error.message : 'unreadable report';
      const oversize = msg.includes('size limit');
      return {
        outcome: oversize ? 'oversize' : 'failed',
        reason: oversize ? 'report_too_large' : 'unreadable_report',
        durationMs,
      };
    }
  } finally {
    await rm(outputPath, { force: true });
  }
}

export async function persistSbomSnapshot(
  db: Sql | TransactionSql,
  input: {
    repoId: string | null;
    branch: string | null;
    commitSha: string | null;
    imageRef: string | null;
    format: SbomFormat;
    generator: 'syft' | 'panoptes_inventory' | 'panoptes_pqc';
    generatorVersion: string;
    digestSha256: string;
    componentCount: number;
    licenseSummary: Record<string, unknown>;
    vulnSummary?: Record<string, unknown>;
    document: Record<string, unknown>;
    createdAt: Date;
  }
): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into sbom_snapshots
      (repo_id, branch, commit_sha, image_ref, format, generator, generator_version,
       digest_sha256, component_count, license_summary, vuln_summary, document, created_at)
    values
      (${input.repoId}, ${input.branch}, ${input.commitSha}, ${input.imageRef},
       ${input.format}, ${input.generator}, ${input.generatorVersion},
       ${input.digestSha256}, ${input.componentCount},
       ${db.json(input.licenseSummary)},
       ${db.json(input.vulnSummary ?? {})},
       ${db.json(input.document)},
       ${input.createdAt})
    returning id`;
  if (row === undefined) throw new Error('failed to persist sbom snapshot');
  return row.id;
}

const payloadSchema = z.object({
  repo: repoNameSchema,
  branch: branchSchema.optional(),
  format: z.enum(['cyclonedx_1_7', 'spdx_2_3']).optional(),
});

const repoRowSchema = z.object({
  id: z.guid(),
  name: z.string(),
  url: z.string(),
  branches: z.array(z.string()),
  enabled: z.boolean(),
});

export interface SbomGenerateConfig {
  scratchDir: string;
  syftBin?: string;
  token?: () => Promise<string | undefined>;
  checkoutMaxBytes?: number;
  timeoutMs?: number;
  now?: () => Date;
}

/** `sbom.generate` job handler: generates CycloneDX / SPDX SBOM snapshots via Syft. */
export function sbomGenerate(config: SbomGenerateConfig): JobHandler {
  const now = config.now ?? ((): Date => new Date());
  return async (job, ctx) => {
    const payload = readPayload(job.payload.text, payloadSchema);
    const found = await ctx.db`
      select id, name, url, branches, enabled from repos where name = ${payload.repo}`;
    if (found[0] === undefined) return { skipped: 1 };
    const repo = repoRowSchema.parse(found[0]);
    const branch =
      payload.branch ?? (repo.branches.includes('staging') ? 'staging' : repo.branches[0]);
    if (!repo.enabled || branch === undefined || !repo.branches.includes(branch)) {
      return { skipped: 1 };
    }
    if (!isWatchableUrl(repo.url)) {
      throw new Error('the repository location is not one the scanner fetches');
    }
    if (config.syftBin === undefined) {
      const at = now();
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: SBOM_GENERATE,
        repoId: repo.id,
        repoName: repo.name,
        branch,
        engine: 'syft',
        outcome: 'not_run',
        findingsCount: 0,
        failureReason: 'not_configured',
        partialCoverage: false,
        startedAt: at,
        finishedAt: at,
      });
      return {
        not_run: 1,
        snapshots_created: 0,
        partial_coverage: false,
        failed_engines: [],
        engine_outcomes: { syft: 'not_run' },
      };
    }

    const token = repo.url.startsWith('https://github.com/') ? await config.token?.() : undefined;
    const work = await mkdtemp(path.join(config.scratchDir, 'sbom-'));
    const startedAt = now();
    try {
      const tree = path.join(work, 'tree');
      const home = path.join(work, 'home');
      const outDir = path.join(work, 'out');
      for (const dir of [tree, home, outDir]) await mkdir(dir, { mode: 0o700 });

      const fetched = await fetchBranch({
        scratchDir: work,
        prefix: 'git-',
        url: repo.url,
        branch,
        signal: ctx.signal,
        ...(token === undefined ? {} : { token }),
        ...(config.checkoutMaxBytes === undefined ? {} : { maxBytes: config.checkoutMaxBytes }),
      });
      await writeTree(fetched, tree, ctx.signal).finally(() => fetched.cleanup());
      await ctx.heartbeat();

      const formats: ('cyclonedx_1_7' | 'spdx_2_3')[] =
        payload.format === undefined ? ['cyclonedx_1_7'] : [payload.format];
      let snapshotsCreated = 0;
      let totalComponents = 0;
      let notRun = 0;
      let failed = 0;
      let lastFailureReason: string | null = null;
      const at = now();

      for (const format of formats) {
        const result = await runSyft({
          command: config.syftBin,
          target: `dir:${tree}`,
          format,
          home,
          outDir,
          ...(config.timeoutMs === undefined ? {} : { timeoutMs: config.timeoutMs }),
          signal: ctx.signal,
        });
        await ctx.heartbeat();
        if (result.outcome === 'not_run') {
          if (result.reason === 'binary_missing') {
            failed += 1;
            lastFailureReason = 'binary_missing';
          } else {
            notRun += 1;
            lastFailureReason ??= formatEngineReason('syft', result.reason, 'not_run');
          }
          continue;
        }
        if (result.outcome !== 'ok' || result.sbom === undefined) {
          failed += 1;
          lastFailureReason = formatEngineReason(
            'syft',
            result.reason ?? result.outcome,
            'syft_failed'
          );
          continue;
        }
        await persistSbomSnapshot(ctx.db, {
          repoId: repo.id,
          branch,
          commitSha: fetched.commit,
          imageRef: null,
          format: result.sbom.format,
          generator: 'syft',
          generatorVersion: SYFT_VERSION,
          digestSha256: result.sbom.digestSha256,
          componentCount: result.sbom.componentCount,
          licenseSummary: result.sbom.licenseSummary,
          document: result.sbom.document,
          createdAt: at,
        });
        snapshotsCreated += 1;
        totalComponents = result.sbom.componentCount;
      }

      const outcome =
        failed > 0 && snapshotsCreated > 0
          ? 'partial'
          : failed > 0
            ? 'failed'
            : snapshotsCreated > 0
              ? 'ok'
              : 'not_run';
      const partialCoverage = outcome === 'partial' || outcome === 'failed';
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: SBOM_GENERATE,
        repoId: repo.id,
        repoName: repo.name,
        branch,
        engine: 'syft',
        outcome,
        findingsCount: 0,
        failureReason: outcome === 'ok' ? null : lastFailureReason,
        partialCoverage: outcome === 'partial',
        startedAt,
        finishedAt: now(),
      });

      return {
        snapshots_created: snapshotsCreated,
        components: totalComponents,
        not_run: notRun,
        failed,
        partial_coverage: partialCoverage,
        failed_engines: outcome === 'failed' ? ['syft'] : [],
        engine_outcomes: { syft: outcome },
      };
    } catch (error) {
      await recordScanEngineRun(ctx.db, {
        jobId: job.id,
        jobKind: SBOM_GENERATE,
        repoId: repo.id,
        repoName: repo.name,
        branch,
        engine: 'syft',
        outcome: 'failed',
        findingsCount: 0,
        failureReason: safeEngineErrorReason(error, 'syft_failed'),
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
