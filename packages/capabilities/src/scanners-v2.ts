// Wave 2 Scanner Capabilities: SBOM/CBOM snapshots, PQC crypto-agility inventory & TLS probes,
// Cloud/K8s/Host CIS posture accounts/resources/checks, and multi-engine status.
// Exported as `scannersV2Capabilities` for Stage 2 registration in `packages/capabilities/src/index.ts`.

import {
  CLOUD_ENVIRONMENTS,
  CLOUD_EXPOSURES,
  CLOUD_POSTURE_PROVIDERS,
  CLOUD_RESOURCE_KINDS,
  JOB_STATES,
  POSTURE_CHECK_ENGINES,
  POSTURE_CHECK_STATUSES,
  PQC_ASSET_TYPES,
  PQC_PRIMITIVES,
  PQC_STATUSES,
  PQC_TLS_VERDICTS,
  PanoptesError,
  SBOM_FORMATS,
  SBOM_GENERATORS,
  SCANNER_ENGINES,
  SEVERITIES,
  cloudAccountFromRow,
  cloudAccountSchema,
  cloudResourceFromRow,
  cloudResourceSchema,
  postureCheckFromRow,
  postureCheckSchema,
  pqcCryptoAssetFromRow,
  pqcCryptoAssetSchema,
  pqcTlsProbeFromRow,
  pqcTlsProbeSchema,
  sbomSnapshotFromRow,
  sbomSnapshotSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { domainNameSchema } from './domains.js';
import { branchSchema, isWatchableBranch, repoNameSchema } from './repos.js';
import {
  CLOUD_POSTURE_SCAN,
  CODE_SCAN,
  HOST_CIS_SCAN,
  K8S_POSTURE_SCAN,
  NUCLEI_PASSIVE_SCAN,
  PQC_SCAN,
  PQC_TLS_PROBE,
  SBOM_GENERATE,
  SCAN_KINDS,
  enqueueScanJob,
} from './scan-queue.js';

const timeUuidCursor = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

const launchedJobSchema = z.object({
  id: z.guid(),
  kind: z.enum(SCAN_KINDS),
  state: z.enum(JOB_STATES),
  deduplicated: z.boolean(),
});

async function requireActiveAdmin(ctx: HandlerCtx): Promise<void> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
}

/** Job descriptor helpers for Wave 2 scan lanes. */
export function sbomGenerateJob(
  repo: string,
  branch: string,
  format?: 'cyclonedx_1_7' | 'spdx_2_3'
) {
  return {
    kind: SBOM_GENERATE,
    payload: format === undefined ? { repo, branch } : { repo, branch, format },
    dedupe_key: `${SBOM_GENERATE}:${repo}:${branch}${format === undefined ? '' : `:${format}`}`,
    priority: -15,
    lease_seconds: 1_800,
  };
}

export function pqcScanJob(repo: string, branch: string) {
  return {
    kind: PQC_SCAN,
    payload: { repo, branch },
    dedupe_key: `${PQC_SCAN}:${repo}:${branch}`,
    priority: -15,
    lease_seconds: 900,
  };
}

export function pqcTlsProbeJob(domain: string) {
  return {
    kind: PQC_TLS_PROBE,
    payload: { domain },
    dedupe_key: `${PQC_TLS_PROBE}:${domain}`,
    priority: -20,
    lease_seconds: 300,
  };
}

export function cloudPostureJob(cloudAccountId?: string) {
  return {
    kind: CLOUD_POSTURE_SCAN,
    payload: cloudAccountId === undefined ? {} : { cloud_account_id: cloudAccountId },
    dedupe_key:
      cloudAccountId === undefined
        ? `${CLOUD_POSTURE_SCAN}:all`
        : `${CLOUD_POSTURE_SCAN}:${cloudAccountId}`,
    priority: -20,
    lease_seconds: 900,
  };
}

export function k8sPostureJob(
  options: { repo?: string; branch?: string; cloudAccountId?: string } = {}
) {
  if (options.repo !== undefined && options.branch !== undefined) {
    return {
      kind: K8S_POSTURE_SCAN,
      payload: { repo: options.repo, branch: options.branch },
      dedupe_key: `${K8S_POSTURE_SCAN}:${options.repo}:${options.branch}`,
      priority: -20,
      lease_seconds: 900,
    };
  }
  return {
    kind: K8S_POSTURE_SCAN,
    payload:
      options.cloudAccountId === undefined ? {} : { cloud_account_id: options.cloudAccountId },
    dedupe_key:
      options.cloudAccountId === undefined
        ? `${K8S_POSTURE_SCAN}:clusters`
        : `${K8S_POSTURE_SCAN}:${options.cloudAccountId}`,
    priority: -20,
    lease_seconds: 900,
  };
}

export function hostCisJob(cloudAccountId?: string) {
  return {
    kind: HOST_CIS_SCAN,
    payload: cloudAccountId === undefined ? {} : { cloud_account_id: cloudAccountId },
    dedupe_key:
      cloudAccountId === undefined ? `${HOST_CIS_SCAN}:all` : `${HOST_CIS_SCAN}:${cloudAccountId}`,
    priority: -20,
    lease_seconds: 900,
  };
}

export function nucleiPassiveJob(domain: string) {
  return {
    kind: NUCLEI_PASSIVE_SCAN,
    payload: { domain },
    dedupe_key: `${NUCLEI_PASSIVE_SCAN}:${domain}`,
    priority: -30,
    lease_seconds: 600,
  };
}

// ===========================================================================
// 1. SBOM / CBOM Snapshot Capabilities
// ===========================================================================
const sbomSnapshotSummarySchema = sbomSnapshotSchema
  .omit({ document: true })
  .extend({ repo: repoNameSchema.nullable() });

export const sbomSnapshotsList = defineCapability({
  name: 'sbom.snapshots_list',
  title: 'List SBOM and CBOM snapshots',
  description:
    'Lists generated CycloneDX, SPDX, and CBOM snapshots newest first, with component counts, SHA-256 digests, and license summaries. Use sbom.snapshot_get to download the full document.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    format: z.enum(SBOM_FORMATS).optional(),
    generator: z.enum(SBOM_GENERATORS).optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(sbomSnapshotSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select s.id, s.repo_id, s.branch, s.commit_sha, s.image_ref, s.format, s.generator,
             s.generator_version, s.digest_sha256, s.component_count, s.license_summary,
             s.vuln_summary, '{}'::jsonb as document, s.created_at,
             r.name as repo_name,
             to_char(s.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor
      from sbom_snapshots s
      left join repos r on r.id = s.repo_id
      where true
        ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and s.branch = ${input.branch}`}
        ${input.format === undefined ? db`` : db`and s.format = ${input.format}`}
        ${input.generator === undefined ? db`` : db`and s.generator = ${input.generator}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (s.created_at, s.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by s.created_at desc, s.id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => {
      const parsed = sbomSnapshotFromRow(row);
      const meta = z
        .object({
          repo_name: repoNameSchema.nullable(),
          created_at_cursor: z.string(),
        })
        .parse(row);
      const { document: _omitted, ...summary } = parsed;
      void _omitted;
      return { item: { ...summary, repo: meta.repo_name }, cursor: meta.created_at_cursor };
    });

    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

export const sbomSnapshotGet = defineCapability({
  name: 'sbom.snapshot_get',
  title: 'Read an SBOM or CBOM snapshot',
  description:
    'Reads one stored SBOM or CBOM snapshot by id (or the newest snapshot matching a repository and optional branch/format), returning the full CycloneDX or SPDX JSON document as untrusted text.',
  scope: 'read',
  write: false,
  input: z
    .strictObject({
      id: z.guid().optional(),
      repo: repoNameSchema.optional(),
      branch: branchSchema.optional(),
      format: z.enum(SBOM_FORMATS).optional(),
    })
    .refine((v) => v.id !== undefined || v.repo !== undefined, {
      message: 'specify either id or repo',
    }),
  output: sbomSnapshotSchema.extend({ repo: repoNameSchema.nullable() }),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows =
      input.id !== undefined
        ? await db`
            select s.*, r.name as repo_name
            from sbom_snapshots s
            left join repos r on r.id = s.repo_id
            where s.id = ${input.id}`
        : await db`
            select s.*, r.name as repo_name
            from sbom_snapshots s
            join repos r on r.id = s.repo_id
            where r.name = ${input.repo!}
              ${input.branch === undefined ? db`` : db`and s.branch = ${input.branch}`}
              ${input.format === undefined ? db`` : db`and s.format = ${input.format}`}
            order by s.created_at desc, s.id desc
            limit 1`;
    const row = rows[0];
    if (row === undefined) {
      throw new PanoptesError('not_found', 'No SBOM snapshot matches this request.');
    }
    const snapshot = sbomSnapshotFromRow(row);
    const repoName = z.object({ repo_name: repoNameSchema.nullable() }).parse(row).repo_name;
    return { ...snapshot, repo: repoName };
  },
});

export const sbomGenerateRun = defineCapability({
  name: 'sbom.generate_run',
  title: 'Queue an SBOM snapshot generation',
  description:
    'Queues a Syft SBOM generation job (sbom.generate) for one watched repository or every enabled repository. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    format: z.enum(['cyclonedx_1_7', 'spdx_2_3']).optional(),
  }),
  output: z.object({ jobs: z.array(launchedJobSchema) }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const repos = await db<{ name: string; branches: string[]; enabled: boolean }[]>`
      select name, branches, enabled from repos
      where ${input.repo === undefined ? db`enabled` : db`name = ${input.repo}`}
      order by name collate "C"`;
    if (input.repo !== undefined) {
      const named = repos[0];
      if (named === undefined)
        throw new PanoptesError('not_found', 'No watched repository has this name.');
      if (!named.enabled) throw new PanoptesError('conflict', 'This repository is paused.');
    }
    const call = { db, actor: ctx.actor, now: ctx.now() };
    const jobs = [];
    for (const repo of repos) {
      const watchable = repo.branches.filter(isWatchableBranch);
      const branch =
        input.branch !== undefined
          ? repo.branches.includes(input.branch)
            ? input.branch
            : undefined
          : watchable.includes('staging')
            ? 'staging'
            : watchable[0];
      if (branch === undefined) {
        if (input.repo !== undefined) {
          throw new PanoptesError(
            'not_found',
            'The requested branch is not watched on this repository.'
          );
        }
        continue;
      }
      jobs.push(await enqueueScanJob(call, sbomGenerateJob(repo.name, branch, input.format)));
    }
    return { jobs };
  },
});

// ===========================================================================
// 2. PQC Crypto-Agility & TLS Probe Capabilities
// ===========================================================================
export const pqcInventoryList = defineCapability({
  name: 'pqc.inventory_list',
  title: 'List PQC cryptographic inventory assets',
  description:
    'Lists cryptographic algorithms, keys, certificates, JWT profiles, and TLS protocol references discovered in watched repositories, classified against NIST FIPS 203-205 and CNSA 2.0.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    pqc_status: z.enum(PQC_STATUSES).optional(),
    asset_type: z.enum(PQC_ASSET_TYPES).optional(),
    primitive: z.enum(PQC_PRIMITIVES).optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(pqcCryptoAssetSchema.extend({ repo: repoNameSchema.nullable() })),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select a.*, r.name as repo_name,
             to_char(a.observed_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as observed_at_cursor
      from pqc_crypto_assets a
      left join repos r on r.id = a.repo_id
      where true
        ${input.repo === undefined ? db`` : db`and r.name = ${input.repo}`}
        ${input.branch === undefined ? db`` : db`and a.branch = ${input.branch}`}
        ${input.pqc_status === undefined ? db`` : db`and a.pqc_status = ${input.pqc_status}`}
        ${input.asset_type === undefined ? db`` : db`and a.asset_type = ${input.asset_type}`}
        ${input.primitive === undefined ? db`` : db`and a.primitive = ${input.primitive}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (a.observed_at, a.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by a.observed_at desc, a.id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => {
      const asset = pqcCryptoAssetFromRow(row);
      const meta = z
        .object({ repo_name: repoNameSchema.nullable(), observed_at_cursor: z.string() })
        .parse(row);
      return { item: { ...asset, repo: meta.repo_name }, cursor: meta.observed_at_cursor };
    });

    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

export const pqcTlsProbesList = defineCapability({
  name: 'pqc.tls_probes_list',
  title: 'List live PQC TLS 1.3 probe results',
  description:
    'Lists live TLS 1.3 post-quantum key-exchange (X25519MLKEM768) and certificate probes newest first, optionally filtered by hostname, CNSA 2.0 verdict, or hybrid negotiation state.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    hostname: domainNameSchema.optional(),
    cnsa2_verdict: z.enum(PQC_TLS_VERDICTS).optional(),
    pqc_hybrid_negotiated: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(pqcTlsProbeSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select p.*,
             to_char(p.probed_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as probed_at_cursor
      from pqc_tls_probes p
      where true
        ${input.hostname === undefined ? db`` : db`and p.hostname = ${input.hostname}`}
        ${input.cnsa2_verdict === undefined ? db`` : db`and p.cnsa2_verdict = ${input.cnsa2_verdict}`}
        ${
          input.pqc_hybrid_negotiated === undefined
            ? db``
            : db`and p.pqc_hybrid_negotiated = ${input.pqc_hybrid_negotiated}`
        }
        ${
          input.cursor === undefined
            ? db``
            : db`and (p.probed_at, p.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by p.probed_at desc, p.id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => ({
      item: pqcTlsProbeFromRow(row),
      cursor: z.object({ probed_at_cursor: z.string() }).parse(row).probed_at_cursor,
    }));

    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

export const pqcSummaryGet = defineCapability({
  name: 'pqc.summary_get',
  title: 'Read PQC crypto-agility readiness summary',
  description:
    'Summarizes codebase CBOM quantum-safety status, latest live TLS 1.3 hybrid key-exchange probe verdicts per hostname, and overall CNSA 2.0 readiness score.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
  }),
  output: z.object({
    total_assets: z.int().min(0),
    by_status: z.object({
      quantum_safe: z.int().min(0),
      hybrid_ready: z.int().min(0),
      vulnerable_2030: z.int().min(0),
      deprecated_now: z.int().min(0),
    }),
    tls_endpoints_probed: z.int().min(0),
    tls_hybrid_ready: z.int().min(0),
    tls_by_verdict: z.object({
      compliant: z.int().min(0),
      hybrid_ready: z.int().min(0),
      classical_only: z.int().min(0),
      legacy_insecure: z.int().min(0),
      error: z.int().min(0),
    }),
    readiness_score: z.int().min(0).max(100),
    cnsa2_milestones: z.object({
      nss_acquisition_gate: z.string(),
      classical_deprecation: z.string(),
      full_enforcement: z.string(),
      federal_target: z.string(),
    }),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const statusRows = await db<{ pqc_status: string; total: number }[]>`
      select a.pqc_status, count(*)::int as total
      from pqc_crypto_assets a
      left join repos r on r.id = a.repo_id
      where ${input.repo === undefined ? db`true` : db`r.name = ${input.repo}`}
      group by a.pqc_status`;

    const byStatus = {
      quantum_safe: 0,
      hybrid_ready: 0,
      vulnerable_2030: 0,
      deprecated_now: 0,
    };
    for (const row of statusRows) {
      if (row.pqc_status in byStatus) {
        byStatus[row.pqc_status as keyof typeof byStatus] = row.total;
      }
    }
    const totalAssets =
      byStatus.quantum_safe +
      byStatus.hybrid_ready +
      byStatus.vulnerable_2030 +
      byStatus.deprecated_now;

    const tlsRows = await db<{ cnsa2_verdict: string; pqc_hybrid_negotiated: boolean }[]>`
      select distinct on (hostname, port) cnsa2_verdict, pqc_hybrid_negotiated
      from pqc_tls_probes
      order by hostname, port, probed_at desc, id desc`;

    const tlsByVerdict = {
      compliant: 0,
      hybrid_ready: 0,
      classical_only: 0,
      legacy_insecure: 0,
      error: 0,
    };
    let tlsHybridReady = 0;
    for (const row of tlsRows) {
      if (row.cnsa2_verdict in tlsByVerdict) {
        tlsByVerdict[row.cnsa2_verdict as keyof typeof tlsByVerdict] += 1;
      }
      if (row.pqc_hybrid_negotiated) tlsHybridReady += 1;
    }

    const readinessScore =
      totalAssets === 0
        ? 100
        : Math.round(
            ((byStatus.quantum_safe * 1.0 +
              byStatus.hybrid_ready * 0.85 +
              byStatus.vulnerable_2030 * 0.35) /
              totalAssets) *
              100
          );

    return {
      total_assets: totalAssets,
      by_status: byStatus,
      tls_endpoints_probed: tlsRows.length,
      tls_hybrid_ready: tlsHybridReady,
      tls_by_verdict: tlsByVerdict,
      readiness_score: readinessScore,
      cnsa2_milestones: {
        nss_acquisition_gate: '2027-01-01',
        classical_deprecation: '2030-12-31',
        full_enforcement: '2031-12-31',
        federal_target: '2035-01-01',
      },
    };
  },
});

export const pqcScanRun = defineCapability({
  name: 'pqc.scan_run',
  title: 'Queue a PQC crypto-agility scan or TLS probe',
  description:
    'Queues pqc.scan for watched repositories and/or pqc.tls_probe for watched domains. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
    domain: domainNameSchema.optional(),
    mode: z.enum(['code', 'tls', 'all']).default('all'),
  }),
  output: z.object({ jobs: z.array(launchedJobSchema) }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const call = { db, actor: ctx.actor, now: ctx.now() };
    const jobs = [];

    if (input.mode === 'code' || input.mode === 'all') {
      const repos = await db<{ name: string; branches: string[]; enabled: boolean }[]>`
        select name, branches, enabled from repos
        where ${input.repo === undefined ? db`enabled` : db`name = ${input.repo}`}
        order by name collate "C"`;
      if (input.repo !== undefined) {
        const named = repos[0];
        if (named === undefined)
          throw new PanoptesError('not_found', 'No watched repository has this name.');
        if (!named.enabled) throw new PanoptesError('conflict', 'This repository is paused.');
      }
      for (const repo of repos) {
        const watchable = repo.branches.filter(isWatchableBranch);
        const branch =
          input.branch !== undefined
            ? repo.branches.includes(input.branch)
              ? input.branch
              : undefined
            : watchable.includes('staging')
              ? 'staging'
              : watchable[0];
        if (branch === undefined) continue;
        jobs.push(await enqueueScanJob(call, pqcScanJob(repo.name, branch)));
      }
    }

    if (input.mode === 'tls' || input.mode === 'all') {
      const domains = await db<{ name: string }[]>`
        select name from domains
        where ${input.domain === undefined ? db`true` : db`name = ${input.domain}`}
        order by name collate "C"`;
      if (input.domain !== undefined && domains[0] === undefined) {
        throw new PanoptesError('not_found', 'No watched domain has this name.');
      }
      for (const dom of domains) {
        jobs.push(await enqueueScanJob(call, pqcTlsProbeJob(dom.name)));
      }
    }

    return { jobs };
  },
});

// ===========================================================================
// 3. Cloud / K8s / Host CIS Posture Capabilities
// ===========================================================================
export const cloudPostureSummaryGet = defineCapability({
  name: 'cloudposture.summary_get',
  title: 'Read cloud, Kubernetes, and host CIS posture summary',
  description:
    'Aggregates registered cloud/K8s/host accounts, discovered resources by exposure and crown-jewel status, and posture check pass/fail counts across CSPM, KSPM, and Host CIS.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    provider: z.enum(CLOUD_POSTURE_PROVIDERS).optional(),
  }),
  output: z.object({
    accounts_total: z.int().min(0),
    accounts_enabled: z.int().min(0),
    resources_total: z.int().min(0),
    resources_public: z.int().min(0),
    resources_crown_jewel: z.int().min(0),
    checks: z.object({
      pass: z.int().min(0),
      fail: z.int().min(0),
      warn: z.int().min(0),
      error: z.int().min(0),
      skipped: z.int().min(0),
    }),
    pass_rate_pct: z.int().min(0).max(100),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const [acct] = await db<{ total: number; enabled: number }[]>`
      select count(*)::int as total, count(*) filter (where enabled)::int as enabled
      from cloud_accounts
      where ${input.provider === undefined ? db`true` : db`provider = ${input.provider}`}`;

    const [res] = await db<{ total: number; pub: number; cj: number }[]>`
      select count(*)::int as total,
             count(*) filter (where exposure = 'public')::int as pub,
             count(*) filter (where crown_jewel)::int as cj
      from cloud_resources
      where ${input.provider === undefined ? db`true` : db`provider = ${input.provider}`}`;

    const checkRows = await db<{ status: string; total: number }[]>`
      select pc.status, count(*)::int as total
      from posture_checks pc
      left join cloud_accounts ca on ca.id = pc.cloud_account_id
      where ${input.provider === undefined ? db`true` : db`ca.provider = ${input.provider}`}
      group by pc.status`;

    const checks = { pass: 0, fail: 0, warn: 0, error: 0, skipped: 0 };
    for (const row of checkRows) {
      if (row.status in checks) {
        checks[row.status as keyof typeof checks] = row.total;
      }
    }
    const evaluated = checks.pass + checks.fail + checks.warn;
    const passRatePct = evaluated === 0 ? 100 : Math.round((checks.pass / evaluated) * 100);

    return {
      accounts_total: acct?.total ?? 0,
      accounts_enabled: acct?.enabled ?? 0,
      resources_total: res?.total ?? 0,
      resources_public: res?.pub ?? 0,
      resources_crown_jewel: res?.cj ?? 0,
      checks,
      pass_rate_pct: passRatePct,
    };
  },
});

export const cloudPostureAccountsList = defineCapability({
  name: 'cloudposture.accounts_list',
  title: 'List cloud, Kubernetes, and host posture accounts',
  description:
    'Lists configured AWS, GCP, Azure, Kubernetes, and authorized SSH host posture targets with their last scan status and timestamps.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    provider: z.enum(CLOUD_POSTURE_PROVIDERS).optional(),
    environment: z.enum(CLOUD_ENVIRONMENTS).optional(),
    enabled: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(cloudAccountSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *,
             to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor
      from cloud_accounts
      where true
        ${input.provider === undefined ? db`` : db`and provider = ${input.provider}`}
        ${input.environment === undefined ? db`` : db`and environment = ${input.environment}`}
        ${input.enabled === undefined ? db`` : db`and enabled = ${input.enabled}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (created_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => ({
      item: cloudAccountFromRow(row),
      cursor: z.object({ created_at_cursor: z.string() }).parse(row).created_at_cursor,
    }));
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

const MAX_SCOPE_CONFIG_BYTES = 16 * 1024;
const FORBIDDEN_SCOPE_KEY_RE =
  /(?:^|[_.-])(password|passwd|secret|token|api_?key|private_?key|access_?key|credential|kubeconfig_data|client_key)(?:$|[_.-])/i;

function containsForbiddenScopeKey(value: unknown, depth = 0): boolean {
  if (depth > 8 || value === null || typeof value !== 'object') return false;
  if (Array.isArray(value)) {
    return value.some((item) => containsForbiddenScopeKey(item, depth + 1));
  }
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    if (FORBIDDEN_SCOPE_KEY_RE.test(k) || containsForbiddenScopeKey(v, depth + 1)) {
      return true;
    }
  }
  return false;
}

const cloudScopeStringList = z.array(storedTextSchema(1, 120)).max(50);

const cloudProviderScopeSchema = z.strictObject({
  regions: cloudScopeStringList.optional(),
  account_alias: storedTextSchema(1, 120).optional(),
  account_id: storedTextSchema(1, 120).optional(),
  project_id: storedTextSchema(1, 120).optional(),
  subscription_id: storedTextSchema(1, 120).optional(),
  resource_groups: cloudScopeStringList.optional(),
  zone_ids: cloudScopeStringList.optional(),
  resources: z.array(jsonObjectSchema).max(200).optional(),
});

const k8sScopeSchema = z.strictObject({
  cluster: storedTextSchema(1, 120).optional(),
  cluster_name: storedTextSchema(1, 120).optional(),
  context: storedTextSchema(1, 120).optional(),
  namespaces: cloudScopeStringList.optional(),
  objects: z.array(jsonObjectSchema).max(200).optional(),
});

const sshHostScopeSchema = z.strictObject({
  host: storedTextSchema(1, 255).optional(),
  hostname: storedTextSchema(1, 255).optional(),
  port: z.int().min(1).max(65535).optional(),
  user: storedTextSchema(1, 64).optional(),
  profile: storedTextSchema(1, 120).optional(),
  snapshot: jsonObjectSchema.optional(),
});

function validateCloudScopeConfig(
  provider: (typeof CLOUD_POSTURE_PROVIDERS)[number],
  rawConfig: Record<string, unknown>
): Record<string, unknown> {
  const bytes = Buffer.byteLength(JSON.stringify(rawConfig), 'utf8');
  if (bytes > MAX_SCOPE_CONFIG_BYTES) {
    throw new PanoptesError(
      'invalid_input',
      'scope_config exceeds the maximum allowed size of 16 KB.'
    );
  }
  if (containsForbiddenScopeKey(rawConfig)) {
    throw new PanoptesError(
      'invalid_input',
      'scope_config must contain non-secret scope metadata only; credentials are never stored here.'
    );
  }
  const schema =
    provider === 'kubernetes'
      ? k8sScopeSchema
      : provider === 'ssh_host'
        ? sshHostScopeSchema
        : cloudProviderScopeSchema;
  const parsed = schema.safeParse(rawConfig);
  if (!parsed.success) {
    throw new PanoptesError(
      'invalid_input',
      `scope_config does not match the allowed schema for provider ${provider}.`
    );
  }
  return parsed.data;
}

export const cloudPostureAccountUpsert = defineCapability({
  name: 'cloudposture.account_upsert',
  title: 'Register or update a cloud posture account',
  description:
    'Creates or updates a read-only AWS, GCP, Azure, Kubernetes, or SSH host posture target in cloud_accounts. Credentials are never stored here; only non-secret scope metadata is saved. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    provider: z.enum(CLOUD_POSTURE_PROVIDERS),
    account_key: identifierSchema,
    display_name: storedTextSchema(1, 160).refine((v) => v.trim().length > 0),
    environment: z.enum(CLOUD_ENVIRONMENTS).default('production'),
    scope_config: jsonObjectSchema.default({}),
    enabled: z.boolean().default(true),
  }),
  output: cloudAccountSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const scopeConfig = validateCloudScopeConfig(input.provider, input.scope_config);
    const now = ctx.now();
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [row] = await ctx.db`
      insert into cloud_accounts
        (provider, account_key, display_name, environment, scope_config, enabled, created_by, created_at, updated_at)
      values
        (${input.provider}, ${input.account_key}, ${input.display_name.trim()}, ${input.environment},
         ${ctx.db.json(scopeConfig)}, ${input.enabled}, ${actorId}, ${now}, ${now})
      on conflict (provider, account_key) do update set
        display_name = excluded.display_name,
        environment = excluded.environment,
        scope_config = excluded.scope_config,
        enabled = excluded.enabled,
        updated_at = excluded.updated_at
      returning *`;
    return cloudAccountFromRow(row);
  },
});

export const cloudPostureResourcesList = defineCapability({
  name: 'cloudposture.resources_list',
  title: 'List cloud, Kubernetes, and host resources',
  description:
    'Lists discovered cloud VMs, storage buckets, IAM principals, security groups, Kubernetes workloads/RBAC, and host resources with exposure and crown-jewel flags.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    cloud_account_id: z.guid().optional(),
    provider: z.enum(CLOUD_POSTURE_PROVIDERS).optional(),
    resource_kind: z.enum(CLOUD_RESOURCE_KINDS).optional(),
    exposure: z.enum(CLOUD_EXPOSURES).optional(),
    crown_jewel: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(cloudResourceSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *,
             to_char(last_seen_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as last_seen_at_cursor
      from cloud_resources
      where true
        ${input.cloud_account_id === undefined ? db`` : db`and cloud_account_id = ${input.cloud_account_id}`}
        ${input.provider === undefined ? db`` : db`and provider = ${input.provider}`}
        ${input.resource_kind === undefined ? db`` : db`and resource_kind = ${input.resource_kind}`}
        ${input.exposure === undefined ? db`` : db`and exposure = ${input.exposure}`}
        ${input.crown_jewel === undefined ? db`` : db`and crown_jewel = ${input.crown_jewel}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (last_seen_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by last_seen_at desc, id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => ({
      item: cloudResourceFromRow(row),
      cursor: z.object({ last_seen_at_cursor: z.string() }).parse(row).last_seen_at_cursor,
    }));
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

export const cloudPostureChecksList = defineCapability({
  name: 'cloudposture.checks_list',
  title: 'List posture check results',
  description:
    'Lists evaluated CSPM, KSPM, Host CIS, Trivy IaC, and OWASP LLM/MCP posture check records newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    cloud_account_id: z.guid().optional(),
    cloud_resource_id: z.guid().optional(),
    repo_id: z.guid().optional(),
    engine: z.enum(POSTURE_CHECK_ENGINES).optional(),
    status: z.enum(POSTURE_CHECK_STATUSES).optional(),
    severity: z.enum(SEVERITIES).optional(),
    limit: pageLimitSchema,
    cursor: timeUuidCursor.optional(),
  }),
  output: pageSchema(postureCheckSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select *,
             to_char(checked_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as checked_at_cursor
      from posture_checks
      where true
        ${input.cloud_account_id === undefined ? db`` : db`and cloud_account_id = ${input.cloud_account_id}`}
        ${input.cloud_resource_id === undefined ? db`` : db`and cloud_resource_id = ${input.cloud_resource_id}`}
        ${input.repo_id === undefined ? db`` : db`and repo_id = ${input.repo_id}`}
        ${input.engine === undefined ? db`` : db`and engine = ${input.engine}`}
        ${input.status === undefined ? db`` : db`and status = ${input.status}`}
        ${input.severity === undefined ? db`` : db`and severity = ${input.severity}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (checked_at, id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by checked_at desc, id desc
      limit ${input.limit + 1}`;

    const entries = rows.map((row) => ({
      item: postureCheckFromRow(row),
      cursor: z.object({ checked_at_cursor: z.string() }).parse(row).checked_at_cursor,
    }));
    return pageFrom(
      entries,
      input.limit,
      (entry) => entry.item,
      (entry) => [entry.cursor, entry.item.id]
    );
  },
});

export const cloudPostureScanRun = defineCapability({
  name: 'cloudposture.scan_run',
  title: 'Queue a cloud, Kubernetes, or host CIS posture scan',
  description:
    'Queues posture.cloud, posture.k8s, or posture.host_cis scan jobs on the scanner queue. Requires an active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    lane: z.enum(['cloud', 'k8s', 'host_cis', 'all']).default('all'),
    cloud_account_id: z.guid().optional(),
    repo: repoNameSchema.optional(),
    branch: branchSchema.optional(),
  }),
  output: z.object({ jobs: z.array(launchedJobSchema) }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const call = { db: ctx.db, actor: ctx.actor, now: ctx.now() };
    const jobs = [];

    if (input.lane === 'cloud' || input.lane === 'all') {
      jobs.push(await enqueueScanJob(call, cloudPostureJob(input.cloud_account_id)));
    }
    if (input.lane === 'k8s' || input.lane === 'all') {
      jobs.push(
        await enqueueScanJob(
          call,
          k8sPostureJob({
            ...(input.repo === undefined ? {} : { repo: input.repo }),
            ...(input.branch === undefined ? {} : { branch: input.branch }),
            ...(input.cloud_account_id === undefined
              ? {}
              : { cloudAccountId: input.cloud_account_id }),
          })
        )
      );
    }
    if (input.lane === 'host_cis' || input.lane === 'all') {
      jobs.push(await enqueueScanJob(call, hostCisJob(input.cloud_account_id)));
    }
    return { jobs };
  },
});

// ===========================================================================
// 4. Multi-Engine Scanner Status Capability
// ===========================================================================
const ENGINE_METADATA: Readonly<
  Record<
    (typeof SCANNER_ENGINES)[number],
    { version: string; license: string; jobKind: (typeof SCAN_KINDS)[number] }
  >
> = {
  opengrep: { version: '2.2.0', license: 'LGPL-2.1', jobKind: CODE_SCAN },
  gitleaks: { version: '8.30.1', license: 'MIT', jobKind: CODE_SCAN },
  kingfisher: { version: '2.23.0', license: 'Apache-2.0', jobKind: CODE_SCAN },
  trivy: { version: '0.77.0', license: 'Apache-2.0', jobKind: CODE_SCAN },
  syft: { version: '1.58.0', license: 'Apache-2.0', jobKind: SBOM_GENERATE },
  osv: { version: '2.8.0', license: 'Apache-2.0', jobKind: CODE_SCAN },
  zizmor: { version: '1.33.1', license: 'MIT', jobKind: CODE_SCAN },
  actionlint: { version: '1.7.12', license: 'MIT', jobKind: CODE_SCAN },
  nuclei_passive: { version: '3.11.1', license: 'MIT', jobKind: NUCLEI_PASSIVE_SCAN },
  pqc: { version: '1.0.0', license: 'MIT', jobKind: PQC_SCAN },
  cloud_posture: { version: '1.0.0', license: 'MIT', jobKind: CLOUD_POSTURE_SCAN },
  k8s_posture: { version: '1.0.0', license: 'MIT', jobKind: K8S_POSTURE_SCAN },
  host_posture: { version: '1.0.0', license: 'MIT', jobKind: HOST_CIS_SCAN },
};

const engineStatusItemSchema = z.object({
  engine: z.enum(SCANNER_ENGINES),
  pinned_version: z.string(),
  license: z.string(),
  job_kind: z.enum(SCAN_KINDS),
  status: z.enum(['ok', 'failing', 'not_run']),
  last_run_at: z.date().nullable(),
  last_success_at: z.date().nullable(),
  last_job_state: z.enum(JOB_STATES).nullable(),
});

export const scansEnginesStatus = defineCapability({
  name: 'scans.engines_status',
  title: 'Read scanner engines status',
  description:
    'Reports pinned versions, licenses, and last execution status (ok, failing, or not_run) for all bundled scanner binaries and native Panoptes PQC and posture engines.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({}),
  output: z.object({ engines: z.array(engineStatusItemSchema) }),
  async handler(ctx) {
    const { db } = ctx;
    const kinds = [...new Set(Object.values(ENGINE_METADATA).map((m) => m.jobKind))];

    const latestByKind = new Map(
      (
        await db<{ kind: string; state: string; finished_at: Date | null; created_at: Date }[]>`
          select distinct on (kind) kind, state, finished_at, created_at
          from scan_jobs
          where kind = any(${kinds}::text[])
          order by kind, created_at desc, id desc`
      ).map((row) => [row.kind, row])
    );

    const lastSuccessByKind = new Map(
      (
        await db<{ kind: string; finished_at: Date | null }[]>`
          select distinct on (kind) kind, finished_at
          from scan_jobs
          where kind = any(${kinds}::text[]) and state = 'done'
          order by kind, finished_at desc nulls last, id desc`
      ).map((row) => [row.kind, row.finished_at])
    );

    const engines = SCANNER_ENGINES.map((engine) => {
      const meta = ENGINE_METADATA[engine];
      const latest = latestByKind.get(meta.jobKind);
      const lastSuccess = lastSuccessByKind.get(meta.jobKind) ?? null;
      const status: 'ok' | 'failing' | 'not_run' =
        latest === undefined
          ? 'not_run'
          : latest.state === 'failed'
            ? 'failing'
            : lastSuccess !== null
              ? 'ok'
              : 'not_run';
      return {
        engine,
        pinned_version: meta.version,
        license: meta.license,
        job_kind: meta.jobKind,
        status,
        last_run_at: latest?.finished_at ?? latest?.created_at ?? null,
        last_success_at: lastSuccess,
        last_job_state: latest === undefined ? null : z.enum(JOB_STATES).parse(latest.state),
      };
    });

    return { engines };
  },
});

export const scannersV2Capabilities = Object.freeze([
  sbomSnapshotsList,
  sbomSnapshotGet,
  sbomGenerateRun,
  pqcInventoryList,
  pqcTlsProbesList,
  pqcSummaryGet,
  pqcScanRun,
  cloudPostureSummaryGet,
  cloudPostureAccountsList,
  cloudPostureAccountUpsert,
  cloudPostureResourcesList,
  cloudPostureChecksList,
  cloudPostureScanRun,
  scansEnginesStatus,
]);
