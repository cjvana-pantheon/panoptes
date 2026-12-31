// PTaaS (Penetration Testing as a Service) Engagement, Multi-Format Report
// Intake, Safe Proof-of-Fix Retest Lifecycle, and Executive Attestation Export.
//
// 100% DEFENSIVE ONLY: proof-of-fix retests ONLY queue existing safe,
// non-destructive Panoptes static/passive/posture scan jobs or record signed
// manual reviewer attestations. Never executes active exploit payloads.

import { createHash } from 'node:crypto';
import {
  FINDING_STATUSES,
  INTAKE_FORMATS,
  PENTEST_ENGAGEMENT_STATUSES,
  PENTEST_METHODOLOGIES,
  PENTEST_RETEST_STATUSES,
  PENTEST_VERIFICATION_MODES,
  PanoptesError,
  SEVERITIES,
  type PentestVerificationMode,
  type Severity,
  isScannerChannel,
  pentestEngagementFromRow,
  pentestEngagementSchema,
  pentestRetestFromRow,
  pentestRetestSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { auditText } from './audit.js';
import { evaluateFindingSla, loadEffectiveSlaMap } from './compliance-v2.js';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { domainNameSchema } from './domains.js';
import { addComment, fileFinding, setStatus } from './findings.js';
import { inspectDocument, reportInput, reportKey } from './intake-document.js';
import { parseExtendedReportDocument } from './intake-parsers-v2.js';
import { repositoryAsset } from './intake.js';
import { branchSchema, repoNameSchema } from './repos.js';
import {
  CLOUD_POSTURE_SCAN,
  CODE_SCAN,
  HOST_CIS_SCAN,
  K8S_POSTURE_SCAN,
  NUCLEI_PASSIVE_SCAN,
  PQC_SCAN,
  PQC_TLS_PROBE,
  SURFACE_CHECK,
  type ScanKind,
  enqueueScanJob,
} from './scan-queue.js';

export const PTAAS_ATTESTATION_NOTE =
  'This report summarizes recorded penetration test findings, remediation SLA adherence, and defensive proof-of-fix retests tracked inside Panoptes. It is an internal remediation record and not an independent third-party certification.';

/**
 * Strictly defensive, non-destructive scan kinds permitted for automated
 * proof-of-fix retests. Active exploitation, fuzzing, or brute-force tools
 * are permanently excluded.
 */
export const SAFE_RETEST_SCAN_KINDS = [
  CODE_SCAN,
  PQC_SCAN,
  PQC_TLS_PROBE,
  SURFACE_CHECK,
  NUCLEI_PASSIVE_SCAN,
  CLOUD_POSTURE_SCAN,
  K8S_POSTURE_SCAN,
  HOST_CIS_SCAN,
] as const;
export type SafeRetestScanKind = (typeof SAFE_RETEST_SCAN_KINDS)[number];

const MODE_ALLOWED_SCAN_KINDS: Readonly<
  Record<Exclude<PentestVerificationMode, 'manual_attestation'>, readonly SafeRetestScanKind[]>
> = Object.freeze({
  static_scan: [CODE_SCAN, PQC_SCAN],
  passive_probe: [SURFACE_CHECK, PQC_TLS_PROBE, NUCLEI_PASSIVE_SCAN],
  posture_check: [CLOUD_POSTURE_SCAN, K8S_POSTURE_SCAN, HOST_CIS_SCAN],
});

const safeTargetString = storedTextSchema(1, 200).refine(
  (v) => v.trim().length > 0 && auditText(v) === v
);
const sha256Schema = z.string().regex(/^[0-9a-f]{64}$/);
const isoDatetimeSchema = z.iso.datetime();

function parseOptionalDate(value: string | null | undefined): Date | null {
  if (value === undefined || value === null) return null;
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw new PanoptesError('invalid_input', 'Invalid ISO timestamp.');
  }
  return date;
}

const engagementCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const ptaasEngagementCreate = defineCapability({
  name: 'ptaas.engagement_create',
  title: 'Create a pentest or security audit engagement',
  description:
    'Registers a new external or internal penetration test, cloud audit, architecture review, or LLM red-team report engagement with target repositories, domains, methodology, and review window.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    title: storedTextSchema(1, 200).refine((v) => v.trim().length > 0),
    vendor_or_team: storedTextSchema(1, 160).refine((v) => v.trim().length > 0),
    methodology: z.enum(PENTEST_METHODOLOGIES),
    scope_summary: storedTextSchema(1, 1000).refine((v) => v.trim().length > 0),
    target_repos: z.array(safeTargetString).max(50).default([]),
    target_domains: z.array(safeTargetString).max(50).default([]),
    status: z.enum(PENTEST_ENGAGEMENT_STATUSES).default('planned'),
    started_at: isoDatetimeSchema.nullable().optional(),
    ended_at: isoDatetimeSchema.nullable().optional(),
  }),
  output: pentestEngagementSchema,
  async handler(ctx, input) {
    const now = ctx.now();
    const startedAt = parseOptionalDate(input.started_at);
    const endedAt = parseOptionalDate(input.ended_at);
    if (startedAt !== null && endedAt !== null && endedAt.getTime() < startedAt.getTime()) {
      throw new PanoptesError('invalid_input', 'ended_at must not precede started_at.');
    }
    const createdBy = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const repos = [...new Set(input.target_repos.map((s) => s.trim()))];
    const domains = [...new Set(input.target_domains.map((s) => s.trim().toLowerCase()))];

    const [saved] = await ctx.db`
      insert into pentest_engagements
        (title, vendor_or_team, methodology, scope_summary, target_repos, target_domains,
         status, started_at, ended_at, created_by, created_at, updated_at)
      values
        (${input.title.trim()}, ${input.vendor_or_team.trim()}, ${input.methodology},
         ${input.scope_summary.trim()}, ${repos}::text[], ${domains}::text[],
         ${input.status}, ${startedAt}, ${endedAt}, ${createdBy}, ${now}, ${now})
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to create pentest engagement.');
    }
    return pentestEngagementFromRow(saved);
  },
});

export const ptaasEngagementsList = defineCapability({
  name: 'ptaas.engagements_list',
  title: 'List pentest and audit engagements',
  description:
    'Lists registered pentest engagements filtered optionally by status or methodology, newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    status: z.enum(PENTEST_ENGAGEMENT_STATUSES).optional(),
    methodology: z.enum(PENTEST_METHODOLOGIES).optional(),
    limit: pageLimitSchema,
    cursor: engagementCursorSchema.optional(),
  }),
  output: pageSchema(pentestEngagementSchema),
  async handler(ctx, input) {
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from pentest_engagements
      where true
        ${input.status === undefined ? ctx.db`` : ctx.db`and status = ${input.status}`}
        ${input.methodology === undefined ? ctx.db`` : ctx.db`and methodology = ${input.methodology}`}
        ${
          afterAt === null
            ? ctx.db``
            : ctx.db`and (created_at, id) < (${afterAt}::timestamptz, ${afterId}::uuid)`
        }
      order by created_at desc, id desc
      limit ${input.limit + 1}`;
    return pageFrom(rows, input.limit, pentestEngagementFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
  },
});

const engagementFindingSummarySchema = z.object({
  id: z.guid(),
  rule_id: z.string(),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  status: z.enum(FINDING_STATUSES),
  asset_key: z.string(),
  first_seen_at: z.date(),
  resolved_at: z.date().nullable(),
  sla_due_at: z.date(),
  sla_breached: z.boolean(),
  sla_at_risk: z.boolean(),
  latest_retest_status: z.enum(PENTEST_RETEST_STATUSES).nullable(),
});

const engagementMetricsSchema = z.object({
  total_findings: z.int().min(0),
  open_findings: z.int().min(0),
  fixed_findings: z.int().min(0),
  accepted_risk_findings: z.int().min(0),
  sla_breached: z.int().min(0),
  sla_at_risk: z.int().min(0),
  retests_total: z.int().min(0),
  retests_verified_fixed: z.int().min(0),
  retests_still_vulnerable: z.int().min(0),
  retests_pending: z.int().min(0),
  by_severity: z.object({
    critical: z.int().min(0),
    high: z.int().min(0),
    medium: z.int().min(0),
    low: z.int().min(0),
    info: z.int().min(0),
  }),
});

const ENGAGEMENT_DETAIL_MAX_FINDINGS = 500;
const ENGAGEMENT_DETAIL_MAX_RETESTS = 500;

async function loadEngagementDetail(
  db: Parameters<typeof loadEffectiveSlaMap>[0],
  engagementId: string,
  now: Date
) {
  const [engRow] = await db`select * from pentest_engagements where id = ${engagementId}`;
  if (!engRow) {
    throw new PanoptesError('not_found', 'No pentest engagement has this ID.');
  }
  const engagement = pentestEngagementFromRow(engRow);
  const slaMap = await loadEffectiveSlaMap(db, null);

  const [findingRows, retestRows] = await Promise.all([
    db<
      {
        id: string;
        rule_id: string;
        title: string;
        severity: Severity;
        status: (typeof FINDING_STATUSES)[number];
        asset_key: string;
        first_seen_at: Date;
        resolved_at: Date | null;
      }[]
    >`
      select f.id, f.rule_id, f.title, f.severity, f.status, a.key as asset_key,
             f.first_seen_at, f.resolved_at
      from findings f
      join assets a on a.id = f.asset_id
      where (f.evidence ? 'engagement_id' and f.evidence ->> 'engagement_id' = ${engagementId})
         or f.id in (select finding_id from pentest_retests where engagement_id = ${engagementId})
      order by array_position(${[...SEVERITIES]}::text[], f.severity) desc, f.first_seen_at asc
      limit ${ENGAGEMENT_DETAIL_MAX_FINDINGS}`,
    db`
      select * from pentest_retests
      where engagement_id = ${engagementId}
      order by requested_at desc, id desc
      limit ${ENGAGEMENT_DETAIL_MAX_RETESTS}`,
  ]);

  const retests = retestRows.map(pentestRetestFromRow);
  const latestRetestByFinding = new Map<string, (typeof PENTEST_RETEST_STATUSES)[number]>();
  for (const r of retests) {
    if (!latestRetestByFinding.has(r.finding_id)) {
      latestRetestByFinding.set(r.finding_id, r.status);
    }
  }

  const bySeverity = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  let openFindings = 0;
  let fixedFindings = 0;
  let acceptedRisk = 0;
  let slaBreached = 0;
  let slaAtRisk = 0;

  const findings = findingRows.map((row) => {
    bySeverity[row.severity] += 1;
    const isResolved =
      row.status === 'fixed' || row.status === 'false_positive' || row.status === 'retired';
    if (row.status === 'fixed') fixedFindings += 1;
    else if (row.status === 'accepted_risk') acceptedRisk += 1;
    else if (!isResolved) openFindings += 1;

    const sla = evaluateFindingSla(row.first_seen_at, row.severity, now, slaMap);
    const breached = !isResolved && row.status !== 'accepted_risk' && sla.breached;
    const atRisk = !isResolved && row.status !== 'accepted_risk' && sla.atRisk;
    if (breached) slaBreached += 1;
    if (atRisk) slaAtRisk += 1;

    return engagementFindingSummarySchema.parse({
      id: row.id,
      rule_id: row.rule_id,
      title: untrusted(row.title),
      severity: row.severity,
      status: row.status,
      asset_key: row.asset_key,
      first_seen_at: row.first_seen_at,
      resolved_at: row.resolved_at,
      sla_due_at: sla.dueAt,
      sla_breached: breached,
      sla_at_risk: atRisk,
      latest_retest_status: latestRetestByFinding.get(row.id) ?? null,
    });
  });

  const metrics = engagementMetricsSchema.parse({
    total_findings: findings.length,
    open_findings: openFindings,
    fixed_findings: fixedFindings,
    accepted_risk_findings: acceptedRisk,
    sla_breached: slaBreached,
    sla_at_risk: slaAtRisk,
    retests_total: retests.length,
    retests_verified_fixed: retests.filter((r) => r.status === 'verified_fixed').length,
    retests_still_vulnerable: retests.filter((r) => r.status === 'still_vulnerable').length,
    retests_pending: retests.filter((r) => r.status === 'requested' || r.status === 'running')
      .length,
    by_severity: bySeverity,
  });

  return { engagement, findings, retests, metrics };
}

export const ptaasEngagementGet = defineCapability({
  name: 'ptaas.engagement_get',
  title: 'Get pentest engagement details, findings, and retests',
  description:
    'Returns one pentest engagement along with its linked findings, live SLA countdown/breach flags, proof-of-fix retests, and aggregate remediation metrics.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    id: z.guid(),
  }),
  output: z.object({
    engagement: pentestEngagementSchema,
    metrics: engagementMetricsSchema,
    findings: z.array(engagementFindingSummarySchema),
    retests: z.array(pentestRetestSchema),
  }),
  async handler(ctx, input) {
    return loadEngagementDetail(ctx.db, input.id, ctx.now());
  },
});

export const ptaasEngagementUpdate = defineCapability({
  name: 'ptaas.engagement_update',
  title: 'Update a pentest engagement',
  description:
    'Updates lifecycle status, scope summary, review dates, vendor/team, or target repositories/domains on an existing pentest engagement.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    id: z.guid(),
    title: storedTextSchema(1, 200)
      .refine((v) => v.trim().length > 0)
      .optional(),
    vendor_or_team: storedTextSchema(1, 160)
      .refine((v) => v.trim().length > 0)
      .optional(),
    methodology: z.enum(PENTEST_METHODOLOGIES).optional(),
    scope_summary: storedTextSchema(1, 1000)
      .refine((v) => v.trim().length > 0)
      .optional(),
    target_repos: z.array(safeTargetString).max(50).optional(),
    target_domains: z.array(safeTargetString).max(50).optional(),
    status: z.enum(PENTEST_ENGAGEMENT_STATUSES).optional(),
    started_at: isoDatetimeSchema.nullable().optional(),
    ended_at: isoDatetimeSchema.nullable().optional(),
  }),
  output: pentestEngagementSchema,
  async handler(ctx, input) {
    const [existing] = await ctx.db`
      select * from pentest_engagements where id = ${input.id} for update`;
    if (!existing) {
      throw new PanoptesError('not_found', 'No pentest engagement has this ID.');
    }
    const current = pentestEngagementFromRow(existing);
    const now = ctx.now();
    const startedAt =
      input.started_at === undefined ? current.started_at : parseOptionalDate(input.started_at);
    const endedAt =
      input.ended_at === undefined ? current.ended_at : parseOptionalDate(input.ended_at);
    if (startedAt !== null && endedAt !== null && endedAt.getTime() < startedAt.getTime()) {
      throw new PanoptesError('invalid_input', 'ended_at must not precede started_at.');
    }
    const nextRepos =
      input.target_repos === undefined
        ? current.target_repos.map((r) => r.text)
        : [...new Set(input.target_repos.map((s) => s.trim()))];
    const nextDomains =
      input.target_domains === undefined
        ? current.target_domains.map((d) => d.text)
        : [...new Set(input.target_domains.map((s) => s.trim().toLowerCase()))];

    const [updated] = await ctx.db`
      update pentest_engagements set
        title = ${input.title?.trim() ?? current.title.text},
        vendor_or_team = ${input.vendor_or_team?.trim() ?? current.vendor_or_team.text},
        methodology = ${input.methodology ?? current.methodology},
        scope_summary = ${input.scope_summary?.trim() ?? current.scope_summary.text},
        target_repos = ${nextRepos}::text[],
        target_domains = ${nextDomains}::text[],
        status = ${input.status ?? current.status},
        started_at = ${startedAt},
        ended_at = ${endedAt},
        updated_at = ${now}
      where id = ${input.id}
      returning *`;
    if (!updated) {
      throw new PanoptesError('internal', 'Failed to update pentest engagement.');
    }
    return pentestEngagementFromRow(updated);
  },
});

export const ptaasReportImport = defineCapability({
  name: 'ptaas.report_import',
  title: 'Import multi-format pentest report into an engagement',
  description:
    'Parses a defensive pentest or scanner report (SARIF, OpenGrep, Burp JSON, OWASP ZAP JSON, Nuclei JSONL, Trivy JSON, CSV, or structured Markdown), records an immutable intake_reports receipt, files source=pentest findings linked to the engagement with SLA due dates, and updates the engagement digest.',
  scope: 'run',
  write: true,
  input: reportInput.extend({
    engagement_id: z.guid(),
  }),
  output: z.object({
    engagement: pentestEngagementSchema,
    intake_report_id: z.guid(),
    format: z.enum(INTAKE_FORMATS),
    channel: untrustedTextSchema,
    digest: sha256Schema,
    reused: z.boolean(),
    imported_count: z.int().min(0),
    created_findings: z.int().min(0),
    skipped: z.int().min(0),
    duplicates: z.int().min(0),
    finding_ids: z.array(z.guid()),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();
    const [engRow] = await db`
      select * from pentest_engagements where id = ${input.engagement_id} for update`;
    if (!engRow) {
      throw new PanoptesError('not_found', 'No pentest engagement has this ID.');
    }
    const engagement = pentestEngagementFromRow(engRow);

    const parsedInput = {
      repository: input.repository,
      workspace: input.workspace,
      branch: input.branch,
      commit_sha: input.commit_sha,
      ...(input.channel === undefined ? {} : { channel: input.channel }),
      report: input.report,
    };
    const plan = inspectDocument(parsedInput);
    const { summary } = plan;
    if (actor.kind !== 'system' && isScannerChannel(summary.channel.text)) {
      throw new PanoptesError('invalid_input', 'Channel name scanner is reserved for the system.');
    }

    // Grab optional sanitized detail metadata when an extended format was parsed.
    const extended = parseExtendedReportDocument(input.report, input.workspace);
    const detailByKey = new Map((extended?.details ?? []).map((d) => [d.key, d]));

    const receiptDigest = reportKey(['ptaas', input.engagement_id, summary.digest]);
    await db`select pg_advisory_xact_lock(hashtextextended(${plan.series}::text, 0))`;
    const [existingReceipt] = await db<{ id: string }[]>`
      select id from intake_reports where digest = ${receiptDigest}`;

    let receiptId: string;
    let reused = false;
    const findingIds: string[] = [];
    let createdFindings = 0;

    if (existingReceipt !== undefined) {
      receiptId = existingReceipt.id;
      reused = true;
      const existingEntries = await db<{ finding_id: string | null }[]>`
        select finding_id from intake_entries
        where report_id = ${receiptId} and finding_id is not null
        order by ordinal`;
      for (const e of existingEntries) {
        if (e.finding_id !== null) findingIds.push(e.finding_id);
      }
    } else {
      const [created] = await db<{ id: string }[]>`
        with prior as (
          select id, created_at from intake_reports
          where repository = ${input.repository} and workspace = ${input.workspace}
            and branch = ${input.branch} and format = ${summary.format}
            and channel = ${summary.channel.text}
          order by created_at desc, id desc limit 1
        )
        insert into intake_reports
          (repository, workspace, branch, commit_sha, format, channel, digest,
           count, skipped, duplicates, actor_kind, actor_id, previous_id, created_at)
        values
          (${input.repository}, ${input.workspace}, ${input.branch}, ${input.commit_sha},
           ${summary.format}, ${summary.channel.text}, ${receiptDigest},
           ${summary.count}, ${summary.skipped}, ${summary.duplicates},
           ${actor.kind}, ${actor.kind === 'system' ? null : actor.id},
           (select id from prior),
           greatest(clock_timestamp(), (select created_at + interval '1 microsecond' from prior)))
        returning id`;
      if (!created) {
        throw new PanoptesError('internal', 'Failed to create intake receipt for pentest import.');
      }
      receiptId = created.id;

      if (plan.items.length > 0) {
        const parent = await repositoryAsset(db, input.repository, now);
        const slaMap = await loadEffectiveSlaMap(db, null);
        const snapshots = [];

        for (const [index, row] of plan.items.entries()) {
          let findingId: string | null = null;
          if (row.kind === 'issue') {
            const detail = detailByKey.get(row.key);
            const sla = evaluateFindingSla(now, row.severity, now, slaMap);
            const ruleId = row.rule.startsWith('pentest:')
              ? row.rule
              : row.rule.startsWith('ci:')
                ? `pentest:${row.rule.slice(3)}`
                : `pentest:${row.rule}`;
            const result = await fileFinding(db, now, {
              source: 'pentest',
              rule_id: ruleId.slice(0, 300),
              asset_key: parent.key,
              anchor: reportKey(['ptaas', input.engagement_id, input.workspace, row.key]),
              title: (detail?.title ?? row.name.text).slice(0, 500),
              severity: row.severity,
              ref: input.branch,
              ...(detail?.description ? { description: detail.description } : {}),
              ...(detail?.remediation ? { remediation: detail.remediation } : {}),
              location: {
                path: row.path.text,
                start_line: row.line,
                branch: input.branch,
                commit: input.commit_sha,
              },
              evidence: {
                engagement_id: input.engagement_id,
                report_id: receiptId,
                format: summary.format,
                repository: input.repository,
                workspace: input.workspace,
                branch: input.branch,
                commit_sha: input.commit_sha,
                sla_due_at: sla.dueAt.toISOString(),
                ...(detail?.cwe ? { cwe: detail.cwe } : {}),
                ...(detail?.external_id ? { external_id: detail.external_id } : {}),
              },
            });
            findingId = result.filed.id;
            findingIds.push(findingId);
            if (result.filed.created) createdFindings += 1;
          }
          snapshots.push({
            report_id: receiptId,
            ordinal: index + 1,
            asset_id: parent.id,
            finding_id: findingId,
            name: row.name.text,
            path: row.path?.text ?? null,
            line: row.line,
            severity: row.severity,
          });
        }
        await db`insert into intake_entries ${db(snapshots)}`;
      }
    }

    const nextStatus =
      (engagement.status === 'planned' || engagement.status === 'in_progress') &&
      findingIds.length > 0
        ? 'remediation'
        : engagement.status;

    const [updatedEng] = await db`
      update pentest_engagements set
        intake_report_id = ${receiptId},
        report_digest_sha256 = ${receiptDigest},
        status = ${nextStatus},
        updated_at = ${now}
      where id = ${input.engagement_id}
      returning *`;
    if (!updatedEng) {
      throw new PanoptesError('internal', 'Failed to link pentest report to engagement.');
    }

    return {
      engagement: pentestEngagementFromRow(updatedEng),
      intake_report_id: receiptId,
      format: summary.format,
      channel: summary.channel,
      digest: receiptDigest,
      reused,
      imported_count: findingIds.length,
      created_findings: createdFindings,
      skipped: summary.skipped,
      duplicates: summary.duplicates,
      finding_ids: findingIds,
    };
  },
});

export const ptaasRetestRequest = defineCapability({
  name: 'ptaas.retest_request',
  title: 'Request a safe proof-of-fix retest',
  description:
    'Creates a proof-of-fix retest request for a finding. For static_scan, passive_probe, or posture_check modes, optionally queues ONLY an allowlisted non-destructive Panoptes scan job; for manual_attestation, creates a reviewer verification slot with zero automated outbound traffic.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    finding_id: z.guid(),
    engagement_id: z.guid().nullable().optional(),
    verification_mode: z.enum(PENTEST_VERIFICATION_MODES),
    scan_kind: z.enum(SAFE_RETEST_SCAN_KINDS).optional(),
    queue_scan: z.boolean().default(true),
    notes: storedTextSchema(1, 1000)
      .refine((v) => v.trim().length > 0)
      .optional(),
  }),
  output: z.object({
    retest: pentestRetestSchema,
    queued_scan_kind: z.enum(SAFE_RETEST_SCAN_KINDS).nullable(),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();

    const [finding] = await db<
      {
        id: string;
        rule_id: string;
        source: string;
        status: (typeof FINDING_STATUSES)[number];
        seen_on: string[];
        location: Record<string, unknown> | null;
        asset_key: string;
        evidence: Record<string, unknown> | null;
      }[]
    >`
      select f.id, f.rule_id, f.source, f.status, f.seen_on, f.location, a.key as asset_key, f.evidence
      from findings f
      join assets a on a.id = f.asset_id
      where f.id = ${input.finding_id}
      for update of f`;
    if (!finding) {
      throw new PanoptesError('not_found', 'No finding has this ID.');
    }
    if (finding.status === 'false_positive') {
      throw new PanoptesError('conflict', 'Cannot request a retest for a false-positive finding.');
    }

    const [activeRetest] = await db<{ id: string }[]>`
      select id from pentest_retests
      where finding_id = ${input.finding_id}
        and status in ('requested', 'running')
      limit 1`;
    if (activeRetest) {
      throw new PanoptesError(
        'conflict',
        'An active proof-of-fix retest is already open for this finding.'
      );
    }

    const inferredEngId =
      typeof finding.evidence?.engagement_id === 'string' &&
      z.guid().safeParse(finding.evidence.engagement_id).success
        ? finding.evidence.engagement_id
        : null;
    const engagementId = input.engagement_id === undefined ? inferredEngId : input.engagement_id;

    let engagementTargets: { target_repos: string[]; target_domains: string[] } | null = null;
    if (engagementId !== null) {
      const [eng] = await db<{ id: string; target_repos: string[]; target_domains: string[] }[]>`
        select id, target_repos, target_domains from pentest_engagements where id = ${engagementId}`;
      if (!eng) {
        throw new PanoptesError('not_found', 'No pentest engagement has this ID.');
      }
      engagementTargets = eng;
    }

    let scanJobId: string | null = null;
    let queuedKind: SafeRetestScanKind | null = null;

    if (input.verification_mode === 'manual_attestation') {
      if (input.scan_kind !== undefined) {
        throw new PanoptesError(
          'invalid_input',
          'manual_attestation retests do not accept an automated scan_kind.'
        );
      }
    } else {
      const allowed = MODE_ALLOWED_SCAN_KINDS[input.verification_mode];
      const chosenKind: SafeRetestScanKind = input.scan_kind ?? allowed[0]!;
      if (!allowed.includes(chosenKind)) {
        throw new PanoptesError(
          'invalid_input',
          `Scan kind ${chosenKind} is not permitted for verification_mode ${input.verification_mode}.`
        );
      }

      if (input.queue_scan) {
        // Automated scan queueing is strictly reserved for active signed-in administrators
        // (never non-admin members, API tokens, or MCP clients) and passes ctx.actor directly.
        if (actor.kind !== 'account' || !actor.scopes.includes('admin')) {
          throw new PanoptesError(
            'forbidden',
            'Queueing automated proof-of-fix scans requires an active administrator account.'
          );
        }
        const [acct] = await db<{ active: boolean }[]>`
          select role = 'admin' and disabled_at is null as active
          from accounts where id = ${actor.id} for share`;
        if (acct?.active !== true) {
          throw new PanoptesError(
            'forbidden',
            'Queueing automated proof-of-fix scans requires an active administrator account.'
          );
        }

        const payload: Record<string, unknown> = {
          ptaas_retest: true,
          finding_id: finding.id,
          ...(engagementId === null ? {} : { engagement_id: engagementId }),
        };

        const candidateRepo = finding.asset_key.startsWith('repo:')
          ? finding.asset_key.slice(5)
          : typeof finding.evidence?.repository === 'string'
            ? finding.evidence.repository
            : engagementTargets?.target_repos[0];

        const resolveRepoAndBranch = async (): Promise<{
          repo: string | null;
          branch: string | null;
        }> => {
          const parsedRepo =
            candidateRepo !== undefined ? repoNameSchema.safeParse(candidateRepo.trim()) : null;
          if (!parsedRepo || !parsedRepo.success) return { repo: null, branch: null };
          const repoName = parsedRepo.data;
          const candidateBranch =
            finding.seen_on[0] ??
            (typeof finding.evidence?.branch === 'string' ? finding.evidence.branch : undefined) ??
            (typeof finding.location?.branch === 'string' ? finding.location.branch : undefined);
          if (candidateBranch !== undefined) {
            const parsedBranch = branchSchema.safeParse(candidateBranch.trim());
            if (parsedBranch.success) return { repo: repoName, branch: parsedBranch.data };
          }
          const [repoRow] = await db<{ branches: string[] }[]>`
          select branches from repos where name = ${repoName}`;
          const fallbackBranch = repoRow?.branches[0];
          if (fallbackBranch !== undefined) {
            const parsedBranch = branchSchema.safeParse(fallbackBranch.trim());
            if (parsedBranch.success) return { repo: repoName, branch: parsedBranch.data };
          }
          return { repo: repoName, branch: null };
        };

        const resolveDomain = (): string | null => {
          const candidates: (string | undefined)[] = [];
          if (finding.asset_key.startsWith('domain:')) {
            candidates.push(finding.asset_key.slice(7));
          } else if (finding.asset_key.startsWith('site:')) {
            const rawSite = finding.asset_key.slice(5);
            const parsedUrl = URL.parse(
              /^https?:\/\//i.test(rawSite) ? rawSite : `https://${rawSite}`
            );
            candidates.push(parsedUrl?.hostname ?? rawSite);
          }
          if (typeof finding.evidence?.domain === 'string') {
            candidates.push(finding.evidence.domain);
          }
          if (
            typeof finding.location?.path === 'string' &&
            finding.location.path.startsWith('endpoint/')
          ) {
            candidates.push(finding.location.path.slice('endpoint/'.length).split('/')[0]);
          }
          if (engagementTargets?.target_domains[0]) {
            candidates.push(engagementTargets.target_domains[0]);
          }
          for (const candidate of candidates) {
            if (!candidate) continue;
            const cleaned = candidate.trim().toLowerCase().replace(/:\d+$/, '');
            const parsed = domainNameSchema.safeParse(cleaned);
            if (parsed.success) return parsed.data;
          }
          return null;
        };

        if (chosenKind === CODE_SCAN || chosenKind === PQC_SCAN) {
          const { repo, branch } = await resolveRepoAndBranch();
          if (repo === null) {
            throw new PanoptesError(
              'invalid_input',
              `Scan kind ${chosenKind} requires a finding linked to a valid repository target.`
            );
          }
          if (chosenKind === CODE_SCAN && branch === null) {
            throw new PanoptesError(
              'invalid_input',
              'code.scan retests require a resolved repository branch.'
            );
          }
          payload.repo = repo;
          if (branch !== null) payload.branch = branch;
        } else if (
          chosenKind === SURFACE_CHECK ||
          chosenKind === PQC_TLS_PROBE ||
          chosenKind === NUCLEI_PASSIVE_SCAN
        ) {
          const domain = resolveDomain();
          if (domain === null) {
            throw new PanoptesError(
              'invalid_input',
              `Scan kind ${chosenKind} requires a valid target domain on the finding or engagement.`
            );
          }
          payload.domain = domain;
        } else if (chosenKind === K8S_POSTURE_SCAN) {
          const { repo, branch } = await resolveRepoAndBranch();
          if (repo !== null) payload.repo = repo;
          if (branch !== null) payload.branch = branch;
          if (
            typeof finding.evidence?.cloud_account_id === 'string' &&
            z.guid().safeParse(finding.evidence.cloud_account_id).success
          ) {
            payload.cloud_account_id = finding.evidence.cloud_account_id;
          }
        } else if (chosenKind === CLOUD_POSTURE_SCAN || chosenKind === HOST_CIS_SCAN) {
          if (
            typeof finding.evidence?.cloud_account_id === 'string' &&
            z.guid().safeParse(finding.evidence.cloud_account_id).success
          ) {
            payload.cloud_account_id = finding.evidence.cloud_account_id;
          }
        }

        const job = await enqueueScanJob(
          { db, actor, now },
          {
            kind: chosenKind as ScanKind,
            payload,
            dedupe_key: `ptaas_retest:${finding.id}:${chosenKind}`,
            priority: 10,
          }
        );
        scanJobId = job.id;
        queuedKind = chosenKind;
      }
    }

    const requestedBy = actor.kind === 'account' ? actor.id : null;
    const summaryText = input.notes?.trim() ?? null;
    const [saved] = await db`
      insert into pentest_retests
        (engagement_id, finding_id, verification_mode, scan_job_id, status,
         requested_by, evidence_summary, requested_at)
      values
        (${engagementId}, ${input.finding_id}, ${input.verification_mode},
         ${scanJobId}, 'requested', ${requestedBy}, ${summaryText}, ${now})
      returning *`;
    if (!saved) {
      throw new PanoptesError('internal', 'Failed to create proof-of-fix retest request.');
    }

    if (engagementId !== null) {
      await db`
        update pentest_engagements
        set status = case when status = 'remediation' then 'retesting' else status end,
            updated_at = ${now}
        where id = ${engagementId}`;
    }

    return {
      retest: pentestRetestFromRow(saved),
      queued_scan_kind: queuedKind,
    };
  },
});

export const ptaasRetestRecord = defineCapability({
  name: 'ptaas.retest_record',
  title: 'Record proof-of-fix retest verification result',
  description:
    'Records the outcome of a proof-of-fix retest (verified_fixed, still_vulnerable, or inconclusive) with a deterministic SHA-256 evidence digest and transitions the linked finding to fixed when verified.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    retest_id: z.guid(),
    status: z.enum(['verified_fixed', 'still_vulnerable', 'inconclusive']),
    evidence_summary: storedTextSchema(1, 2000).refine((v) => v.trim().length > 0),
    evidence_digest_sha256: sha256Schema.optional(),
  }),
  output: z.object({
    retest: pentestRetestSchema,
    finding_status: z.enum(FINDING_STATUSES),
  }),
  async handler(ctx, input) {
    const { db, actor } = ctx;
    const now = ctx.now();

    const [existing] = await db`
      select * from pentest_retests where id = ${input.retest_id} for update`;
    if (!existing) {
      throw new PanoptesError('not_found', 'No proof-of-fix retest has this ID.');
    }
    const current = pentestRetestFromRow(existing);
    if (current.status !== 'requested' && current.status !== 'running') {
      throw new PanoptesError(
        'conflict',
        'This proof-of-fix retest has already reached a terminal state.'
      );
    }

    const [linkedFinding] = await db<
      { id: string; source: string; status: (typeof FINDING_STATUSES)[number] }[]
    >`
      select id, source, status from findings where id = ${current.finding_id} for update`;
    if (!linkedFinding) {
      throw new PanoptesError('not_found', 'Linked finding not found.');
    }
    if (linkedFinding.status === 'false_positive') {
      throw new PanoptesError(
        'conflict',
        'Cannot update a false-positive finding through a proof-of-fix retest.'
      );
    }
    if (linkedFinding.source !== 'pentest' && current.engagement_id === null) {
      throw new PanoptesError(
        'conflict',
        'Only pentest findings or engagement-linked findings can be updated by a PTaaS retest.'
      );
    }

    const trimmedSummary = input.evidence_summary.trim();
    // Always compute the authoritative evidence digest server-side rather than trusting caller input.
    const digest = createHash('sha256')
      .update(
        JSON.stringify({
          retest_id: current.id,
          finding_id: current.finding_id,
          status: input.status,
          evidence_summary: trimmedSummary,
          completed_at: now.toISOString(),
        }),
        'utf8'
      )
      .digest('hex');

    const verifiedBy = actor.kind === 'account' ? actor.id : null;
    const [updatedRetest] = await db`
      update pentest_retests set
        status = ${input.status},
        verified_by = ${verifiedBy},
        evidence_summary = ${trimmedSummary},
        evidence_digest_sha256 = ${digest},
        completed_at = ${now}
      where id = ${input.retest_id}
      returning *`;
    if (!updatedRetest) {
      throw new PanoptesError('internal', 'Failed to update retest result.');
    }

    let findingStatus = linkedFinding.status;
    const receipt = `Evidence digest sha256:${digest}.`;
    if (input.status === 'verified_fixed') {
      findingStatus = 'fixed';
      await setStatus(
        db,
        [linkedFinding.id],
        findingStatus,
        `Proof-of-fix retest ${current.id} verified the fix. ${receipt}`,
        actor,
        now,
        { verifiedAbsentAt: now }
      );
    } else if (input.status === 'still_vulnerable') {
      const result = `Proof-of-fix retest ${current.id} found the issue still present. ${receipt}`;
      if (linkedFinding.status === 'fixed' || linkedFinding.status === 'awaiting_promotion') {
        findingStatus = 'open';
        await setStatus(db, [linkedFinding.id], findingStatus, result, actor, now);
      } else {
        // Triage, an acceptance and a retirement already assume the issue is there. The retest adds
        // evidence to them. It does not undo them or end an exception as a side effect.
        await addComment(db, linkedFinding.id, actor, result, now);
      }
    }

    return {
      retest: pentestRetestFromRow(updatedRetest),
      finding_status: findingStatus,
    };
  },
});

const retestCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const ptaasRetestsList = defineCapability({
  name: 'ptaas.retests_list',
  title: 'List proof-of-fix retests',
  description:
    'Lists proof-of-fix retest requests and outcomes filtered optionally by engagement, finding, status, or verification mode, newest first.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    engagement_id: z.guid().optional(),
    finding_id: z.guid().optional(),
    status: z.enum(PENTEST_RETEST_STATUSES).optional(),
    verification_mode: z.enum(PENTEST_VERIFICATION_MODES).optional(),
    limit: pageLimitSchema,
    cursor: retestCursorSchema.optional(),
  }),
  output: pageSchema(pentestRetestSchema),
  async handler(ctx, input) {
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select *, to_char(requested_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from pentest_retests
      where true
        ${input.engagement_id === undefined ? ctx.db`` : ctx.db`and engagement_id = ${input.engagement_id}`}
        ${input.finding_id === undefined ? ctx.db`` : ctx.db`and finding_id = ${input.finding_id}`}
        ${input.status === undefined ? ctx.db`` : ctx.db`and status = ${input.status}`}
        ${
          input.verification_mode === undefined
            ? ctx.db``
            : ctx.db`and verification_mode = ${input.verification_mode}`
        }
        ${
          afterAt === null
            ? ctx.db``
            : ctx.db`and (requested_at, id) < (${afterAt}::timestamptz, ${afterId}::uuid)`
        }
      order by requested_at desc, id desc
      limit ${input.limit + 1}`;
    return pageFrom(rows, input.limit, pentestRetestFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
  },
});

export const ptaasAttestationExport = defineCapability({
  name: 'ptaas.attestation_export',
  title: 'Export executive pentest attestation and remediation report',
  description:
    'Generates a deterministic, sanitized executive Pentest Attestation and Remediation Report in Markdown or JSON with a SHA-256 content digest, SLA adherence metrics, and proof-of-fix retest trail.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    engagement_id: z.guid(),
    format: z.enum(['markdown', 'json']).default('markdown'),
  }),
  output: z.object({
    engagement_id: z.guid(),
    format: z.enum(['markdown', 'json']),
    filename: z.string(),
    digest_sha256: sha256Schema,
    note: z.string(),
    content: untrustedTextSchema,
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const { engagement, findings, retests, metrics } = await loadEngagementDetail(
      ctx.db,
      input.engagement_id,
      now
    );
    const day = now.toISOString().slice(0, 10);

    let content: string;
    let filename: string;

    if (input.format === 'json') {
      const doc = {
        format: 'panoptes-pentest-attestation-v1',
        generated_at: now.toISOString(),
        note: PTAAS_ATTESTATION_NOTE,
        engagement: {
          id: engagement.id,
          title: engagement.title.text,
          vendor_or_team: engagement.vendor_or_team.text,
          methodology: engagement.methodology,
          status: engagement.status,
          scope_summary: engagement.scope_summary.text,
          target_repos: engagement.target_repos.map((r) => r.text),
          target_domains: engagement.target_domains.map((d) => d.text),
          started_at: engagement.started_at?.toISOString() ?? null,
          ended_at: engagement.ended_at?.toISOString() ?? null,
          report_digest_sha256: engagement.report_digest_sha256,
        },
        metrics,
        findings: findings.map((f) => ({
          id: f.id,
          rule_id: f.rule_id,
          title: f.title.text,
          severity: f.severity,
          status: f.status,
          asset_key: f.asset_key,
          first_seen_at: f.first_seen_at.toISOString(),
          resolved_at: f.resolved_at?.toISOString() ?? null,
          sla_due_at: f.sla_due_at.toISOString(),
          sla_breached: f.sla_breached,
          latest_retest_status: f.latest_retest_status,
        })),
        retests: retests.map((r) => ({
          id: r.id,
          finding_id: r.finding_id,
          verification_mode: r.verification_mode,
          status: r.status,
          evidence_summary: r.evidence_summary?.text ?? null,
          evidence_digest_sha256: r.evidence_digest_sha256,
          requested_at: r.requested_at.toISOString(),
          completed_at: r.completed_at?.toISOString() ?? null,
        })),
      };
      content = `${JSON.stringify(doc, null, 2)}\n`;
      filename = `panoptes-pentest-attestation-${engagement.id.slice(0, 8)}-${day}.json`;
    } else {
      const lines: string[] = [
        `# Pentest Attestation & Remediation Report: ${engagement.title.text}`,
        '',
        `- Generated at: ${now.toISOString()}`,
        `- Engagement ID: ${engagement.id}`,
        `- Assessor / Team: ${engagement.vendor_or_team.text}`,
        `- Methodology: ${engagement.methodology}`,
        `- Status: ${engagement.status}`,
        `- Window: ${engagement.started_at?.toISOString().slice(0, 10) ?? 'unspecified'} to ${engagement.ended_at?.toISOString().slice(0, 10) ?? 'ongoing'}`,
        `- Source Report SHA-256: ${engagement.report_digest_sha256 ?? 'none imported'}`,
        `- Notice: ${PTAAS_ATTESTATION_NOTE}`,
        '',
        '## Scope',
        '',
        engagement.scope_summary.text,
        '',
        `- Target repositories: ${engagement.target_repos.length > 0 ? engagement.target_repos.map((r) => r.text).join(', ') : 'none listed'}`,
        `- Target domains: ${engagement.target_domains.length > 0 ? engagement.target_domains.map((d) => d.text).join(', ') : 'none listed'}`,
        '',
        '## Remediation & SLA Summary',
        '',
        '| Metric | Count |',
        '| --- | ---: |',
        `| Total Findings | ${metrics.total_findings} |`,
        `| Open Findings | ${metrics.open_findings} |`,
        `| Verified Fixed Findings | ${metrics.fixed_findings} |`,
        `| Accepted Risk Findings | ${metrics.accepted_risk_findings} |`,
        `| SLA Breached Findings | ${metrics.sla_breached} |`,
        `| SLA At-Risk Findings | ${metrics.sla_at_risk} |`,
        `| Proof-of-Fix Retests Verified Fixed | ${metrics.retests_verified_fixed} |`,
        `| Proof-of-Fix Retests Still Vulnerable | ${metrics.retests_still_vulnerable} |`,
        `| Proof-of-Fix Retests Pending | ${metrics.retests_pending} |`,
        '',
        '## Findings Register',
        '',
        '| Severity | Status | Rule | Title | SLA Due | SLA Breached | Latest Retest |',
        '| --- | --- | --- | --- | --- | --- | --- |',
      ];
      for (const f of findings) {
        const safeTitle = f.title.text.replaceAll('|', '\\|');
        lines.push(
          `| ${f.severity} | ${f.status} | ${f.rule_id} | ${safeTitle} | ${f.sla_due_at.toISOString().slice(0, 10)} | ${f.sla_breached ? 'yes' : 'no'} | ${f.latest_retest_status ?? 'none'} |`
        );
      }
      lines.push(
        '',
        '## Proof-of-Fix Retest Verification Trail',
        '',
        '| Retest ID | Finding ID | Mode | Status | Completed | Evidence Digest |',
        '| --- | --- | --- | --- | --- | --- |'
      );
      for (const r of retests) {
        lines.push(
          `| ${r.id.slice(0, 8)} | ${r.finding_id.slice(0, 8)} | ${r.verification_mode} | ${r.status} | ${r.completed_at?.toISOString() ?? 'pending'} | ${r.evidence_digest_sha256 ?? 'none'} |`
        );
      }
      lines.push('');
      content = lines.join('\n');
      filename = `panoptes-pentest-attestation-${engagement.id.slice(0, 8)}-${day}.md`;
    }

    const digest = createHash('sha256').update(content, 'utf8').digest('hex');
    return {
      engagement_id: engagement.id,
      format: input.format,
      filename,
      digest_sha256: digest,
      note: PTAAS_ATTESTATION_NOTE,
      content: untrusted(content),
    };
  },
});

export const ptaasCapabilities = [
  ptaasEngagementCreate,
  ptaasEngagementsList,
  ptaasEngagementGet,
  ptaasEngagementUpdate,
  ptaasReportImport,
  ptaasRetestRequest,
  ptaasRetestRecord,
  ptaasRetestsList,
  ptaasAttestationExport,
] as const;
