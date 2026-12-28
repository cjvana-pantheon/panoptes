// Time-bounded non-remediating interim mitigations (WAF rules, seccomp blocks, firewall rules,
// rate limits) and the deterministic upcoming SLA & expiry digest (`workflow.sla_digest`).
// Interim mitigations NEVER close or suppress findings; they track the real fix until verified.
import {
  EVIDENCE_SOURCE_KINDS,
  INTERIM_MITIGATION_ENGINES,
  INTERIM_MITIGATION_KINDS,
  INTERIM_MITIGATION_MAX_DAYS,
  INTERIM_MITIGATION_MODES,
  MITIGATION_REMEDIATION_STATUSES,
  PanoptesError,
  SEVERITIES,
  VULN_ID_PATTERN,
  interimMitigationFromRow,
  interimMitigationSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { clockPolicySchema, loadClockPolicy } from './clock-policy.js';
import { type Actor, defineCapability, storedTextSchema } from './define.js';
import { isoTimeSchema } from './events.js';

const DAY_MS = 24 * 60 * 60 * 1000;
const HOUR_MS = 60 * 60 * 1000;
const DIGEST_LIST_CAP = 25;

const trimmedText = (min: number, max: number) =>
  storedTextSchema(min, max).refine((v) => v.trim().length >= min, {
    message: `must contain at least ${min} non-whitespace character(s)`,
  });

async function assertActiveAccount(db: TransactionSql, actor: Actor): Promise<string> {
  const actorId = actor.kind === 'account' ? actor.id : null;
  const [acct] = await db<{ active: boolean }[]>`
    select disabled_at is null as active from accounts where id = ${actorId} for share`;
  if (actorId === null || acct?.active !== true) {
    throw new PanoptesError('forbidden', 'active signed-in account required');
  }
  return actorId;
}

function validateMitigationExpiry(parsed: Date, now: Date): Date {
  if (!Number.isFinite(parsed.getTime()) || parsed.getTime() <= now.getTime()) {
    throw new PanoptesError('invalid_input', 'expires_at must be a valid future ISO timestamp');
  }
  if (parsed.getTime() - now.getTime() > INTERIM_MITIGATION_MAX_DAYS * DAY_MS) {
    throw new PanoptesError(
      'invalid_input',
      `interim mitigations are temporary and must expire within ${INTERIM_MITIGATION_MAX_DAYS} days`
    );
  }
  return parsed;
}

function validateEffectiveAt(parsed: Date, expiresAt: Date): Date {
  if (!Number.isFinite(parsed.getTime()) || parsed.getUTCFullYear() < 1970) {
    throw new PanoptesError('invalid_input', 'effective_at must be in or after 1970 UTC');
  }
  if (parsed.getTime() > expiresAt.getTime()) {
    throw new PanoptesError('invalid_input', 'effective_at cannot be after expires_at');
  }
  return parsed;
}

export const mitigationsUpsert = defineCapability({
  name: 'mitigations.upsert',
  title: 'Record or update a temporary interim mitigation',
  description:
    'Tracks a time-bounded interim mitigation (WAF rule, seccomp profile, firewall block, rate ' +
    'limit, or feature flag) linked to an underlying CVE, finding, or case along with the real ' +
    'remediation status and fix reference. Mitigations never close or suppress findings and must ' +
    'expire within 90 days. Changing control_kind, engine, rule_ref, scope, links, or mode clears ' +
    'prior verification evidence so the updated control must be re-verified. Signed-in accounts ' +
    'only; never exposed over MCP.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid().optional(),
    control_kind: z.enum(INTERIM_MITIGATION_KINDS),
    engine: z.enum(INTERIM_MITIGATION_ENGINES),
    rule_ref: trimmedText(1, 300),
    scope: trimmedText(1, 300),
    cve_id: z.string().regex(VULN_ID_PATTERN).nullable().optional(),
    case_id: z.guid().nullable().optional(),
    finding_id: z.guid().nullable().optional(),
    mode: z.enum(['draft', 'dry_run', 'enforcing']).default('draft'),
    remediation_status: z.enum(MITIGATION_REMEDIATION_STATUSES).default('unfixed'),
    remediation_ref: trimmedText(1, 300).nullable().optional(),
    effective_at: isoTimeSchema.nullable().optional(),
    expires_at: isoTimeSchema,
  }),
  output: interimMitigationSchema,
  async handler(ctx, input) {
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    const now = ctx.now();
    const expiresAt = validateMitigationExpiry(input.expires_at, now);

    const cveId = input.cve_id ?? null;
    const caseId = input.case_id ?? null;
    const findingId = input.finding_id ?? null;
    if (cveId === null && caseId === null && findingId === null) {
      throw new PanoptesError(
        'invalid_input',
        'link every interim mitigation to at least one cve_id, case_id, or finding_id'
      );
    }
    if (caseId !== null) {
      const [c] = await ctx.db<{ id: string }[]>`select id from cases where id = ${caseId}::uuid`;
      if (!c) throw new PanoptesError('not_found', 'case not found');
    }
    if (findingId !== null) {
      const [f] = await ctx.db<{ id: string }[]>`
        select id from findings where id = ${findingId}::uuid`;
      if (!f) throw new PanoptesError('not_found', 'finding not found');
    }

    const ruleRef = input.rule_ref.trim();
    const scope = input.scope.trim();

    if (input.id !== undefined) {
      const [existing] = await ctx.db<
        {
          id: string;
          control_kind: string;
          engine: string;
          rule_ref: string;
          scope: string;
          cve_id: string | null;
          case_id: string | null;
          finding_id: string | null;
          mode: string;
          effective_at: Date | null;
        }[]
      >`
        select id, control_kind, engine, rule_ref, scope, cve_id, case_id, finding_id,
               mode, effective_at
        from interim_mitigations
        where id = ${input.id}::uuid
        for update`;
      if (!existing) throw new PanoptesError('not_found', 'interim mitigation not found');
      if (existing.mode === 'retired') {
        throw new PanoptesError('conflict', 'cannot modify a retired interim mitigation');
      }

      const mergedEffectiveAt =
        input.effective_at !== undefined ? input.effective_at : existing.effective_at;
      if (mergedEffectiveAt !== null) validateEffectiveAt(mergedEffectiveAt, expiresAt);

      const materialChanged =
        existing.control_kind !== input.control_kind ||
        existing.engine !== input.engine ||
        existing.rule_ref !== ruleRef ||
        existing.scope !== scope ||
        existing.cve_id !== cveId ||
        existing.case_id !== caseId ||
        existing.finding_id !== findingId ||
        existing.mode !== input.mode ||
        input.mode === 'draft';

      const [updated] = await ctx.db`
        update interim_mitigations
        set control_kind = ${input.control_kind},
            engine = ${input.engine},
            rule_ref = ${ruleRef},
            scope = ${scope},
            cve_id = ${cveId},
            case_id = ${caseId}::uuid,
            finding_id = ${findingId}::uuid,
            mode = ${input.mode},
            remediation_status = ${input.remediation_status},
            remediation_ref = ${input.remediation_ref?.trim() ?? null},
            effective_at = ${mergedEffectiveAt},
            expires_at = ${expiresAt},
            verified_by = case when ${materialChanged}::boolean then null else verified_by end,
            verified_at = case when ${materialChanged}::boolean then null else verified_at end,
            verification_evidence = case when ${materialChanged}::boolean then null else verification_evidence end,
            updated_at = ${now}
        where id = ${input.id}::uuid
        returning *`;
      return interimMitigationFromRow(updated);
    }

    const effectiveAt = input.effective_at ?? null;
    if (effectiveAt !== null) validateEffectiveAt(effectiveAt, expiresAt);

    const [saved] = await ctx.db`
      insert into interim_mitigations (
        control_kind, engine, rule_ref, scope, cve_id, case_id, finding_id, mode,
        remediation_status, remediation_ref, effective_at, expires_at, created_by,
        created_at, updated_at
      )
      values (
        ${input.control_kind}, ${input.engine}, ${ruleRef}, ${scope},
        ${cveId}, ${caseId}::uuid, ${findingId}::uuid, ${input.mode},
        ${input.remediation_status}, ${input.remediation_ref?.trim() ?? null},
        ${effectiveAt}, ${expiresAt}, ${actorId}::uuid, ${now}, ${now}
      )
      returning *`;
    return interimMitigationFromRow(saved);
  },
});

export const mitigationsVerify = defineCapability({
  name: 'mitigations.verify',
  title: 'Record live verification evidence for an interim mitigation',
  description:
    'Records positive-control verification evidence proving that an unexpired interim mitigation ' +
    'is active in dry_run or enforcing mode (for example a verified edge block log or container ' +
    'seccomp check). Does not close or suppress the linked vulnerability. Signed-in accounts only.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    mode: z.enum(['dry_run', 'enforcing']).default('enforcing'),
    effective_at: isoTimeSchema.optional(),
    verification_evidence: trimmedText(3, 2000),
  }),
  output: interimMitigationSchema,
  async handler(ctx, input) {
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    const now = ctx.now();
    const [existing] = await ctx.db<{ id: string; mode: string; expires_at: Date }[]>`
      select id, mode, expires_at from interim_mitigations where id = ${input.id}::uuid for update`;
    if (!existing) throw new PanoptesError('not_found', 'interim mitigation not found');
    if (existing.mode === 'retired') {
      throw new PanoptesError('conflict', 'cannot verify a retired interim mitigation');
    }
    if (existing.expires_at.getTime() <= now.getTime()) {
      throw new PanoptesError(
        'conflict',
        'cannot verify an expired interim mitigation; extend expires_at via mitigations.upsert first'
      );
    }
    const effectiveAt = validateEffectiveAt(input.effective_at ?? now, existing.expires_at);
    const [updated] = await ctx.db`
      update interim_mitigations
      set mode = ${input.mode},
          effective_at = ${effectiveAt},
          verified_by = ${actorId}::uuid,
          verified_at = ${now},
          verification_evidence = ${input.verification_evidence.trim()},
          updated_at = ${now}
      where id = ${input.id}::uuid
      returning *`;
    return interimMitigationFromRow(updated);
  },
});

export const mitigationsRetire = defineCapability({
  name: 'mitigations.retire',
  title: 'Retire an interim mitigation after remediation or replacement',
  description:
    'Retires a temporary mitigation and records final remediation status (typically fix_verified ' +
    'once the real package, OS, or code fix has rolled out). Signed-in accounts only.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    remediation_status: z.enum(MITIGATION_REMEDIATION_STATUSES).default('fix_verified'),
    remediation_ref: trimmedText(1, 300).nullable().optional(),
  }),
  output: interimMitigationSchema,
  async handler(ctx, input) {
    const actorId = await assertActiveAccount(ctx.db, ctx.actor);
    const now = ctx.now();
    const [existing] = await ctx.db<{ id: string; mode: string }[]>`
      select id, mode from interim_mitigations where id = ${input.id}::uuid for update`;
    if (!existing) throw new PanoptesError('not_found', 'interim mitigation not found');
    if (existing.mode === 'retired') {
      throw new PanoptesError('conflict', 'interim mitigation is already retired');
    }
    const [updated] = await ctx.db`
      update interim_mitigations
      set mode = 'retired',
          remediation_status = ${input.remediation_status},
          remediation_ref = coalesce(${input.remediation_ref?.trim() ?? null}, remediation_ref),
          retired_by = ${actorId}::uuid,
          retired_at = ${now},
          updated_at = ${now}
      where id = ${input.id}::uuid
      returning *`;
    return interimMitigationFromRow(updated);
  },
});

const mitigationListItemSchema = interimMitigationSchema.extend({
  needs_real_fix: z.boolean(),
  expired: z.boolean(),
  expiring_soon: z.boolean(),
});

export const mitigationsList = defineCapability({
  name: 'mitigations.list',
  title: 'List temporary interim mitigations and underlying fix status',
  description:
    'Lists time-bounded interim mitigations (WAF rules, seccomp blocks, firewall rules, rate ' +
    'limits) with needs_real_fix, expired, and expiring_soon flags so temporary controls are ' +
    'replaced by real remediations.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    cve_id: z.string().regex(VULN_ID_PATTERN).optional(),
    case_id: z.guid().optional(),
    finding_id: z.guid().optional(),
    mode: z.enum(INTERIM_MITIGATION_MODES).optional(),
    remediation_status: z.enum(MITIGATION_REMEDIATION_STATUSES).optional(),
    unfixed_only: z.boolean().default(false),
    limit: z.int().min(1).max(200).default(50),
  }),
  output: z.object({
    as_of: z.date(),
    needs_real_fix_count: z.int().min(0),
    expired_count: z.int().min(0),
    expiring_soon_count: z.int().min(0),
    items: z.array(mitigationListItemSchema),
  }),
  async handler(ctx, input) {
    const now = ctx.now();
    const soonCutoff = now.getTime() + 7 * DAY_MS;
    const rows = await ctx.db`
      select * from interim_mitigations
      where (${input.cve_id ?? null}::text is null or cve_id = ${input.cve_id ?? null})
        and (${input.case_id ?? null}::uuid is null or case_id = ${input.case_id ?? null}::uuid)
        and (${input.finding_id ?? null}::uuid is null or finding_id = ${input.finding_id ?? null}::uuid)
        and (${input.mode ?? null}::text is null or mode = ${input.mode ?? null})
        and (${input.remediation_status ?? null}::text is null or remediation_status = ${input.remediation_status ?? null})
        and (not ${input.unfixed_only}::boolean or (mode <> 'retired' and remediation_status <> 'fix_verified'))
      order by expires_at asc, id asc
      limit ${input.limit}`;
    const items = rows.map((row) => {
      const parsed = interimMitigationFromRow(row);
      const needsRealFix =
        parsed.mode !== 'retired' && parsed.remediation_status !== 'fix_verified';
      const expired = parsed.mode !== 'retired' && parsed.expires_at.getTime() <= now.getTime();
      const expiringSoon =
        parsed.mode !== 'retired' && !expired && parsed.expires_at.getTime() <= soonCutoff;
      return {
        ...parsed,
        needs_real_fix: needsRealFix,
        expired,
        expiring_soon: expiringSoon,
      };
    });
    return {
      as_of: now,
      needs_real_fix_count: items.filter((i) => i.needs_real_fix).length,
      expired_count: items.filter((i) => i.expired).length,
      expiring_soon_count: items.filter((i) => i.expiring_soon).length,
      items,
    };
  },
});

const digestTicketItemSchema = z.object({
  kind: z.enum(['finding', 'case']),
  id: z.guid(),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  owner_account_id: z.guid().nullable(),
  due_at: z.date(),
});

const digestExceptionItemSchema = z.object({
  id: z.guid(),
  finding_id: z.guid(),
  severity: z.enum(SEVERITIES),
  expires_at: z.date(),
  overdue_awaiting_sweep: z.boolean(),
});

const digestPreservationItemSchema = z.object({
  id: z.guid(),
  case_id: z.guid(),
  source_kind: z.enum(EVIDENCE_SOURCE_KINDS),
  source_ref: untrustedTextSchema,
  retention_expires_at: z.date(),
});

const digestMitigationItemSchema = z.object({
  id: z.guid(),
  control_kind: z.enum(INTERIM_MITIGATION_KINDS),
  rule_ref: untrustedTextSchema,
  cve_id: z.string().nullable(),
  remediation_status: z.enum(MITIGATION_REMEDIATION_STATUSES),
  expires_at: z.date(),
});

export const workflowSlaDigest = defineCapability({
  name: 'workflow.sla_digest',
  title: 'Summarize upcoming SLA deadlines, expiring exceptions, preservations, and mitigations',
  description:
    'Deterministic daily SLA digest aggregating active workflow tickets in disjoint windows ' +
    '(overdue, due in [0, 3d), due in [3d, 7d)), approved risk exceptions (overdue sweep and ' +
    'upcoming <= 30d), requested forensic evidence preservations (already expired and upcoming ' +
    '<= 72h), temporary unfixed interim mitigations (already expired and upcoming <= 14d), and ' +
    'open endpoint credential cases. When owner_account_id is supplied, tickets, exceptions, ' +
    'preservations, and mitigations are filtered to that owner while endpoint credential counts ' +
    'remain org-wide unless owner_handle is also supplied.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    owner_account_id: z.guid().optional(),
    owner_handle: storedTextSchema(1, 160).optional(),
  }),
  output: z.object({
    as_of: z.date(),
    scope: z.object({
      owner_account_id: z.guid().nullable(),
      owner_handle: untrustedTextSchema.nullable(),
      endpoint_creds_org_wide: z.boolean(),
    }),
    clock_policy: clockPolicySchema,
    counts: z.object({
      tickets_overdue: z.int().min(0),
      tickets_due_3d: z.int().min(0),
      tickets_due_3d_to_7d: z.int().min(0),
      exceptions_overdue_sweep: z.int().min(0),
      exceptions_expiring_30d: z.int().min(0),
      preservations_expired: z.int().min(0),
      preservations_expiring_72h: z.int().min(0),
      mitigations_unfixed_expired: z.int().min(0),
      mitigations_unfixed_expiring_14d: z.int().min(0),
      endpoint_creds_overdue: z.int().min(0),
      endpoint_creds_due_7d: z.int().min(0),
    }),
    tickets_overdue: z.array(digestTicketItemSchema),
    tickets_due_3d: z.array(digestTicketItemSchema),
    tickets_due_3d_to_7d: z.array(digestTicketItemSchema),
    exceptions_expiring: z.array(digestExceptionItemSchema),
    preservations_expiring: z.array(digestPreservationItemSchema),
    mitigations_unfixed_expiring: z.array(digestMitigationItemSchema),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const in3d = new Date(now.getTime() + 3 * DAY_MS);
    const in7d = new Date(now.getTime() + 7 * DAY_MS);
    const in14d = new Date(now.getTime() + 14 * DAY_MS);
    const in30d = new Date(now.getTime() + 30 * DAY_MS);
    const in72h = new Date(now.getTime() + 72 * HOUR_MS);

    const ownerId = input.owner_account_id ?? null;
    const ownerHandle = input.owner_handle?.trim() || null;

    const ticketOwnerFilter =
      ownerId === null ? db`` : db`and t.owner_account_id = ${ownerId}::uuid`;
    const excOwnerFilter =
      ownerId === null
        ? db``
        : db`and (e.risk_owner_account_id = ${ownerId}::uuid or f.owner_account_id = ${ownerId}::uuid)`;
    const presOwnerFilter =
      ownerId === null
        ? db``
        : db`and (p.owner_account_id = ${ownerId}::uuid or c.assignee_account_id = ${ownerId}::uuid)`;
    const mitOwnerFilter =
      ownerId === null
        ? db``
        : db`and (m.created_by = ${ownerId}::uuid or c.assignee_account_id = ${ownerId}::uuid or f.owner_account_id = ${ownerId}::uuid)`;
    const credHandleFilter =
      ownerHandle === null ? db`` : db`and lower(owner_handle) = lower(${ownerHandle})`;

    const [
      clockPolicy,
      [ticketCounts],
      overdueTickets,
      due3dTickets,
      due3dTo7dTickets,
      [excCounts],
      expiringExceptions,
      [presCounts],
      expiringPreservations,
      [mitCounts],
      expiringMitigations,
      [credCounts],
    ] = await Promise.all([
      loadClockPolicy(db, null),
      db<{ overdue: number; due_3d: number; due_3d_to_7d: number }[]>`
        select
          count(*) filter (where t.due_at < ${now})::int as overdue,
          count(*) filter (where t.due_at >= ${now} and t.due_at < ${in3d})::int as due_3d,
          count(*) filter (where t.due_at >= ${in3d} and t.due_at < ${in7d})::int as due_3d_to_7d
        from workflow_tickets t
        where t.active and t.due_at is not null ${ticketOwnerFilter}`,
      db<
        {
          kind: 'finding' | 'case';
          id: string;
          title: string;
          severity: (typeof SEVERITIES)[number];
          owner_account_id: string | null;
          due_at: Date;
        }[]
      >`
        select t.kind, t.id, t.title, t.severity, t.owner_account_id, t.due_at
        from workflow_tickets t
        where t.active and t.due_at is not null and t.due_at < ${now} ${ticketOwnerFilter}
        order by t.due_at asc, t.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<
        {
          kind: 'finding' | 'case';
          id: string;
          title: string;
          severity: (typeof SEVERITIES)[number];
          owner_account_id: string | null;
          due_at: Date;
        }[]
      >`
        select t.kind, t.id, t.title, t.severity, t.owner_account_id, t.due_at
        from workflow_tickets t
        where t.active and t.due_at >= ${now} and t.due_at < ${in3d} ${ticketOwnerFilter}
        order by t.due_at asc, t.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<
        {
          kind: 'finding' | 'case';
          id: string;
          title: string;
          severity: (typeof SEVERITIES)[number];
          owner_account_id: string | null;
          due_at: Date;
        }[]
      >`
        select t.kind, t.id, t.title, t.severity, t.owner_account_id, t.due_at
        from workflow_tickets t
        where t.active and t.due_at >= ${in3d} and t.due_at < ${in7d} ${ticketOwnerFilter}
        order by t.due_at asc, t.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<{ overdue_sweep: number; expiring_30d: number }[]>`
        select
          count(*) filter (where e.expires_at <= ${now})::int as overdue_sweep,
          count(*) filter (where e.expires_at > ${now} and e.expires_at <= ${in30d})::int as expiring_30d
        from workflow_exceptions e
        left join findings f on f.id = e.finding_id
        where e.state = 'approved' and e.expires_at is not null ${excOwnerFilter}`,
      db<
        {
          id: string;
          finding_id: string;
          severity: (typeof SEVERITIES)[number];
          expires_at: Date;
        }[]
      >`
        select e.id, e.finding_id, e.severity, e.expires_at
        from workflow_exceptions e
        left join findings f on f.id = e.finding_id
        where e.state = 'approved'
          and e.expires_at is not null
          and e.expires_at > ${now}
          and e.expires_at <= ${in30d}
          ${excOwnerFilter}
        order by e.expires_at asc, e.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<{ expired: number; expiring_72h: number }[]>`
        select
          count(*) filter (where p.retention_expires_at <= ${now})::int as expired,
          count(*) filter (where p.retention_expires_at > ${now} and p.retention_expires_at <= ${in72h})::int as expiring_72h
        from case_evidence_preservations p
        join cases c on c.id = p.case_id
        where p.status = 'requested' ${presOwnerFilter}`,
      db<
        {
          id: string;
          case_id: string;
          source_kind: (typeof EVIDENCE_SOURCE_KINDS)[number];
          source_ref: string;
          retention_expires_at: Date;
        }[]
      >`
        select p.id, p.case_id, p.source_kind, p.source_ref, p.retention_expires_at
        from case_evidence_preservations p
        join cases c on c.id = p.case_id
        where p.status = 'requested'
          and p.retention_expires_at > ${now}
          and p.retention_expires_at <= ${in72h}
          ${presOwnerFilter}
        order by p.retention_expires_at asc, p.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<{ expired: number; expiring_14d: number }[]>`
        select
          count(*) filter (where m.expires_at <= ${now})::int as expired,
          count(*) filter (where m.expires_at > ${now} and m.expires_at <= ${in14d})::int as expiring_14d
        from interim_mitigations m
        left join cases c on c.id = m.case_id
        left join findings f on f.id = m.finding_id
        where m.mode <> 'retired'
          and m.remediation_status <> 'fix_verified'
          ${mitOwnerFilter}`,
      db<
        {
          id: string;
          control_kind: (typeof INTERIM_MITIGATION_KINDS)[number];
          rule_ref: string;
          cve_id: string | null;
          remediation_status: (typeof MITIGATION_REMEDIATION_STATUSES)[number];
          expires_at: Date;
        }[]
      >`
        select m.id, m.control_kind, m.rule_ref, m.cve_id, m.remediation_status, m.expires_at
        from interim_mitigations m
        left join cases c on c.id = m.case_id
        left join findings f on f.id = m.finding_id
        where m.mode <> 'retired'
          and m.remediation_status <> 'fix_verified'
          and m.expires_at > ${now}
          and m.expires_at <= ${in14d}
          ${mitOwnerFilter}
        order by m.expires_at asc, m.id asc
        limit ${DIGEST_LIST_CAP}`,
      db<{ overdue: number; due_7d: number }[]>`
        select
          count(*) filter (where due_at < ${now})::int as overdue,
          count(*) filter (where due_at >= ${now} and due_at < ${in7d})::int as due_7d
        from endpoint_credential_cases
        where status = 'open' and due_at is not null ${credHandleFilter}`,
    ]);

    const mapTicket = (row: (typeof overdueTickets)[number]) => ({
      ...row,
      title: untrusted(row.title),
    });

    return {
      as_of: now,
      scope: {
        owner_account_id: ownerId,
        owner_handle: ownerHandle === null ? null : untrusted(ownerHandle),
        endpoint_creds_org_wide: ownerHandle === null,
      },
      clock_policy: clockPolicy,
      counts: {
        tickets_overdue: ticketCounts?.overdue ?? 0,
        tickets_due_3d: ticketCounts?.due_3d ?? 0,
        tickets_due_3d_to_7d: ticketCounts?.due_3d_to_7d ?? 0,
        exceptions_overdue_sweep: excCounts?.overdue_sweep ?? 0,
        exceptions_expiring_30d: excCounts?.expiring_30d ?? 0,
        preservations_expired: presCounts?.expired ?? 0,
        preservations_expiring_72h: presCounts?.expiring_72h ?? 0,
        mitigations_unfixed_expired: mitCounts?.expired ?? 0,
        mitigations_unfixed_expiring_14d: mitCounts?.expiring_14d ?? 0,
        endpoint_creds_overdue: credCounts?.overdue ?? 0,
        endpoint_creds_due_7d: credCounts?.due_7d ?? 0,
      },
      tickets_overdue: overdueTickets.map(mapTicket),
      tickets_due_3d: due3dTickets.map(mapTicket),
      tickets_due_3d_to_7d: due3dTo7dTickets.map(mapTicket),
      exceptions_expiring: expiringExceptions.map((e) => ({
        ...e,
        overdue_awaiting_sweep: false,
      })),
      preservations_expiring: expiringPreservations.map((p) => ({
        ...p,
        source_ref: untrusted(p.source_ref),
      })),
      mitigations_unfixed_expiring: expiringMitigations.map((m) => ({
        ...m,
        rule_ref: untrusted(m.rule_ref),
      })),
    };
  },
});

export const interimMitigationCapabilities = [
  mitigationsUpsert,
  mitigationsVerify,
  mitigationsRetire,
  mitigationsList,
  workflowSlaDigest,
] as const;
