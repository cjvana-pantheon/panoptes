import { createHash } from 'node:crypto';
import {
  FINDING_STATUSES,
  MITIGATION_KINDS,
  MITIGATION_RULE_MODES,
  PanoptesError,
  REMEDIATION_FOLLOWUP_PRIORITIES,
  REMEDIATION_FOLLOWUP_STATUSES,
  REMEDIATION_KINDS,
  SEVERITIES,
  WAF_PROVIDERS,
  evaluateMitigationLifecycleAlerts,
  isOpenFollowupStatus,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  validateFollowupStatusTransition,
  type FindingStatus,
  type MitigationLifecycleAlert,
  type MitigationRuleMode,
  type RemediationFollowupPriority,
  type RemediationFollowupStatus,
  type Severity,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { writeAudit } from './audit.js';
import { actingAccountId } from './call-events.js';
import { type Actor, defineCapability, jsonObjectSchema } from './define.js';
import { addComment } from './findings.js';

const uuid = z.guid();
const MS_PER_DAY = 86_400_000;
const LIFECYCLE_MITIGATION_LIMIT = 500;
const LIFECYCLE_MITIGATION_MAX_ROWS = 10_000;
const LIFECYCLE_FOLLOWUP_LIMIT = 1_000;
const LIFECYCLE_FOLLOWUP_MAX_ROWS = 20_000;
const LIFECYCLE_ALERT_NOTIFY_LIMIT = 200;
const LIFECYCLE_NOTICE_LOOKUP_CHUNK = 1_000;

const ACTIVE_FINDING_STATUSES = new Set<FindingStatus>(['open', 'triaged', 'awaiting_promotion']);

const WAF_CLEANUP_REMINDER_TEXT =
  'Root-cause remediation is verified fixed while one or more temporary WAF mitigations remain active. Retire and remove the temporary edge rule from your WAF provider.';

function hasControlChar(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

function hasDisallowedMultilineControl(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code === 0x09 || code === 0x0a || code === 0x0d) continue;
    if (code < 0x20 || (code >= 0x7f && code <= 0x9f)) return true;
  }
  return false;
}

function singleLineTextInput(min: number, max: number) {
  return z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine(
      (value) => value.isWellFormed() && !hasControlChar(value),
      'Text must not contain control characters or unpaired surrogates.'
    );
}

function multilineTextInput(min: number, max: number) {
  return z
    .string()
    .trim()
    .min(min)
    .max(max)
    .refine(
      (value) => value.isWellFormed() && !hasDisallowedMultilineControl(value),
      'Text must not contain NUL bytes, non-printable control characters, or unpaired surrogates.'
    );
}

function actorMeta(actor: Actor): { kind: Actor['kind']; id: string | null } {
  return actor.kind === 'system'
    ? { kind: 'system', id: null }
    : { kind: actor.kind, id: actor.id };
}

function normalizeCommentSnippet(raw: string, maxLen: number): string {
  const cleaned = raw.replace(/\s+/g, ' ').trim();
  return cleaned.length <= maxLen ? cleaned : `${cleaned.slice(0, Math.max(1, maxLen - 3))}...`;
}

function deterministicAlertUuid(seed: string): string {
  const bytes = createHash('sha256').update(seed, 'utf8').digest().subarray(0, 16);
  bytes[6] = ((bytes[6] ?? 0) & 0x0f) | 0x50;
  bytes[8] = ((bytes[8] ?? 0) & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function alertEventKey(alert: MitigationLifecycleAlert): string {
  if (alert.kind === 'overdue_remediation_followup') {
    const subject = alert.followup_id ?? alert.mitigation_id ?? alert.finding_id;
    const dueTag = alert.due_or_expires_at ? alert.due_or_expires_at.toISOString() : 'none';
    return deterministicAlertUuid(`mitigation-lifecycle:${alert.kind}:${subject}:${dueTag}`);
  }
  const subject = alert.mitigation_id ?? alert.followup_id ?? alert.finding_id;
  return deterministicAlertUuid(`mitigation-lifecycle:${alert.kind}:${subject}`);
}

export const followupViewSchema = z.object({
  id: uuid,
  finding_id: uuid,
  finding_title: untrustedTextSchema,
  finding_status: z.enum(FINDING_STATUSES),
  finding_severity: z.enum(SEVERITIES),
  mitigation_id: uuid.nullable(),
  mitigation_provider: z.enum(WAF_PROVIDERS).nullable(),
  mitigation_kind: z.enum(MITIGATION_KINDS).nullable(),
  mitigation_rule_mode: z.enum(MITIGATION_RULE_MODES).nullable(),
  mitigation_expires_at: z.date().nullable(),
  title: untrustedTextSchema,
  root_cause_summary: untrustedTextSchema,
  fix_plan: untrustedTextSchema,
  verification_criteria: untrustedTextSchema,
  remediation_kind: z.enum(REMEDIATION_KINDS),
  status: z.enum(REMEDIATION_FOLLOWUP_STATUSES),
  priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES),
  owner_account_id: uuid.nullable(),
  owner_name: untrustedTextSchema.nullable(),
  due_at: z.date(),
  overdue: z.boolean(),
  tracking_ref: untrustedTextSchema.nullable(),
  verification_evidence: untrustedTextSchema.nullable(),
  waf_cleanup_required: z.boolean(),
  waf_cleanup_needed: z.boolean(),
  waf_retired_at: z.date().nullable(),
  completed_at: z.date().nullable(),
  verified_at: z.date().nullable(),
  created_at: z.date(),
  updated_at: z.date(),
});
export type FollowupView = z.output<typeof followupViewSchema>;

const rawFollowupJoinRowSchema = z.object({
  id: uuid,
  finding_id: uuid,
  finding_title: z.string(),
  finding_status: z.enum(FINDING_STATUSES),
  finding_severity: z.enum(SEVERITIES),
  mitigation_id: uuid.nullable(),
  mitigation_provider: z.enum(WAF_PROVIDERS).nullable(),
  mitigation_kind: z.enum(MITIGATION_KINDS).nullable(),
  mitigation_rule_mode: z.enum(MITIGATION_RULE_MODES).nullable(),
  mitigation_expires_at: z.date().nullable(),
  title: z.string(),
  root_cause_summary: z.string(),
  fix_plan: z.string(),
  verification_criteria: z.string(),
  remediation_kind: z.enum(REMEDIATION_KINDS),
  status: z.enum(REMEDIATION_FOLLOWUP_STATUSES),
  priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES),
  owner_account_id: uuid.nullable(),
  owner_name: z.string().nullable(),
  due_at: z.date(),
  tracking_ref: z.string().nullable(),
  verification_evidence: z.record(z.string(), z.unknown()).nullable(),
  waf_cleanup_required: z.boolean(),
  waf_retired_at: z.date().nullable(),
  completed_at: z.date().nullable(),
  verified_at: z.date().nullable(),
  created_at: z.date(),
  updated_at: z.date(),
  has_active_mitigation: z.boolean(),
});

function toFollowupView(rawRow: unknown, at: Date): FollowupView {
  const row = rawFollowupJoinRowSchema.parse(rawRow);
  const overdue = isOpenFollowupStatus(row.status) && row.due_at.getTime() < at.getTime();
  const isFixedOrVerified = row.finding_status === 'fixed' || row.status === 'verified_fixed';
  const wafCleanupNeeded =
    isFixedOrVerified &&
    (row.has_active_mitigation || (row.waf_cleanup_required && row.waf_retired_at === null));

  return followupViewSchema.parse({
    id: row.id,
    finding_id: row.finding_id,
    finding_title: untrusted(row.finding_title),
    finding_status: row.finding_status,
    finding_severity: row.finding_severity,
    mitigation_id: row.mitigation_id,
    mitigation_provider: row.mitigation_provider,
    mitigation_kind: row.mitigation_kind,
    mitigation_rule_mode: row.mitigation_rule_mode,
    mitigation_expires_at: row.mitigation_expires_at,
    title: untrusted(row.title),
    root_cause_summary: untrusted(row.root_cause_summary),
    fix_plan: untrusted(row.fix_plan),
    verification_criteria: untrusted(row.verification_criteria),
    remediation_kind: row.remediation_kind,
    status: row.status,
    priority: row.priority,
    owner_account_id: row.owner_account_id,
    owner_name:
      row.owner_name !== null && row.owner_name.length > 0 ? untrusted(row.owner_name) : null,
    due_at: row.due_at,
    overdue,
    tracking_ref: row.tracking_ref === null ? null : untrusted(row.tracking_ref),
    verification_evidence:
      row.verification_evidence === null ? null : untrustedJson(row.verification_evidence),
    waf_cleanup_required: row.waf_cleanup_required,
    waf_cleanup_needed: wafCleanupNeeded,
    waf_retired_at: row.waf_retired_at,
    completed_at: row.completed_at,
    verified_at: row.verified_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
  });
}

async function loadFollowupViewById(
  db: TransactionSql,
  id: string,
  at: Date
): Promise<FollowupView> {
  const [row] = await db`
    select
      rf.id,
      rf.finding_id,
      f.title as finding_title,
      f.status as finding_status,
      f.severity as finding_severity,
      rf.mitigation_id,
      m.provider as mitigation_provider,
      m.mitigation_kind,
      m.rule_mode as mitigation_rule_mode,
      m.expires_at as mitigation_expires_at,
      rf.title,
      rf.root_cause_summary,
      rf.fix_plan,
      rf.verification_criteria,
      rf.remediation_kind,
      rf.status,
      rf.priority,
      rf.owner_account_id,
      left(owner_acct.display_name, 120) as owner_name,
      rf.due_at,
      rf.tracking_ref,
      rf.verification_evidence,
      rf.waf_cleanup_required,
      rf.waf_retired_at,
      rf.completed_at,
      rf.verified_at,
      rf.created_at,
      rf.updated_at,
      exists (
        select 1
        from finding_mitigations fm
        where fm.finding_id = rf.finding_id
          and fm.rule_mode in ('audit_only', 'enforcing')
      ) as has_active_mitigation
    from remediation_followups rf
    join findings f on f.id = rf.finding_id
    left join finding_mitigations m on m.id = rf.mitigation_id
    left join accounts owner_acct
      on owner_acct.id = rf.owner_account_id and owner_acct.disabled_at is null
    where rf.id = ${id}::uuid`;
  if (!row) throw new PanoptesError('not_found', 'no matching remediation follow-up');
  return toFollowupView(row, at);
}

function cleanupNeededSql(db: TransactionSql) {
  return db`(
    (f.status = 'fixed' or rf.status = 'verified_fixed')
    and (
      exists (
        select 1
        from finding_mitigations fm
        where fm.finding_id = rf.finding_id
          and fm.rule_mode in ('audit_only', 'enforcing')
      )
      or (rf.waf_cleanup_required = true and rf.waf_retired_at is null)
    )
  )`;
}

export const followupsList = defineCapability({
  name: 'followups.list',
  title: 'List remediation follow-ups',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  description:
    'Lists tracked root-cause remediation follow-ups with linked finding state, paired temporary mitigation state, overdue status, and post-fix WAF cleanup indicators. Filter by finding_id, status, owner_account_id, overdue_only, or cleanup_needed_only. Returned titles, summaries, fix plans, owner names, references, and verification evidence are untrusted.',
  input: z.strictObject({
    finding_id: uuid.optional(),
    status: z.enum(REMEDIATION_FOLLOWUP_STATUSES).optional(),
    owner_account_id: uuid.optional(),
    overdue_only: z.boolean().optional(),
    cleanup_needed_only: z.boolean().optional(),
    limit: z.int().min(1).max(100).default(50),
  }),
  output: z.object({
    items: z.array(followupViewSchema),
    open_count: z.int(),
    overdue_count: z.int(),
    waf_cleanup_needed_count: z.int(),
  }),
  async handler({ db, now }, q) {
    const at = now();
    const scopeWhere = db`
      where true
      ${q.finding_id !== undefined ? db`and rf.finding_id = ${q.finding_id}::uuid` : db``}
      ${
        q.owner_account_id !== undefined
          ? db`and rf.owner_account_id = ${q.owner_account_id}::uuid`
          : db``
      }`;

    const cleanupExpr = cleanupNeededSql(db);

    const [rows, [counts]] = await Promise.all([
      db`
        select
          rf.id,
          rf.finding_id,
          f.title as finding_title,
          f.status as finding_status,
          f.severity as finding_severity,
          rf.mitigation_id,
          m.provider as mitigation_provider,
          m.mitigation_kind,
          m.rule_mode as mitigation_rule_mode,
          m.expires_at as mitigation_expires_at,
          rf.title,
          rf.root_cause_summary,
          rf.fix_plan,
          rf.verification_criteria,
          rf.remediation_kind,
          rf.status,
          rf.priority,
          rf.owner_account_id,
          left(owner_acct.display_name, 120) as owner_name,
          rf.due_at,
          rf.tracking_ref,
          rf.verification_evidence,
          rf.waf_cleanup_required,
          rf.waf_retired_at,
          rf.completed_at,
          rf.verified_at,
          rf.created_at,
          rf.updated_at,
          exists (
            select 1
            from finding_mitigations fm
            where fm.finding_id = rf.finding_id
              and fm.rule_mode in ('audit_only', 'enforcing')
          ) as has_active_mitigation
        from remediation_followups rf
        join findings f on f.id = rf.finding_id
        left join finding_mitigations m on m.id = rf.mitigation_id
        left join accounts owner_acct
          on owner_acct.id = rf.owner_account_id and owner_acct.disabled_at is null
        ${scopeWhere}
        ${q.status !== undefined ? db`and rf.status = ${q.status}` : db``}
        ${
          q.overdue_only === true
            ? db`and rf.status not in ('verified_fixed', 'cancelled') and rf.due_at < ${at}::timestamptz`
            : db``
        }
        ${q.cleanup_needed_only === true ? db`and ${cleanupExpr}` : db``}
        order by
          case when rf.status not in ('verified_fixed', 'cancelled') then 0 else 1 end asc,
          case when ${cleanupExpr} then 0 else 1 end asc,
          array_position(${REMEDIATION_FOLLOWUP_PRIORITIES}::text[], rf.priority) asc,
          rf.due_at asc,
          rf.created_at desc,
          rf.id desc
        limit ${q.limit}`,
      db<
        {
          open_count: number;
          overdue_count: number;
          waf_cleanup_needed_count: number;
        }[]
      >`
        select
          count(*) filter (
            where rf.status not in ('verified_fixed', 'cancelled')
          )::int as open_count,
          count(*) filter (
            where rf.status not in ('verified_fixed', 'cancelled')
              and rf.due_at < ${at}::timestamptz
          )::int as overdue_count,
          count(*) filter (where ${cleanupExpr})::int as waf_cleanup_needed_count
        from remediation_followups rf
        join findings f on f.id = rf.finding_id
        ${scopeWhere}`,
    ]);

    return {
      items: rows.map((row) => toFollowupView(row, at)),
      open_count: counts?.open_count ?? 0,
      overdue_count: counts?.overdue_count ?? 0,
      waf_cleanup_needed_count: counts?.waf_cleanup_needed_count ?? 0,
    };
  },
});

export const followupsCreate = defineCapability({
  name: 'followups.create',
  title: 'Create remediation follow-up',
  scope: 'triage',
  write: true,
  mcp: false,
  description:
    'Creates a tracked root-cause remediation follow-up for a finding, optionally linked to a temporary mitigation on the same finding. Tracks root cause, concrete fix plan, verification criteria, owner, due date, and external tracking reference.',
  input: z.strictObject({
    finding_id: uuid,
    mitigation_id: uuid.optional(),
    title: singleLineTextInput(1, 300),
    root_cause_summary: multilineTextInput(1, 4000),
    fix_plan: multilineTextInput(1, 8000),
    verification_criteria: multilineTextInput(1, 4000),
    remediation_kind: z.enum(REMEDIATION_KINDS),
    priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES).default('p1_urgent'),
    owner_account_id: uuid.optional(),
    due_days: z.int().min(1).max(90).default(14),
    tracking_ref: singleLineTextInput(1, 500).optional(),
  }),
  output: z.object({ followup: followupViewSchema }),
  async handler({ db, actor, now }, input) {
    const at = now();
    const creator = actorMeta(actor);

    const [finding] = await db<{ id: string; status: FindingStatus }[]>`
      select id, status from findings where id = ${input.finding_id}::uuid for share`;
    if (!finding) throw new PanoptesError('not_found', 'no matching finding');

    if (input.mitigation_id !== undefined) {
      const [mit] = await db<{ id: string; finding_id: string }[]>`
        select id, finding_id from finding_mitigations
        where id = ${input.mitigation_id}::uuid
        for share`;
      if (!mit) throw new PanoptesError('not_found', 'no matching mitigation');
      if (mit.finding_id !== input.finding_id) {
        throw new PanoptesError('invalid_input', 'mitigation_id must belong to the same finding');
      }
    }

    if (input.owner_account_id !== undefined) {
      const [acct] = await db<{ id: string }[]>`
        select id from accounts
        where id = ${input.owner_account_id}::uuid and disabled_at is null
        for share`;
      if (!acct) throw new PanoptesError('invalid_input', 'choose an active owner account');
    }

    const [activeMit] = await db<{ has_active: boolean }[]>`
      select exists (
        select 1
        from finding_mitigations
        where finding_id = ${input.finding_id}::uuid
          and rule_mode in ('audit_only', 'enforcing')
      ) as has_active`;
    const wafCleanupRequired = finding.status === 'fixed' && activeMit?.has_active === true;
    const dueAt = new Date(at.getTime() + input.due_days * MS_PER_DAY);

    const [inserted] = await db<{ id: string }[]>`
      insert into remediation_followups (
        finding_id,
        mitigation_id,
        title,
        root_cause_summary,
        fix_plan,
        verification_criteria,
        remediation_kind,
        status,
        priority,
        owner_account_id,
        due_at,
        tracking_ref,
        waf_cleanup_required,
        created_by_kind,
        created_by_id,
        created_at,
        updated_at
      )
      values (
        ${input.finding_id}::uuid,
        ${input.mitigation_id ?? null}::uuid,
        ${input.title},
        ${input.root_cause_summary},
        ${input.fix_plan},
        ${input.verification_criteria},
        ${input.remediation_kind},
        'open',
        ${input.priority},
        ${input.owner_account_id ?? null}::uuid,
        ${dueAt}::timestamptz,
        ${input.tracking_ref ?? null},
        ${wafCleanupRequired},
        ${creator.kind},
        ${creator.id}::uuid,
        ${at}::timestamptz,
        ${at}::timestamptz
      )
      returning id`;
    const followupId = uuid.parse(inserted?.id);

    const titleLabel = normalizeCommentSnippet(input.title, 120);
    await addComment(
      db,
      input.finding_id,
      actor,
      `Root-cause remediation follow-up created (${followupId}, kind=${input.remediation_kind}, due ${dueAt.toISOString()}): "${titleLabel}".`,
      at
    );

    const followup = await loadFollowupViewById(db, followupId, at);
    return { followup };
  },
});

export const followupsUpdate = defineCapability({
  name: 'followups.update',
  title: 'Update remediation follow-up',
  scope: 'triage',
  write: true,
  mcp: false,
  description:
    'Updates a root-cause remediation follow-up status, priority, owner, due date, fix plan, verification criteria, tracking reference, or verification evidence. Refuses verified_fixed when verification_evidence marks waf_only true or omits verification evidence on an unfixed finding. Flags waf_cleanup_required and returns waf_cleanup_reminder if temporary WAF mitigations remain active.',
  input: z.strictObject({
    id: uuid,
    status: z.enum(REMEDIATION_FOLLOWUP_STATUSES).optional(),
    priority: z.enum(REMEDIATION_FOLLOWUP_PRIORITIES).optional(),
    owner_account_id: uuid.nullable().optional(),
    due_at: z.iso.datetime({ offset: true }).optional(),
    fix_plan: multilineTextInput(1, 8000).optional(),
    verification_criteria: multilineTextInput(1, 4000).optional(),
    tracking_ref: singleLineTextInput(1, 500).nullable().optional(),
    verification_evidence: jsonObjectSchema.optional(),
  }),
  output: z.object({
    followup: followupViewSchema,
    waf_cleanup_reminder: z.string().nullable(),
  }),
  async handler({ db, actor, now }, input) {
    const at = now();
    const [current] = await db<
      {
        id: string;
        finding_id: string;
        title: string;
        status: RemediationFollowupStatus;
        priority: RemediationFollowupPriority;
        owner_account_id: string | null;
        due_at: Date;
        fix_plan: string;
        verification_criteria: string;
        tracking_ref: string | null;
        verification_evidence: Record<string, unknown> | null;
        waf_cleanup_required: boolean;
        completed_at: Date | null;
        verified_at: Date | null;
        verified_by_account_id: string | null;
        finding_status: FindingStatus;
        finding_verified_absent_at: Date | null;
      }[]
    >`
      select
        rf.id,
        rf.finding_id,
        rf.title,
        rf.status,
        rf.priority,
        rf.owner_account_id,
        rf.due_at,
        rf.fix_plan,
        rf.verification_criteria,
        rf.tracking_ref,
        rf.verification_evidence,
        rf.waf_cleanup_required,
        rf.completed_at,
        rf.verified_at,
        rf.verified_by_account_id,
        f.status as finding_status,
        f.verified_absent_at as finding_verified_absent_at
      from remediation_followups rf
      join findings f on f.id = rf.finding_id
      where rf.id = ${input.id}::uuid
      for update of rf`;
    if (!current) throw new PanoptesError('not_found', 'no matching remediation follow-up');

    if (typeof input.owner_account_id === 'string') {
      const [acct] = await db<{ id: string }[]>`
        select id from accounts
        where id = ${input.owner_account_id}::uuid and disabled_at is null
        for share`;
      if (!acct) throw new PanoptesError('invalid_input', 'choose an active owner account');
    }

    const nextDueAt = input.due_at !== undefined ? new Date(input.due_at) : current.due_at;
    if (!Number.isFinite(nextDueAt.getTime())) {
      throw new PanoptesError('invalid_input', 'due_at must be a valid ISO timestamp');
    }

    const [activeMit] = await db<{ n: number }[]>`
      select count(*)::int as n
      from finding_mitigations
      where finding_id = ${current.finding_id}::uuid
        and rule_mode in ('audit_only', 'enforcing')`;
    const hasActiveMitigation = (activeMit?.n ?? 0) > 0;

    const nextStatus = input.status ?? current.status;
    const nextEvidence =
      input.verification_evidence !== undefined
        ? input.verification_evidence
        : current.verification_evidence;

    if (nextStatus === 'verified_fixed') {
      if (nextEvidence !== null && nextEvidence['waf_only'] === true) {
        throw new PanoptesError(
          'invalid_input',
          'A temporary WAF or edge mitigation cannot verify a root-cause remediation as fixed. Provide code, dependency, or configuration fix verification evidence.'
        );
      }
      const hasNonEmptyEvidence = nextEvidence !== null && Object.keys(nextEvidence).length > 0;
      const findingAlreadyVerified =
        current.finding_status === 'fixed' || current.finding_verified_absent_at !== null;
      if (!hasNonEmptyEvidence && !findingAlreadyVerified) {
        throw new PanoptesError(
          'invalid_input',
          'Marking a remediation follow-up verified_fixed requires non-empty verification_evidence unless the finding is already fixed or verified absent.'
        );
      }
    }

    if (input.status !== undefined) {
      const check = validateFollowupStatusTransition({
        from: current.status,
        to: nextStatus,
        verified_at: nextStatus === 'verified_fixed' ? (current.verified_at ?? at) : undefined,
        verification_evidence: nextEvidence,
        has_active_mitigation: hasActiveMitigation,
        allow_same_state: true,
      });
      if (!check.ok) {
        const isEvidenceError = nextEvidence !== null && nextEvidence['waf_only'] === true;
        throw new PanoptesError(isEvidenceError ? 'invalid_input' : 'conflict', check.message);
      }
    }

    let nextVerifiedAt: Date | null;
    let nextVerifiedByAccountId: string | null;
    let nextCompletedAt: Date | null;
    let nextWafCleanupRequired = current.waf_cleanup_required;

    if (nextStatus === 'verified_fixed') {
      nextVerifiedAt = current.verified_at ?? at;
      nextVerifiedByAccountId = current.verified_by_account_id ?? actingAccountId(actor) ?? null;
      nextCompletedAt = current.completed_at ?? at;
      if (hasActiveMitigation) {
        nextWafCleanupRequired = true;
      }
    } else if (nextStatus === 'cancelled') {
      nextVerifiedAt = null;
      nextVerifiedByAccountId = null;
      nextCompletedAt = current.completed_at ?? at;
    } else {
      nextVerifiedAt = null;
      nextVerifiedByAccountId = null;
      nextCompletedAt = null;
      if (current.finding_status === 'fixed' && hasActiveMitigation) {
        nextWafCleanupRequired = true;
      }
    }

    const nextPriority = input.priority ?? current.priority;
    const nextOwnerAccountId =
      input.owner_account_id !== undefined ? input.owner_account_id : current.owner_account_id;
    const nextFixPlan = input.fix_plan ?? current.fix_plan;
    const nextVerificationCriteria = input.verification_criteria ?? current.verification_criteria;
    const nextTrackingRef =
      input.tracking_ref !== undefined ? input.tracking_ref : current.tracking_ref;

    await db`
      update remediation_followups
      set status = ${nextStatus},
          priority = ${nextPriority},
          owner_account_id = ${nextOwnerAccountId}::uuid,
          due_at = ${nextDueAt}::timestamptz,
          fix_plan = ${nextFixPlan},
          verification_criteria = ${nextVerificationCriteria},
          tracking_ref = ${nextTrackingRef},
          verification_evidence = ${nextEvidence === null ? null : db.json(nextEvidence)}::jsonb,
          waf_cleanup_required = ${nextWafCleanupRequired},
          waf_retired_at = case
            when ${nextStatus === 'verified_fixed' && hasActiveMitigation} then null
            else waf_retired_at
          end,
          completed_at = ${nextCompletedAt}::timestamptz,
          verified_at = ${nextVerifiedAt}::timestamptz,
          verified_by_account_id = ${nextVerifiedByAccountId}::uuid,
          updated_at = ${at}::timestamptz
      where id = ${current.id}::uuid`;

    const wafCleanupReminder =
      nextStatus === 'verified_fixed' && hasActiveMitigation ? WAF_CLEANUP_REMINDER_TEXT : null;

    if (nextStatus !== current.status) {
      const titleLabel = normalizeCommentSnippet(current.title, 120);
      const reminderNote = wafCleanupReminder !== null ? ` ${wafCleanupReminder}` : '';
      await addComment(
        db,
        current.finding_id,
        actor,
        `Root-cause remediation follow-up "${titleLabel}" (${current.id}) transitioned from ${current.status} to ${nextStatus}.${reminderNote}`,
        at
      );
    }

    const followup = await loadFollowupViewById(db, current.id, at);
    return {
      followup,
      waf_cleanup_reminder: wafCleanupReminder,
    };
  },
});

export const remediationFollowupsCapabilities = [
  followupsList,
  followupsCreate,
  followupsUpdate,
] as const;

export interface ProcessMitigationLifecycleOptions {
  readonly mitigationPageSize?: number;
  readonly maxMitigations?: number;
  readonly followupPageSize?: number;
  readonly maxFollowups?: number;
  readonly notifyLimit?: number;
}

function isFollowupVerifiedForCurrentOccurrence(row: {
  status: RemediationFollowupStatus;
  verified_at: Date | null;
  finding_status: FindingStatus;
  finding_reopened_at: Date | null;
  finding_last_seen_at: Date;
}): boolean {
  if (row.status !== 'verified_fixed' || row.verified_at === null) return false;
  if (!ACTIVE_FINDING_STATUSES.has(row.finding_status)) return false;
  const verifiedMs = row.verified_at.getTime();
  if (row.finding_reopened_at !== null && verifiedMs <= row.finding_reopened_at.getTime()) {
    return false;
  }
  if (verifiedMs < row.finding_last_seen_at.getTime()) {
    return false;
  }
  return true;
}

/**
 * Worker lifecycle sweep invoked inside `processWorkflow(db, now)` under the
 * `work:mitigations` advisory transaction lock.
 *
 * Syncs `waf_cleanup_required` for fixed findings (including findings closed by
 * `panoptes_scanner`), evaluates mitigation expiry, overdue remediation follow-ups,
 * unpaired mitigations, and post-fix WAF cleanup alerts using bounded keyset
 * pagination, and emits deduplicated `inbox_notify('workflow', 'finding', ...)` alerts.
 */
export async function processMitigationLifecycle(
  db: TransactionSql,
  at: Date,
  options?: ProcessMitigationLifecycleOptions
): Promise<void> {
  const mitigationPageSize = Math.max(
    1,
    Math.min(LIFECYCLE_MITIGATION_LIMIT, options?.mitigationPageSize ?? LIFECYCLE_MITIGATION_LIMIT)
  );
  const maxMitigations = Math.max(
    mitigationPageSize,
    Math.min(
      LIFECYCLE_MITIGATION_MAX_ROWS,
      options?.maxMitigations ?? LIFECYCLE_MITIGATION_MAX_ROWS
    )
  );
  const followupPageSize = Math.max(
    1,
    Math.min(LIFECYCLE_FOLLOWUP_LIMIT, options?.followupPageSize ?? LIFECYCLE_FOLLOWUP_LIMIT)
  );
  const maxFollowups = Math.max(
    followupPageSize,
    Math.min(LIFECYCLE_FOLLOWUP_MAX_ROWS, options?.maxFollowups ?? LIFECYCLE_FOLLOWUP_MAX_ROWS)
  );
  const notifyLimit = Math.max(
    1,
    Math.min(LIFECYCLE_ALERT_NOTIFY_LIMIT, options?.notifyLimit ?? LIFECYCLE_ALERT_NOTIFY_LIMIT)
  );

  interface LifecycleMitigationRow {
    id: string;
    finding_id: string;
    provider: (typeof WAF_PROVIDERS)[number];
    mitigation_kind: (typeof MITIGATION_KINDS)[number];
    rule_mode: MitigationRuleMode;
    expires_at: Date;
    retired_at: Date | null;
    finding_status: FindingStatus;
    finding_severity: Severity;
  }

  const activeMitigations: LifecycleMitigationRow[] = [];
  let mitigationCursor: { expires_at: Date; id: string } | null = null;
  while (activeMitigations.length < maxMitigations) {
    const batchLimit = Math.min(mitigationPageSize, maxMitigations - activeMitigations.length);
    const page: LifecycleMitigationRow[] = await db<LifecycleMitigationRow[]>`
      select
        m.id,
        m.finding_id,
        m.provider,
        m.mitigation_kind,
        m.rule_mode,
        m.expires_at,
        m.retired_at,
        f.status as finding_status,
        f.severity as finding_severity
      from finding_mitigations m
      join findings f on f.id = m.finding_id
      where m.rule_mode in ('audit_only', 'enforcing')
        ${
          mitigationCursor !== null
            ? db`and (m.expires_at, m.id) > (${mitigationCursor.expires_at}::timestamptz, ${mitigationCursor.id}::uuid)`
            : db``
        }
      order by m.expires_at asc, m.id asc
      limit ${batchLimit}`;
    if (page.length === 0) break;
    activeMitigations.push(...page);
    if (page.length < batchLimit) break;
    const last = page.at(-1)!;
    mitigationCursor = { expires_at: last.expires_at, id: last.id };
  }

  const activeFindingIds = [...new Set(activeMitigations.map((m) => m.finding_id))];
  const fixedActiveFindingIds = [
    ...new Set(
      activeMitigations.filter((m) => m.finding_status === 'fixed').map((m) => m.finding_id)
    ),
  ];

  // Sync waf_cleanup_required for fixed findings with active WAF rules (covers scanner closures).
  if (fixedActiveFindingIds.length > 0) {
    await db`
      update remediation_followups
      set waf_cleanup_required = true,
          waf_retired_at = null,
          updated_at = ${at}::timestamptz
      where finding_id = any(${fixedActiveFindingIds}::uuid[])
        and status <> 'cancelled'
        and (waf_cleanup_required = false or waf_retired_at is not null)`;
  }

  interface LifecycleFollowupRow {
    id: string;
    finding_id: string;
    mitigation_id: string | null;
    status: RemediationFollowupStatus;
    priority: RemediationFollowupPriority;
    due_at: Date;
    waf_cleanup_required: boolean;
    waf_retired_at: Date | null;
    verified_at: Date | null;
    finding_status: FindingStatus;
    finding_reopened_at: Date | null;
    finding_last_seen_at: Date;
  }

  const followupRows: LifecycleFollowupRow[] = [];
  let followupCursor: { due_at: Date; id: string } | null = null;
  while (followupRows.length < maxFollowups) {
    const batchLimit = Math.min(followupPageSize, maxFollowups - followupRows.length);
    const page: LifecycleFollowupRow[] = await db<LifecycleFollowupRow[]>`
      select
        rf.id,
        rf.finding_id,
        rf.mitigation_id,
        rf.status,
        rf.priority,
        rf.due_at,
        rf.waf_cleanup_required,
        rf.waf_retired_at,
        rf.verified_at,
        f.status as finding_status,
        f.reopened_at as finding_reopened_at,
        f.last_seen_at as finding_last_seen_at
      from remediation_followups rf
      join findings f on f.id = rf.finding_id
      where (
          (
            ${activeFindingIds.length > 0 ? db`rf.finding_id = any(${activeFindingIds}::uuid[])` : db`false`}
          )
          or (
            rf.status not in ('verified_fixed', 'cancelled')
            and rf.due_at < ${at}::timestamptz
          )
          or (
            rf.status = 'verified_fixed'
            and rf.waf_cleanup_required = true
            and rf.waf_retired_at is null
          )
        )
        ${
          followupCursor !== null
            ? db`and (rf.due_at, rf.id) > (${followupCursor.due_at}::timestamptz, ${followupCursor.id}::uuid)`
            : db``
        }
      order by rf.due_at asc, rf.id asc
      limit ${batchLimit}`;
    if (page.length === 0) break;
    followupRows.push(...page);
    if (page.length < batchLimit) break;
    const last = page.at(-1)!;
    followupCursor = { due_at: last.due_at, id: last.id };
  }

  // Reconcile follow-ups freshly verified for the current occurrence with the core
  // finding-status guard: allow cleanup reminders when verified_at is fresh (after any
  // reopen and not superseded by a newer sighting), while keeping reopened findings
  // protected from stale pre-reopen verified_fixed rows.
  const freshlyVerifiedFindingIds = new Set<string>();
  const freshlyVerifiedFollowupIds = new Set<string>();
  for (const row of followupRows) {
    if (isFollowupVerifiedForCurrentOccurrence(row)) {
      freshlyVerifiedFindingIds.add(row.finding_id);
      freshlyVerifiedFollowupIds.add(row.id);
    }
  }

  const evalMitigations = activeMitigations.map((m) =>
    freshlyVerifiedFindingIds.has(m.finding_id) ? { ...m, finding_status: null } : m
  );
  const evalFollowups = followupRows.map((rf) => {
    if (freshlyVerifiedFollowupIds.has(rf.id)) {
      return { ...rf, finding_status: null };
    }
    if (freshlyVerifiedFindingIds.has(rf.finding_id)) {
      return {
        ...rf,
        finding_status: null,
        waf_cleanup_required: rf.status === 'verified_fixed' ? false : rf.waf_cleanup_required,
      };
    }
    return rf;
  });

  const evaluation = evaluateMitigationLifecycleAlerts(evalMitigations, evalFollowups, at);
  if (evaluation.alerts.length === 0) return;

  const dedupedAlerts: Array<{
    alert: MitigationLifecycleAlert;
    eventKey: string;
    normalizedKey: string;
  }> = [];
  const seenKeys = new Set<string>();
  for (const alert of evaluation.alerts) {
    const eventKey = alertEventKey(alert);
    const normalizedKey = eventKey.toLowerCase();
    if (seenKeys.has(normalizedKey)) continue;
    seenKeys.add(normalizedKey);
    dedupedAlerts.push({ alert, eventKey, normalizedKey });
  }

  // Filter out already-notified alerts BEFORE applying LIFECYCLE_ALERT_NOTIFY_LIMIT so
  // unnotified alerts beyond the first 200 already-notified items are still delivered in order.
  const pendingAlerts: Array<{ alert: MitigationLifecycleAlert; eventKey: string }> = [];
  for (
    let offset = 0;
    offset < dedupedAlerts.length && pendingAlerts.length < notifyLimit;
    offset += LIFECYCLE_NOTICE_LOOKUP_CHUNK
  ) {
    const chunk = dedupedAlerts.slice(offset, offset + LIFECYCLE_NOTICE_LOOKUP_CHUNK);
    const chunkKeys = chunk.map((entry) => entry.eventKey);
    const existingNotices = await db<{ event_key: string }[]>`
      select event_key
      from inbox_notices
      where kind = 'workflow'
        and event_key = any(${chunkKeys}::uuid[])`;
    const alreadyNotified = new Set(existingNotices.map((row) => row.event_key.toLowerCase()));
    for (const entry of chunk) {
      if (alreadyNotified.has(entry.normalizedKey)) continue;
      pendingAlerts.push({ alert: entry.alert, eventKey: entry.eventKey });
      if (pendingAlerts.length >= notifyLimit) break;
    }
  }

  const systemActor = { kind: 'system' } as const;

  for (const { alert, eventKey } of pendingAlerts) {
    await db`
      select inbox_notify(
        'workflow',
        'finding',
        ${alert.finding_id}::uuid,
        ${eventKey}::uuid,
        ${alert.severity},
        ${at}::timestamptz
      )`;

    await writeAudit(db, {
      actor: systemActor,
      capability: 'mitigations.lifecycle_alert',
      args: {
        alert_kind: alert.kind,
        finding_id: alert.finding_id,
        mitigation_id: alert.mitigation_id,
        followup_id: alert.followup_id,
        severity: alert.severity,
      },
      outcome: 'ok',
      errorCode: null,
    });
  }
}
