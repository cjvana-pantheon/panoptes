import {
  CRITICAL_EXCEPTION_MAX_DAYS,
  EXCEPTION_EXPIRING_SOON_DAYS,
  EXCEPTION_MAX_DAYS,
  EXCEPTION_STATES,
  PanoptesError,
  SEVERITIES,
  type Severity,
  untrusted,
  untrustedTextSchema,
  workflowRecords,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { auditText, writeAudit } from './audit.js';
import { actingAccountId } from './call-events.js';
import {
  type Actor,
  actorAllows,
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
import { addComment, note } from './findings.js';

const record = workflowRecords.workflow_exceptions;
const DAY_MS = 86_400_000;
const REVIEW_WINDOW_MS = 7 * DAY_MS;
const ACTIVE_FINDING_STATUSES = ['open', 'triaged', 'awaiting_promotion'] as const;

export const terms = z.strictObject({
  reason: note,
  days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
});

/**
 * The rows of `workflow_exceptions x` that `actor` may read: administrators the whole register,
 * everyone else and their tokens only what that account asked for.
 */
export function readableExceptionsSql(db: TransactionSql, actor: Actor) {
  return actorAllows(actor, 'admin')
    ? db`true`
    : db`x.requested_by_account_id = ${actingAccountId(actor)}::uuid`;
}

function validateRiskTerms(
  severity: Severity,
  days: number,
  compensatingControls: string | undefined
): string | null {
  const controls = compensatingControls === undefined ? null : compensatingControls.trim();
  if (severity === 'critical') {
    if (days > CRITICAL_EXCEPTION_MAX_DAYS) {
      throw new PanoptesError(
        'invalid_input',
        `critical risk exceptions are limited to ${CRITICAL_EXCEPTION_MAX_DAYS} days`
      );
    }
    if (!controls) {
      throw new PanoptesError(
        'invalid_input',
        'critical risk exceptions require documented compensating controls'
      );
    }
  }
  return controls && controls.length > 0 ? controls : null;
}

async function resolveActiveAccountName(
  db: TransactionSql,
  accountId: string,
  errorCode: 'forbidden' | 'invalid_input',
  message: string
): Promise<string> {
  const [acct] = await db<{ id: string; display_name: string }[]>`
    select id, display_name from accounts where id = ${accountId} and disabled_at is null for share`;
  if (!acct) throw new PanoptesError(errorCode, message);
  return acct.display_name;
}

async function resolveActiveAdmin(db: TransactionSql, accountId: string): Promise<string> {
  const [admin] = await db<{ id: string; display_name: string }[]>`
    select id, display_name from accounts
    where id = ${accountId} and role = 'admin' and disabled_at is null
    for share`;
  if (!admin) throw new PanoptesError('forbidden', 'an active administrator is required');
  return admin.display_name;
}

function daysRemainingUntil(expiresAt: Date | null, at: Date): number | null {
  if (expiresAt === null) return null;
  const diff = expiresAt.getTime() - at.getTime();
  return diff <= 0 ? 0 : Math.ceil(diff / DAY_MS);
}

function summarizeControlsForComment(controls: string | null): string {
  if (!controls) return '';
  const trimmed = controls.trim();
  if (!trimmed) return '';
  const clipped = trimmed.length > 400 ? `${trimmed.slice(0, 397)}...` : trimmed;
  return ` Compensating controls: ${clipped}`;
}

function summarizeOwnerForComment(ownerName: string | null): string {
  if (!ownerName) return '';
  const trimmed = ownerName.trim();
  return trimmed ? ` Risk owner: ${trimmed}.` : '';
}

const ask = defineCapability({
  name: 'workflow.exceptions_request',
  title: 'Request a timed risk exception',
  scope: 'triage',
  write: true,
  description:
    'Propose a bounded formal risk acceptance for any active finding (1 to 30 days with required compensating controls for critical findings; 1 to 90 days otherwise). The finding stays active during review. Requests lapse after seven days.',
  input: z.strictObject({
    ...terms.shape,
    finding_id: z.guid(),
    compensating_controls: note.optional(),
    risk_owner_account_id: z.guid().optional(),
  }),
  output: z.object({ id: z.guid() }),
  async handler({ actor, db, now }, input) {
    const author = actingAccountId(actor);
    if (!author) throw new PanoptesError('forbidden', 'a named requester is required');
    await resolveActiveAccountName(db, author, 'forbidden', 'the requester must be active');
    const riskOwnerId = input.risk_owner_account_id ?? author;
    if (riskOwnerId !== author) {
      await resolveActiveAccountName(
        db,
        riskOwnerId,
        'invalid_input',
        'choose an active risk owner'
      );
    }
    const [item] = await db<{ id: string; status: string; severity: Severity }[]>`
      select id, status, severity from findings
      where id = ${input.finding_id}
        and status in ('open', 'triaged', 'awaiting_promotion')
      for update`;
    if (!item) throw new PanoptesError('invalid_input', 'choose an active finding');
    const severity = z.enum(SEVERITIES).parse(item.severity);
    const controls = validateRiskTerms(severity, input.days, input.compensating_controls);
    const at = now();
    const [row] = await db`
      insert into workflow_exceptions(
        finding_id, initial_status, severity, reason, days,
        requested_at, requested_by_account_id,
        compensating_controls, risk_owner_account_id
      )
      values (
        ${input.finding_id}::uuid, ${item.status}, ${severity}, ${input.reason.trim()}, ${input.days}::int,
        ${at}::timestamptz, ${author}::uuid,
        ${controls}, ${riskOwnerId}::uuid
      )
      on conflict do nothing
      returning id`;
    if (!row) throw new PanoptesError('conflict', 'an exception is already pending or approved');
    const exceptionId = z.guid().parse(row.id);
    await writeAudit(db, {
      actor,
      capability: 'workflow.exception.requested',
      args: {
        finding_id: input.finding_id,
        exception_id: exceptionId,
        severity,
        days: input.days,
        risk_owner_account_id: riskOwnerId,
        has_compensating_controls: controls !== null,
      },
      outcome: 'ok',
      errorCode: null,
    });
    return { id: exceptionId };
  },
});

const accept = defineCapability({
  name: 'workflow.exceptions_accept',
  title: 'Accept risk with a formal exception',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'One-step formal risk acceptance for a signed-in administrator when two-person review (workflow_policy.require_review) is disabled. Enforces bounded expiry (1 to 30 days with required compensating controls for critical findings; 1 to 90 days otherwise), records risk ownership, transitions the finding to accepted_risk, and writes a structured comment and audit event. Rejected when two-person review is enabled.',
  input: z.strictObject({
    finding_id: z.guid(),
    reason: note,
    days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
    compensating_controls: note.optional(),
    risk_owner_account_id: z.guid().optional(),
    review_note: note.optional(),
    expected_severity: z.enum(SEVERITIES).optional(),
  }),
  output: record.schema,
  async handler({ actor, db, now }, input) {
    if (actor.kind !== 'account') {
      throw new PanoptesError('forbidden', 'a signed-in administrator is required');
    }
    const [policy] = await db<{ require_review: boolean }[]>`
      select require_review from workflow_policy for share`;
    if (policy?.require_review !== false) {
      throw new PanoptesError(
        'forbidden',
        'Two-person review is required; request a risk exception for another administrator to approve.'
      );
    }
    const adminName = await resolveActiveAdmin(db, actor.id);
    const riskOwnerId = input.risk_owner_account_id ?? actor.id;
    const riskOwnerName =
      riskOwnerId === actor.id
        ? adminName
        : await resolveActiveAccountName(
            db,
            riskOwnerId,
            'invalid_input',
            'choose an active risk owner'
          );

    const [finding] = await db<{ id: string; status: string; severity: Severity }[]>`
      select id, status, severity from findings where id = ${input.finding_id} for update`;
    if (!finding) throw new PanoptesError('not_found', 'no finding has this id');
    const severity = z.enum(SEVERITIES).parse(finding.severity);
    if (input.expected_severity !== undefined && severity !== input.expected_severity) {
      throw new PanoptesError('conflict', 'refresh the finding and review its severity');
    }
    if (
      !ACTIVE_FINDING_STATUSES.includes(finding.status as (typeof ACTIVE_FINDING_STATUSES)[number])
    ) {
      throw new PanoptesError('conflict', 'only active findings can be accepted as risk');
    }
    const controls = validateRiskTerms(severity, input.days, input.compensating_controls);
    const at = now();
    const expires = new Date(at.getTime() + input.days * DAY_MS);
    const trimmedReason = input.reason.trim();
    const trimmedReviewNote = (input.review_note ?? input.reason).trim();

    const [saved] = await db`
      insert into workflow_exceptions(
        finding_id, state, initial_status, severity, reason, days,
        requested_at, requested_by_account_id,
        reviewed_by_account_id, decided_at, review_note, expires_at,
        compensating_controls, risk_owner_account_id
      )
      values (
        ${input.finding_id}::uuid, 'approved', ${finding.status}, ${severity}, ${trimmedReason}, ${input.days}::int,
        ${at}::timestamptz, ${actor.id}::uuid,
        ${actor.id}::uuid, ${at}::timestamptz, ${trimmedReviewNote}, ${expires}::timestamptz,
        ${controls}, ${riskOwnerId}::uuid
      )
      on conflict do nothing
      returning *`;
    if (!saved) throw new PanoptesError('conflict', 'an exception is already pending or approved');

    await db`
      update findings
      set status = 'accepted_risk', suppressed_reason = ${trimmedReason}, resolved_at = ${at}
      where id = ${input.finding_id}`;

    const item = record.fromRow(saved);
    await addComment(
      db,
      input.finding_id,
      actor,
      `Formal risk exception approved until ${expires.toISOString()} (self-approved under single-admin policy).` +
        summarizeOwnerForComment(riskOwnerName) +
        summarizeControlsForComment(controls),
      at
    );
    await writeAudit(db, {
      actor,
      capability: 'workflow.exception.accepted',
      args: {
        finding_id: input.finding_id,
        exception_id: item.id,
        severity,
        days: input.days,
        risk_owner_account_id: riskOwnerId,
        expires_at: expires.toISOString(),
        self_approved: true,
        has_compensating_controls: controls !== null,
      },
      outcome: 'ok',
      errorCode: null,
    });
    return item;
  },
});

const request = record.schema.extend({
  title: untrustedTextSchema,
  requester: untrustedTextSchema,
  reviewer: untrustedTextSchema.nullable(),
  risk_owner: untrustedTextSchema.nullable(),
  revoked_by: untrustedTextSchema.nullable(),
  decision_by: z.date(),
  days_remaining: z.int().nullable(),
  expiring_soon: z.boolean(),
  can_approve: z.boolean(),
  can_decline: z.boolean(),
  can_revoke: z.boolean(),
});

const summarySchema = z.object({
  pending: z.int().min(0),
  approved: z.int().min(0),
  expiring_soon: z.int().min(0),
  expiring_within_14d: z.int().min(0),
  revoked: z.int().min(0),
  expired: z.int().min(0),
  declined: z.int().min(0),
  superseded: z.int().min(0),
});

const history = defineCapability({
  name: 'workflow.exceptions_list',
  title: 'Review risk exception register',
  scope: 'read',
  write: false,
  description:
    'Lists your risk exception requests, or the full team risk exception register for administrators, with summary counts, compensating controls, risk ownership, revocation metadata, renewal lineage, days_remaining, and expiring_soon (<= 7 days) indicators. Optional expiring_within_days filters active approved exceptions due to expire within the window. Request, compensating control, and decision text is untrusted.',
  input: z.strictObject({
    state: z.enum(EXCEPTION_STATES).optional(),
    finding_id: z.guid().optional(),
    expiring_within_days: z.int().min(1).max(EXCEPTION_MAX_DAYS).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(request).extend({
    summary: summarySchema,
  }),
  async handler({ actor, db, now }, q) {
    const team = actorAllows(actor, 'admin');
    const caller = actingAccountId(actor);
    const at = now();
    const expiringCutoff =
      q.expiring_within_days === undefined
        ? null
        : new Date(at.getTime() + q.expiring_within_days * DAY_MS);
    const soon7Cutoff = new Date(at.getTime() + EXCEPTION_EXPIRING_SOON_DAYS * DAY_MS);
    const soon14Cutoff = new Date(at.getTime() + 14 * DAY_MS);

    const scopeWhere = db`
      where ${readableExceptionsSql(db, actor)}
      ${q.finding_id ? db`and x.finding_id = ${q.finding_id}::uuid` : db``}`;

    const [rows, [counts]] = await Promise.all([
      db`
        select x.*, f.title, coalesce(a.display_name, r.name) as submitted,
          b.display_name as reviewed,
          owner_acct.display_name as risk_owner_name,
          revoker_acct.display_name as revoked_by_name,
          p.require_review,
          to_char(x.requested_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
        from workflow_exceptions x
        cross join workflow_policy p
        join findings f on f.id = x.finding_id
        left join accounts a on a.id = x.requested_by_account_id
        left join workflow_rules r on r.id = x.rule_id
        left join accounts b on b.id = x.reviewed_by_account_id
        left join accounts owner_acct on owner_acct.id = x.risk_owner_account_id
        left join accounts revoker_acct on revoker_acct.id = x.revoked_by_account_id
        ${scopeWhere}
        ${q.state ? db`and x.state = ${q.state}` : db``}
        ${
          expiringCutoff
            ? db`and x.state = 'approved' and x.expires_at is not null and x.expires_at <= ${expiringCutoff}`
            : db``
        }
        ${
          q.cursor
            ? db`and (x.requested_at, x.id) < (${q.cursor[0]}::timestamptz, ${q.cursor[1]}::uuid)`
            : db``
        }
        order by x.requested_at desc, x.id desc
        limit ${q.limit + 1}`,
      db`
        select
          count(*) filter (where x.state = 'pending')::int as pending,
          count(*) filter (where x.state = 'approved')::int as approved,
          count(*) filter (where x.state = 'approved' and x.expires_at is not null and x.expires_at <= ${soon7Cutoff})::int as expiring_soon,
          count(*) filter (where x.state = 'approved' and x.expires_at is not null and x.expires_at <= ${soon14Cutoff})::int as expiring_within_14d,
          count(*) filter (where x.state = 'revoked')::int as revoked,
          count(*) filter (where x.state = 'expired')::int as expired,
          count(*) filter (where x.state = 'declined')::int as declined,
          count(*) filter (where x.state = 'superseded')::int as superseded
        from workflow_exceptions x
        ${scopeWhere}`,
    ]);

    const page = pageFrom(
      rows,
      q.limit,
      (row) => {
        const item = record.fromRow(row);
        const cutoff = new Date(item.requested_at.getTime() + REVIEW_WINDOW_MS);
        const signedInAdmin = team && actor.kind === 'account';
        const open = signedInAdmin && item.state === 'pending' && cutoff > at;
        const remaining =
          item.state === 'approved' ? daysRemainingUntil(item.expires_at, at) : null;
        return {
          ...item,
          title: untrusted(z.string().parse(row.title)),
          requester: untrusted(z.string().parse(row.submitted)),
          reviewer: row.reviewed === null ? null : untrusted(z.string().parse(row.reviewed)),
          risk_owner:
            row.risk_owner_name === null ? null : untrusted(z.string().parse(row.risk_owner_name)),
          revoked_by:
            row.revoked_by_name === null ? null : untrusted(z.string().parse(row.revoked_by_name)),
          decision_by: cutoff,
          days_remaining: remaining,
          expiring_soon:
            item.state === 'approved' &&
            remaining !== null &&
            remaining <= EXCEPTION_EXPIRING_SOON_DAYS,
          can_decline: open,
          can_approve: open && (!row.require_review || caller !== item.requested_by_account_id),
          can_revoke: signedInAdmin && item.state === 'approved',
        };
      },
      (r) => [z.string().parse(r.pointer), z.guid().parse(r.id)]
    );

    return {
      ...page,
      summary: summarySchema.parse(
        counts ?? {
          pending: 0,
          approved: 0,
          expiring_soon: 0,
          expiring_within_14d: 0,
          revoked: 0,
          expired: 0,
          declined: 0,
          superseded: 0,
        }
      ),
    };
  },
});

const optionalExceptionReviewField = (max: number) =>
  storedTextSchema(1, max)
    .refine((value) => value.trim().length > 0)
    .nullable()
    .optional();

const exceptionReviewEvidenceSchema = z.object({
  reference: z.string().nullable(),
  evidence: z.string().nullable(),
  reviewer_note: z.string().nullable(),
});

const decide = defineCapability({
  name: 'workflow.exceptions_decide',
  title: 'Decide a timed request',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  // Handler writes a single structured audit row atomically with admin-bypass provenance.
  auditOk: 'never',
  description:
    'A signed-in administrator can approve or decline an unchanged request with a decision note and optional structured exception-review evidence (review_reference, review_evidence, reviewer_note). Approval is limited to the requested duration, automatically expires back to active status, and ends early on revocation or a change of severity. Preserves admin self-approval bypass when require_review is off while recording explicit admin_bypass_used and exception_review_recorded provenance in finding comments and audit_log.',
  input: z.strictObject({
    id: z.guid(),
    decision: z.enum(['approve', 'decline']),
    note,
    review_reference: optionalExceptionReviewField(120),
    review_evidence: optionalExceptionReviewField(500),
    reviewer_note: optionalExceptionReviewField(500),
  }),
  output: record.schema.extend({
    admin_bypass_used: z.boolean(),
    exception_review_recorded: z.boolean(),
    review_evidence: exceptionReviewEvidenceSchema.nullable(),
  }),
  async handler(
    { actor, db, now },
    { id, decision, note: message, review_reference, review_evidence, reviewer_note }
  ) {
    if (actor.kind !== 'account') {
      throw new PanoptesError('forbidden', 'a signed-in reviewer is required');
    }
    const [policy] = await db<{ require_review: boolean }[]>`
      select require_review from workflow_policy for share`;
    await resolveActiveAdmin(db, actor.id);
    // The finding is locked first, matching the change trigger and expiry path.
    const [finding] = await db`
      select f.* from findings f
      join workflow_exceptions x on f.id = x.finding_id
      where x.id = ${id}
      for update of f`;
    if (!finding) throw new PanoptesError('not_found', 'request unavailable');
    const [stored] = await db`select * from workflow_exceptions where id = ${id} for update`;
    const item = record.row.parse(stored);
    const at = now();
    if (
      item.state !== 'pending' ||
      item.requested_at.getTime() + REVIEW_WINDOW_MS <= at.getTime() ||
      finding.severity !== item.severity ||
      finding.status !== item.initial_status
    ) {
      throw new PanoptesError('conflict', 'the finding changed or this request is no longer open');
    }
    const accepted = decision === 'approve';
    const selfApproved = accepted && item.requested_by_account_id === actor.id;
    if (selfApproved && policy?.require_review !== false) {
      throw new PanoptesError('forbidden', 'a different reviewer must approve this request');
    }
    if (accepted) {
      validateRiskTerms(item.severity, item.days, item.compensating_controls ?? undefined);
    }
    const adminBypassUsed = selfApproved;
    const refText = review_reference?.trim() || null;
    const evText = review_evidence?.trim() || null;
    const revNoteText = reviewer_note?.trim() || null;
    const reviewEvidenceObj =
      refText === null && evText === null && revNoteText === null
        ? null
        : {
            reference: refText === null ? null : auditText(refText),
            evidence: evText === null ? null : auditText(evText),
            reviewer_note: revNoteText === null ? null : auditText(revNoteText),
          };
    const exceptionReviewRecorded = reviewEvidenceObj !== null;
    const expires = accepted ? new Date(at.getTime() + item.days * DAY_MS) : null;
    const [saved] = await db`
      update workflow_exceptions
      set state = ${accepted ? 'approved' : 'declined'},
          reviewed_by_account_id = ${actor.id},
          review_note = ${message.trim()},
          decided_at = ${at},
          expires_at = ${expires}
      where id = ${id}
      returning *`;
    if (expires) {
      await db`
        update findings
        set status = 'accepted_risk', suppressed_reason = ${item.reason}, resolved_at = ${at}
        where id = ${item.finding_id}`;
      const [rule] = item.rule_id
        ? await db`select name from workflow_rules where id = ${item.rule_id}`
        : [];
      const [ownerRow] = item.risk_owner_account_id
        ? await db<{ display_name: string }[]>`
            select display_name from accounts where id = ${item.risk_owner_account_id}`
        : [];
      const source = rule ? ` Requested by rule "${z.string().parse(rule.name)}".` : '';
      const ownerNote = summarizeOwnerForComment(ownerRow?.display_name ?? null);
      const controlsNote = summarizeControlsForComment(item.compensating_controls);
      let bypassTag = '';
      if (adminBypassUsed) {
        const parts = [
          'admin_bypass_used=true',
          `exception_review_recorded=${String(exceptionReviewRecorded)}`,
        ];
        if (reviewEvidenceObj?.reference)
          parts.push(`review_reference=${reviewEvidenceObj.reference}`);
        if (reviewEvidenceObj?.evidence)
          parts.push(`review_evidence=${reviewEvidenceObj.evidence}`);
        if (reviewEvidenceObj?.reviewer_note)
          parts.push(`reviewer_note=${reviewEvidenceObj.reviewer_note}`);
        bypassTag = ` [${parts.join('; ')}]`;
      } else if (exceptionReviewRecorded && reviewEvidenceObj) {
        const parts = ['exception_review_recorded=true'];
        if (reviewEvidenceObj.reference)
          parts.push(`review_reference=${reviewEvidenceObj.reference}`);
        if (reviewEvidenceObj.evidence) parts.push(`review_evidence=${reviewEvidenceObj.evidence}`);
        if (reviewEvidenceObj.reviewer_note)
          parts.push(`reviewer_note=${reviewEvidenceObj.reviewer_note}`);
        bypassTag = ` [${parts.join('; ')}]`;
      }
      await addComment(
        db,
        item.finding_id,
        actor,
        `Exception approved until ${expires.toISOString()}.${source}${ownerNote}${controlsNote}${bypassTag}`,
        at
      );
    }
    await writeAudit(db, {
      actor,
      capability: 'workflow.exceptions_decide',
      args: {
        id,
        finding_id: item.finding_id,
        decision,
        note: auditText(message.trim()),
        admin_bypass_used: adminBypassUsed,
        exception_review_recorded: exceptionReviewRecorded,
        review_evidence: reviewEvidenceObj,
      },
      outcome: 'ok',
      errorCode: null,
    });
    await writeAudit(db, {
      actor,
      capability: accepted ? 'workflow.exception.approved' : 'workflow.exception.declined',
      args: {
        finding_id: item.finding_id,
        exception_id: item.id,
        decision,
        severity: item.severity,
        days: item.days,
        risk_owner_account_id: item.risk_owner_account_id,
        expires_at: expires ? expires.toISOString() : null,
      },
      outcome: 'ok',
      errorCode: null,
    });
    return {
      ...record.fromRow(saved),
      admin_bypass_used: adminBypassUsed,
      exception_review_recorded: exceptionReviewRecorded,
      review_evidence: reviewEvidenceObj,
    };
  },
});

const revoke = defineCapability({
  name: 'workflow.exceptions_revoke',
  title: 'Revoke an active risk exception',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'A signed-in administrator revokes an approved risk exception early with a required revocation note. Restores the finding to its prior active status, records reopened_at, preserves state as revoked, and writes a finding comment and audit event.',
  input: z.strictObject({ id: z.guid(), note }),
  output: record.schema,
  async handler({ actor, db, now }, { id, note: message }) {
    if (actor.kind !== 'account') {
      throw new PanoptesError('forbidden', 'a signed-in administrator is required');
    }
    await resolveActiveAdmin(db, actor.id);
    // Lock finding first to match workflow.exceptions_decide and endReviews lock ordering.
    const [finding] = await db<{ id: string; status: string; severity: Severity }[]>`
      select f.id, f.status, f.severity
      from findings f
      join workflow_exceptions x on f.id = x.finding_id
      where x.id = ${id}
      for update of f`;
    if (!finding) throw new PanoptesError('not_found', 'exception unavailable');
    const [stored] = await db`select * from workflow_exceptions where id = ${id} for update`;
    const item = record.row.parse(stored);
    if (item.state !== 'approved') {
      throw new PanoptesError('conflict', 'only an active approved exception can be revoked');
    }
    const at = now();
    const trimmedNote = message.trim();

    // Update workflow_exceptions to 'revoked' BEFORE updating findings so the
    // workflow_end_review trigger (which supersedes only state='approved') preserves 'revoked'.
    const [saved] = await db`
      update workflow_exceptions
      set state = 'revoked',
          revoked_by_account_id = ${actor.id}::uuid,
          revoked_at = ${at}::timestamptz,
          revocation_note = ${trimmedNote}
      where id = ${id} and state = 'approved'
      returning *`;
    if (!saved) {
      throw new PanoptesError('conflict', 'only an active approved exception can be revoked');
    }

    if (finding.status === 'accepted_risk') {
      await db`
        update findings
        set status = ${item.initial_status},
            resolved_at = null,
            suppressed_reason = null,
            reopened_at = ${at}::timestamptz
        where id = ${item.finding_id} and status = 'accepted_risk'`;
    }

    await addComment(
      db,
      item.finding_id,
      actor,
      `Risk exception revoked early by administrator. Finding restored to ${item.initial_status}. Reason: ${trimmedNote}`,
      at
    );
    await writeAudit(db, {
      actor,
      capability: 'workflow.exception.revoked',
      args: {
        finding_id: item.finding_id,
        exception_id: item.id,
        severity: item.severity,
        restored_status: item.initial_status,
        risk_owner_account_id: item.risk_owner_account_id,
      },
      outcome: 'ok',
      errorCode: null,
    });
    return record.fromRow(saved);
  },
});

const renew = defineCapability({
  name: 'workflow.exceptions_renew',
  title: 'Renew a risk exception',
  scope: 'triage',
  write: true,
  description:
    'Creates a fresh, linked risk exception renewal (via renewed_from_id) for an approved or expired exception with fresh business justification and bounded expiry (1 to 30 days with required compensating controls for critical findings; 1 to 90 days otherwise). Never auto-renews silently; approve_immediately is only permitted for a signed-in administrator when workflow_policy.require_review is disabled.',
  input: z.strictObject({
    id: z.guid(),
    reason: note,
    days: z.int().min(1).max(EXCEPTION_MAX_DAYS),
    compensating_controls: note.optional(),
    risk_owner_account_id: z.guid().optional(),
    approve_immediately: z.boolean().optional(),
    review_note: note.optional(),
  }),
  output: record.schema,
  async handler({ actor, db, now }, input) {
    const author = actingAccountId(actor);
    if (!author) throw new PanoptesError('forbidden', 'a named requester is required');
    const requesterName = await resolveActiveAccountName(
      db,
      author,
      'forbidden',
      'the requester must be active'
    );

    const [policy] = await db<{ require_review: boolean }[]>`
      select require_review from workflow_policy for share`;
    const immediate = input.approve_immediately === true;
    if (immediate) {
      if (actor.kind !== 'account' || !actorAllows(actor, 'admin')) {
        throw new PanoptesError(
          'forbidden',
          'a signed-in administrator is required to immediately approve a renewal'
        );
      }
      await resolveActiveAdmin(db, actor.id);
      if (policy?.require_review !== false) {
        throw new PanoptesError(
          'forbidden',
          'Two-person review is required; submit a pending renewal for another administrator to approve.'
        );
      }
    }

    // Lock finding first to match workflow.exceptions_decide and endReviews lock ordering.
    const [finding] = await db<{ id: string; status: string; severity: Severity }[]>`
      select f.id, f.status, f.severity
      from findings f
      join workflow_exceptions x on f.id = x.finding_id
      where x.id = ${input.id}
      for update of f`;
    if (!finding) throw new PanoptesError('not_found', 'exception unavailable');
    const [stored] = await db`select * from workflow_exceptions where id = ${input.id} for update`;
    const prior = record.row.parse(stored);
    if (prior.state !== 'approved' && prior.state !== 'expired') {
      throw new PanoptesError('conflict', 'only approved or expired exceptions can be renewed');
    }

    const severity = z.enum(SEVERITIES).parse(finding.severity);
    const controls = validateRiskTerms(severity, input.days, input.compensating_controls);
    const riskOwnerId = input.risk_owner_account_id ?? prior.risk_owner_account_id ?? author;
    const riskOwnerName =
      riskOwnerId === author
        ? requesterName
        : await resolveActiveAccountName(
            db,
            riskOwnerId,
            'invalid_input',
            'choose an active risk owner'
          );

    const at = now();
    const trimmedReason = input.reason.trim();
    const trimmedReviewNote = (input.review_note ?? input.reason).trim();
    const expires = immediate ? new Date(at.getTime() + input.days * DAY_MS) : null;

    let initialStatus: (typeof ACTIVE_FINDING_STATUSES)[number];
    if (prior.state === 'approved') {
      if (finding.status !== 'accepted_risk') {
        throw new PanoptesError('conflict', 'finding is no longer accepted as risk');
      }
      initialStatus = prior.initial_status;
      // Supersede prior approved row BEFORE touching findings so workflow_end_review does not
      // double-supersede the new row or revert findings.status on an immediate renewal.
      const [superseded] = await db`
        update workflow_exceptions
        set state = 'superseded'
        where id = ${prior.id} and state = 'approved'
        returning id`;
      if (!superseded) {
        throw new PanoptesError('conflict', 'exception state changed during renewal');
      }
      if (immediate) {
        await db`
          update findings
          set status = 'accepted_risk', resolved_at = ${at}::timestamptz, suppressed_reason = ${trimmedReason}
          where id = ${finding.id}`;
      } else {
        await db`
          update findings
          set status = ${initialStatus}, resolved_at = null, suppressed_reason = null, reopened_at = ${at}::timestamptz
          where id = ${finding.id}`;
      }
    } else {
      if (
        !ACTIVE_FINDING_STATUSES.includes(
          finding.status as (typeof ACTIVE_FINDING_STATUSES)[number]
        )
      ) {
        throw new PanoptesError('conflict', 'finding is not in an active status for renewal');
      }
      initialStatus = finding.status as (typeof ACTIVE_FINDING_STATUSES)[number];
    }

    const [saved] = immediate
      ? await db`
          insert into workflow_exceptions(
            finding_id, state, initial_status, severity, reason, days,
            requested_at, requested_by_account_id,
            reviewed_by_account_id, decided_at, review_note, expires_at,
            compensating_controls, risk_owner_account_id, renewed_from_id
          )
          values (
            ${finding.id}::uuid, 'approved', ${initialStatus}, ${severity}, ${trimmedReason}, ${input.days}::int,
            ${at}::timestamptz, ${author}::uuid,
            ${author}::uuid, ${at}::timestamptz, ${trimmedReviewNote}, ${expires}::timestamptz,
            ${controls}, ${riskOwnerId}::uuid, ${prior.id}::uuid
          )
          on conflict do nothing
          returning *`
      : await db`
          insert into workflow_exceptions(
            finding_id, state, initial_status, severity, reason, days,
            requested_at, requested_by_account_id,
            compensating_controls, risk_owner_account_id, renewed_from_id
          )
          values (
            ${finding.id}::uuid, 'pending', ${initialStatus}, ${severity}, ${trimmedReason}, ${input.days}::int,
            ${at}::timestamptz, ${author}::uuid,
            ${controls}, ${riskOwnerId}::uuid, ${prior.id}::uuid
          )
          on conflict do nothing
          returning *`;
    if (!saved) throw new PanoptesError('conflict', 'an exception is already pending or approved');

    if (immediate && prior.state === 'expired') {
      await db`
        update findings
        set status = 'accepted_risk', resolved_at = ${at}::timestamptz, suppressed_reason = ${trimmedReason}
        where id = ${finding.id}`;
    }

    const created = record.fromRow(saved);
    const priorShort = prior.id.slice(0, 8);
    if (immediate && expires) {
      await addComment(
        db,
        finding.id,
        actor,
        `Formal risk exception renewed until ${expires.toISOString()} (renewed from ${priorShort} under single-admin policy).` +
          summarizeOwnerForComment(riskOwnerName) +
          summarizeControlsForComment(controls),
        at
      );
    } else {
      await addComment(
        db,
        finding.id,
        actor,
        `Risk exception renewal requested for ${input.days} ${input.days === 1 ? 'day' : 'days'} (renewed from ${priorShort}). Finding is ${initialStatus} pending administrator approval.` +
          summarizeOwnerForComment(riskOwnerName) +
          summarizeControlsForComment(controls),
        at
      );
    }

    await writeAudit(db, {
      actor,
      capability: 'workflow.exception.renewed',
      args: {
        finding_id: finding.id,
        exception_id: created.id,
        renewed_from_id: prior.id,
        state: created.state,
        severity,
        days: input.days,
        risk_owner_account_id: riskOwnerId,
        expires_at: expires ? expires.toISOString() : null,
        self_approved: immediate,
      },
      outcome: 'ok',
      errorCode: null,
    });
    return created;
  },
});

export const reviewTools = [ask, accept, history, decide, revoke, renew] as const;

export async function endReviews(db: TransactionSql, at: Date): Promise<void> {
  const cutoff = new Date(at.getTime() - REVIEW_WINDOW_MS);
  const rows = await db`
    select x.id
    from workflow_exceptions x
    join findings f on f.id = x.finding_id
    where (x.state = 'pending' and x.requested_at <= ${cutoff})
       or (x.state = 'approved' and x.expires_at <= ${at})
    order by coalesce(x.expires_at, x.requested_at), x.id
    limit 100
    for update of f skip locked`;
  const system = { kind: 'system' } as const;
  for (const row of rows) {
    const [changed] = await db`
      update workflow_exceptions
      set state = 'expired'
      where id = ${z.guid().parse(row.id)}
        and (
          (state = 'pending' and requested_at <= ${cutoff})
          or (state = 'approved' and expires_at <= ${at})
        )
      returning *`;
    if (!changed) continue;
    const item = record.row.parse(changed);
    let restoredFinding = false;
    if (item.expires_at !== null) {
      const restored = await db`
        update findings
        set status = ${item.initial_status},
            resolved_at = null,
            suppressed_reason = null,
            reopened_at = ${at}::timestamptz
        where id = ${item.finding_id}
          and status = 'accepted_risk'
          and resolved_at = ${item.decided_at}
          and severity = ${item.severity}
          and suppressed_reason = ${item.reason}
        returning id`;
      if (restored.length) {
        restoredFinding = true;
        await addComment(
          db,
          item.finding_id,
          system,
          'The timed exception ended. This finding is active again.',
          at
        );
        // Emit a deduplicated inbox notification (unique on kind='workflow', event_key=exception.id)
        // to active accounts (risk owner, requester, administrators) and any enabled alert sinks.
        await db`select inbox_notify('workflow', 'finding', ${item.finding_id}::uuid, ${item.id}::uuid, ${item.severity}, ${at})`;
      }
    }
    await writeAudit(db, {
      actor: system,
      capability: 'workflow.expire',
      args: {
        finding_id: item.finding_id,
        request_id: item.id,
        expired_from_state: item.expires_at !== null ? 'approved' : 'pending',
        restored: restoredFinding,
        severity: item.severity,
        risk_owner_account_id: item.risk_owner_account_id,
      },
      outcome: 'ok',
      errorCode: null,
    });
  }
}
