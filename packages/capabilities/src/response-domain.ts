import { createHash } from 'node:crypto';
import { RESPONSE_ACTION_STATES, untrustedTextSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { auditText } from './audit.js';
import { identifierSchema, storedTextSchema } from './define.js';

// The desk tracks work an operator performs elsewhere. A selection is a checklist item,
// never an instruction to an integration, an automation or the worker.
export const manualSources = ['manual-staging', 'manual-production'] as const;
export const handoffActions = [
  {
    action: 'review_access',
    title: 'Review access',
    target_kind: 'account',
    guidance:
      'Confirm the current grant with its owner. Record the decision and the review reference.',
  },
  {
    action: 'verify_change',
    title: 'Verify a change',
    target_kind: 'change',
    guidance: 'Compare the deployed change with the approved request. Record any discrepancy.',
  },
  {
    action: 'preserve_evidence',
    title: 'Preserve evidence',
    target_kind: 'case',
    guidance:
      'Use your approved evidence store. Record its reference here and keep the contents out of the desk.',
  },
  {
    action: 'notify_owner',
    title: 'Contact the owner',
    target_kind: 'asset',
    guidance:
      'Use your normal communication channel. Record the acknowledgement without copying private messages.',
  },
  {
    action: 'confirm_resolution',
    title: 'Confirm a resolution',
    target_kind: 'finding',
    guidance:
      'Check the resolution with the responsible team. A handoff never closes the finding automatically.',
  },
] as const;
export const outcomes = ['done', 'no_change', 'not_found', 'refused', 'failed'] as const;
export const sourceSchema = z.enum(manualSources);
export const digestSchema = z.string().regex(/^[a-f0-9]{64}$/);
export const noteSchema = storedTextSchema(1, 2000).refine(
  (s) => s.trim().length > 0 && auditText(s) === s
);
export const targetSchema = identifierSchema.refine(
  (s) => !s.includes('://') && auditText(s) === s
);
export const actionSchema = z.enum(handoffActions.map((entry) => entry.action));
export const limits = { proposal: 24 * 60 * 60_000, approval: 10 * 60_000 } as const;

const intent = z.object({
  id: z.guid(),
  source: sourceSchema,
  action: actionSchema,
  target_kind: identifierSchema,
  target_id: targetSchema,
  reason: noteSchema,
  case_id: z.guid().nullable(),
  alert_id: z.guid().nullable(),
  proposed_by_id: z.guid(),
  proposed_by_kind: z.literal('account'),
  created_at: z.date(),
  expires_at: z.date(),
});
export const saved = intent.extend({
  state: z.enum(RESPONSE_ACTION_STATES),
  digest: digestSchema,
  approved_digest: digestSchema.nullable(),
  approved_at: z.date().nullable(),
  approved_by_account_id: z.guid().nullable(),
  rejected_by_account_id: z.guid().nullable(),
  started_at: z.date().nullable(),
  finished_at: z.date().nullable(),
  result: z.object({ note: z.string() }).nullable(),
});
export type Handoff = z.infer<typeof saved>;
export const summary = saved.omit({ approved_digest: true, result: true }).extend({
  reason: untrustedTextSchema,
  proposer: untrustedTextSchema.nullable(),
  outcome_note: untrustedTextSchema.nullable(),
  review_until: z.date(),
  valid: z.boolean(),
});

// Stable field order keeps the digest independent of JSON object key ordering.
export function fingerprint(value: z.infer<typeof intent>): string {
  const payload = [
    1,
    value.id,
    value.source,
    value.action,
    value.target_kind,
    value.target_id,
    value.reason,
    value.case_id,
    value.alert_id,
    value.proposed_by_id,
    value.proposed_by_kind,
    value.created_at,
    value.expires_at,
  ];
  return createHash('sha256').update(JSON.stringify(payload)).digest('hex');
}

export function decisionDeadline(item: Handoff): Date {
  return item.approved_at
    ? new Date(item.approved_at.getTime() + limits.approval)
    : item.expires_at;
}

export function currentState(item: Handoff, now: Date): Handoff['state'] {
  if ((item.state === 'proposed' || item.state === 'approved') && decisionDeadline(item) <= now)
    return 'expired';
  return item.state;
}

export function available(item: Handoff, now: Date) {
  return (
    item.created_at <= now &&
    item.expires_at.getTime() === item.created_at.getTime() + limits.proposal &&
    item.digest === fingerprint(item) &&
    currentState(item, now) !== 'expired' &&
    ((item.state === 'proposed' && item.approved_at === null) ||
      (item.state === 'approved' &&
        item.approved_digest === item.digest &&
        item.approved_at !== null &&
        item.approved_at >= item.created_at &&
        item.approved_at < item.expires_at &&
        item.approved_at <= now))
  );
}

// The decision path checks the actual deadline even if a maintenance cycle was missed.
export async function expireResponses(
  db: TransactionSql,
  now: Date,
  match?: Pick<Handoff, 'source' | 'action' | 'target_id'>
): Promise<void> {
  await db`with due as (
    select id from response_actions where ((state='proposed' and expires_at<=${now}) or
      (state='approved' and approved_at<=${new Date(now.getTime() - limits.approval)}))
    ${match ? db`and source=${match.source} and action=${match.action} and target_id=${match.target_id}` : db``}
    order by created_at,id limit 500 for update skip locked
  ), closed as (
    update response_actions r set state='expired',updated_at=${now},finished_at=${now}
    from due where r.id=due.id returning r.id
  )
  insert into audit_log(at,actor_kind,capability,args,outcome)
     select ${now},'system','response.expire',jsonb_build_object('id',id),'ok' from closed`;
}
