import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const INBOX_TOPICS = [
  'alert',
  'case_opened',
  'case_raised',
  'digest',
  'finding',
  'job_failed',
  'log_source_stopped',
  'overdue',
  'playbook',
  'proposal',
  'provider_stale',
  'response',
  'unanswered',
  'workflow',
] as const;
export const INBOX_KINDS = [...INBOX_TOPICS, 'test'] as const;
export const INBOX_CHANNELS = ['off', 'ready', 'invalid'] as const;
export const INBOX_DELIVERY = [
  'off',
  'queued',
  'posting',
  'sent',
  'unknown',
  'failed',
  'grouped',
  'skipped',
] as const;
export const INBOX_RESULTS = [
  'posting',
  'sent',
  'unknown',
  'refused',
  'unavailable',
  'limited',
] as const;
export const INBOX_SUBJECTS = [
  'finding',
  'alert',
  'case',
  'detection',
  'job',
  'log_source',
  'provider',
  'response',
  'summary',
] as const;
export const INBOX_HEALTH_KINDS = ['job', 'log_source', 'provider'] as const;
export const INBOX_OUTCOMES = ['done', 'failed', 'refused', 'not_found', 'no_change'] as const;
export const INBOX_LABELS: Record<(typeof INBOX_TOPICS)[number], string> = {
  alert: 'New alerts',
  case_opened: 'New cases',
  case_raised: 'Case escalations',
  digest: 'Daily summary',
  finding: 'High and critical findings',
  job_failed: 'Repeated job failures',
  log_source_stopped: 'Stopped log sources',
  overdue: 'Missed deadlines',
  playbook: 'Playbook notices',
  proposal: 'Approval requests',
  provider_stale: 'Stale provider feeds',
  response: 'Response outcomes',
  unanswered: 'Unanswered work',
  workflow: 'Workflow notices',
};
const id = z.guid();
const timestamp = z.date();
const count = z.int().nonnegative();
export const inboxTopicSchema = z.object({
  kind: z.enum(INBOX_TOPICS),
  inbox: z.boolean(),
  discord: z.boolean(),
  version: z.int().positive(),
});
export const inboxNoticeSchema = z.object({
  id,
  kind: z.enum(INBOX_KINDS),
  event_key: id,
  subject: z.enum(INBOX_SUBJECTS),
  subject_id: id.nullable(),
  severity: z.enum(SEVERITIES).nullable(),
  outcome: z.enum(INBOX_OUTCOMES).nullable(),
  total: count,
  cases: count,
  overdue: count,
  created_at: timestamp,
  delivery: z.enum(INBOX_DELIVERY),
  attempts: count.max(3),
  retry_at: timestamp.nullable(),
  grouped: count,
});
export type InboxNotice = z.infer<typeof inboxNoticeSchema>;
function simple<S extends z.ZodObject>(shape: S) {
  return { row: shape, schema: shape, fromRow: (raw: unknown) => shape.parse(raw), untrusted: [] };
}
export const inboxRecords = {
  inbox_topics: simple(inboxTopicSchema),
  inbox_notices: simple(inboxNoticeSchema),
  inbox_recipients: simple(
    z.object({ account_id: id, notice_id: id, read_at: timestamp.nullable() })
  ),
  inbox_runtime: simple(
    z.object({
      singleton: z.literal(true),
      installed_at: timestamp,
      checked_at: timestamp.nullable(),
      channel: z.enum(INBOX_CHANNELS),
      paused_until: timestamp.nullable(),
    })
  ),
  inbox_attempts: simple(
    z.object({
      notice_id: id,
      attempt: z.int().min(1).max(3),
      started_at: timestamp,
      result: z.enum(INBOX_RESULTS),
    })
  ),
  inbox_health: {
    row: z.object({
      id,
      kind: z.enum(INBOX_HEALTH_KINDS),
      fingerprint: id,
      since_at: timestamp,
      failures: count,
      label: z.string().nullable(),
      notice_key: id.nullable(),
    }),
    schema: z.object({
      id,
      kind: z.enum(INBOX_HEALTH_KINDS),
      fingerprint: id,
      since_at: timestamp,
      failures: count,
      label: untrustedTextSchema.nullable(),
      notice_key: id.nullable(),
    }),
    fromRow(raw: unknown) {
      const parsed = inboxRecords.inbox_health.row.parse(raw);
      return {
        ...parsed,
        label: parsed.label !== null ? untrusted(parsed.label) : null,
      };
    },
    untrusted: ['label'] as const,
  },
};

const destinations: Record<InboxNotice['subject'], string> = {
  alert: '/alerts',
  case: '/cases',
  detection: '/cloud-posture/runtime',
  job: '/jobs',
  log_source: '/events',
  summary: '/reports',
  finding: '/findings',
  provider: '/providers',
  response: '/response',
};
const outcomes: Record<NonNullable<InboxNotice['outcome']>, string> = {
  done: 'Response completed.',
  failed: 'Response failed.',
  refused: 'Response refused.',
  no_change: 'No change recorded.',
  not_found: 'Response target not found.',
};
function plural(n: number, noun: string) {
  return `${n} ${noun}${n === 1 ? '' : 's'}`;
}
// This formatter accepts closed values only. Optional titles are a separate
// authenticated view concern. They never form part of a relay message.
export function inboxSummary(n: InboxNotice) {
  const detail = n.subject === 'finding' || n.subject === 'case' || n.subject === 'response';
  const path =
    n.kind === 'unanswered'
      ? destinations[n.cases ? 'case' : 'detection']
      : destinations[n.subject];
  const href = detail && n.subject_id ? `${path}/${n.subject_id}` : path;
  const alert = n.subject === 'detection' ? 'New runtime detection' : 'New alert';
  const messages: Record<InboxNotice['kind'], string> = {
    alert: n.total ? `${alert} with ${plural(n.total, 'event')}.` : `${alert}.`,
    finding: 'Review a high or critical finding.',
    case_opened: 'A new case has opened.',
    case_raised: 'Case severity increased.',
    proposal: 'A manual response needs approval.',
    response: n.outcome ? outcomes[n.outcome] : 'Response outcome recorded.',
    job_failed: 'Three consecutive jobs of the same type failed.',
    log_source_stopped: `${n.total > 1 ? `${n.total} SIEM log sources have` : 'A SIEM log source has'} stopped sending events.`,
    provider_stale: 'A provider feed has not updated for 30 minutes.',
    overdue: 'A deadline has passed.',
    unanswered: `Nobody has picked up ${plural(n.total, 'high or critical item')}${
      n.cases ? `, including ${plural(n.cases, 'open case')}` : ''
    }.`,
    workflow: 'A workflow flagged this record.',
    playbook: 'A playbook requested a review.',
    digest: `Daily summary. ${plural(n.total, 'high or critical finding')}, ${plural(n.cases, 'open case')} and ${plural(n.overdue, 'overdue item')}.`,
    test: 'Security desk notification test.',
  };
  return { message: messages[n.kind], href };
}
