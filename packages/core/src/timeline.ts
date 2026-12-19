import { z } from 'zod';
import {
  ACTOR_KINDS,
  ALERT_STATES,
  CASE_STATUSES,
  CASE_VERDICTS,
  RESPONSE_ACTION_STATES,
  SEVERITIES,
} from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const HANDOFF_ASSESSMENTS = [
  'expected',
  'confirmed_issue',
  'inconclusive',
  'follow_up',
] as const;
export const TIMELINE_CATEGORIES = [
  'opening',
  'status',
  'severity',
  'verdict',
  'assignment',
  'alert',
  'note',
  'checklist',
  'task',
  'draft',
  'proposal',
  'conclusion',
] as const;

// Only these controlled terms can appear as states in a portable handoff.
export const timelineStateSchema = z.enum([
  ...ALERT_STATES,
  ...CASE_STATUSES,
  ...CASE_VERDICTS,
  ...SEVERITIES,
  ...RESPONSE_ACTION_STATES,
  ...HANDOFF_ASSESSMENTS,
  'opened',
  'assigned',
  'reassigned',
  'unassigned',
  'added',
  'manual',
  'workflow',
  'alert',
  'pending',
  'running',
  'draft',
  'stale',
  'accepted',
  'dismissed',
  'removed',
]);
const transition = z.object({
  id: z.guid(),
  case_id: z.guid(),
  record_id: z.guid(),
  category: z.enum(TIMELINE_CATEGORIES),
  at: z.date(),
  recorded_at: z.date(),
  previous_state: timelineStateSchema.nullable(),
  state: timelineStateSchema,
  severity: z.enum(SEVERITIES).nullable(),
  event_count: z.int().nonnegative().nullable(),
  actor_kind: z.enum(ACTOR_KINDS).nullable(),
  actor_id: z.guid().nullable(),
  assignee_id: z.guid().nullable(),
  reconstructed: z.boolean(),
});
const conclusion = z.object({
  id: z.guid(),
  case_id: z.guid(),
  author_id: z.guid(),
  signed_at: z.date(),
  reviewed_count: z.int().nonnegative(),
  assessment: z.enum(HANDOFF_ASSESSMENTS),
  brief: z.string(),
});
export const timelineRecords = {
  case_transitions: {
    schema: transition,
    row: transition,
    untrusted: [],
    fromRow: (input: unknown) => transition.parse(input),
  },
  case_conclusions: {
    schema: conclusion.extend({ brief: untrustedTextSchema }),
    row: conclusion,
    untrusted: ['brief'],
    fromRow: (input: unknown) => {
      const row = conclusion.parse(input);
      return { ...row, brief: untrusted(row.brief) };
    },
  },
} as const;
