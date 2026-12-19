import { z } from 'zod';
import { ACTOR_KINDS } from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const PLAYBOOK_MODES = ['manual', 'workflow', 'alert'] as const;
export const playbookRunSchema = z.object({
  id: z.guid(),
  mode: z.enum(PLAYBOOK_MODES),
  case_id: z.guid(),
  alert_id: z.guid().nullable(),
  key: z.string(),
  title: z.string(),
  version: z.int().positive(),
  actor_kind: z.enum(ACTOR_KINDS),
  actor_id: z.guid().nullable(),
  created_at: z.date(),
  steps: z.array(z.unknown()),
  context: z.record(z.string(), z.unknown()),
});
const taskRow = z.object({
  id: z.guid(),
  case_id: z.guid(),
  run_id: z.guid().nullable(),
  position: z.int(),
  title: z.string(),
  revision: z.int(),
  done: z.boolean(),
  created_at: z.date(),
  updated_at: z.date(),
  updated_by_kind: z.enum(ACTOR_KINDS),
  updated_by_id: z.guid().nullable(),
});
export const playbookTaskSchema = taskRow.extend({ title: untrustedTextSchema });
export function playbookTaskFromRow(input: unknown) {
  const row = taskRow.parse(input);
  return { ...row, title: untrusted(row.title) };
}
export const playbooksRecords = {
  playbook_runs: {
    schema: playbookRunSchema,
    row: playbookRunSchema,
    untrusted: [],
    fromRow: (row: unknown) => playbookRunSchema.parse(row),
  },
  playbook_tasks: {
    schema: playbookTaskSchema,
    row: taskRow,
    untrusted: ['title'],
    fromRow: playbookTaskFromRow,
  },
} as const;
