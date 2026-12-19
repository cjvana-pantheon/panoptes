import { randomUUID } from 'node:crypto';
import { authenticateToken, invoke, type Actor } from '@panoptes/capabilities';
import { assignmentSchema } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { createGrant } from '../scripts/pair-computer.js';

export const human = (id: string): Actor => ({
  kind: 'account',
  id,
  scopes: ['read', 'triage', 'run'],
});
export const call = (db: Sql, actor: Actor, name: string, input: object, at = new Date()) =>
  invoke({ db, actor, now: () => at }, 'investigator.' + name, input);
export const demoBrief = {
  summary: 'One sign-in failed before a successful sign-in.',
  rationale: 'The activity alone does not establish intent.',
  verdict: 'needs_more_data',
  next_step: 'ask_owner',
  evidence: [1, 2],
};
export const defaultUsage = { revision: 0, enabled: true, reserve_percent: 25, attempt_limit: 5 };

export async function pairFixture(
  db: Sql,
  id: string,
  at: Date,
  options: Partial<typeof defaultUsage> = {}
) {
  const { secret, prefix, fingerprint, code } = createGrant();
  const settings = { ...defaultUsage, ...options };
  const update = async (input: object) =>
    z.object({ revision: z.int() }).parse(await call(db, human(id), 'configure', input, at))
      .revision;
  let revision = await update({
    ...settings,
    enabled: false,
    pair: { prefix, fingerprint, pairing_code: code },
  });
  if (settings.enabled) revision = await update({ ...settings, revision });
  const actor = await authenticateToken(db, secret, at);
  return { secret, actor, revision };
}

export async function seedCase(db: Sql, title = 'Sign-in activity', now = new Date()) {
  const [row] =
    await db`insert into cases (title,written_by_kind,severity,identity_keys,opened_at,updated_at)
 values (${title},'system','high',array['user:do-not-forward'],${now},${now}) returning id`;
  const caseId = z.guid().parse(row?.id);
  const key = randomUUID();
  await db`with signals as (
 insert into events (at,source,actor_kind,actor_id,action,outcome,country,ip,ingest_key,attrs) values
 (${now}::timestamptz-interval '3 minutes','example','user','do-not-forward','sign_in_failed','failure','US','192.0.2.7',${key},'{"detail":"Private example"}'),
 (${now},'example','user','do-not-forward','sign_in','success','US','192.0.2.7',${key}||'b','{}') returning id
 ), rule as (
 insert into detections (key,title,severity,definition,created_by) values (${key},'Sign-in pattern','high','{}','system') returning id
 )
 insert into alerts(detection_id,case_id,severity,event_ids,event_count,first_event_at,last_event_at,at)
 select rule.id,${caseId},'high',array(select id from signals),2,${now}::timestamptz-interval '3 minutes',${now},${now} from rule`;
  await db`insert into analysis_items(kind,subject_id,created_at) values('case',${caseId},${now})`;
  return caseId;
}

export async function demoDraft(db: Sql, actor: Actor, revision = 2, now = new Date()) {
  const task = assignmentSchema.parse(await call(db, actor, 'take', { revision }, now));
  const saved = await call(
    db,
    actor,
    'finish',
    { id: task.id, brief: demoBrief, input_tokens: 450, output_tokens: 120 },
    now
  );
  if (z.object({ outcome: z.string() }).parse(saved).outcome !== 'draft')
    throw new Error('expected a draft');
  return task;
}
