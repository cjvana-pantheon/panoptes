// Order review by recent activity. A score is a queue aid, never approval to take action.
import { type Severity, SEVERITIES } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { EVENTS_INGEST_LOCK } from '../events.js';
import { parseIdentityKey } from './engine.js';

export const RISK_THRESHOLD = 50;
export const RISK_RULE_KEY = 'review_priority';
export const RISK_HALF_LIFE_DAYS = 14;
const weights: Record<Severity, number> = { info: 1, low: 4, medium: 10, high: 25, critical: 40 };
export const riskContributionSchema = z.object({
  kind: z.enum(['alert', 'detections', 'team_admin']),
  points: z.int().nonnegative(),
  detection: z.string().nullable(),
  alert_id: z.guid().nullable(),
  severity: z.enum(SEVERITIES).nullable(),
  age_days: z.int().nullable(),
  count: z.int().nullable(),
});
type Contribution = z.infer<typeof riskContributionSchema>;
type Scored = { id: string; detection: string; severity: Severity; last_event_at: Date };
export function scoreOf(alerts: Scored[], admin: boolean, now: Date): Contribution[] {
  if (!alerts.length) return [];
  const parts: Contribution[] = alerts.map((row) => {
    const days = Math.max(0, (now.getTime() - row.last_event_at.getTime()) / 86400000);
    return {
      kind: 'alert',
      points: Math.round(weights[row.severity] * 2 ** (-days / RISK_HALF_LIFE_DAYS)),
      detection: row.detection,
      alert_id: row.id,
      severity: row.severity,
      age_days: Math.floor(days),
      count: null,
    };
  });
  const count = new Set(alerts.map((a) => a.detection)).size;
  const other = { detection: null, alert_id: null, severity: null, age_days: null };
  if (count > 1)
    parts.push({ ...other, kind: 'detections', points: Math.min(15, (count - 1) * 5), count });
  if (admin) parts.push({ ...other, kind: 'team_admin', points: 10, count: null });
  return parts;
}
export async function recomputeRisk(db: Sql | TransactionSql, now: Date) {
  await db`select pg_advisory_xact_lock(hashtextextended('review-priority',0))`;
  const rows = await db<(Scored & { key: string; admin: boolean })[]>`
   select a.id,d.key as detection,a.severity,a.last_event_at,
     a.actor_kind||':'||a.actor_id as key,coalesce(i.team_admin,false) as admin
   from alerts a join detections d on d.id=a.detection_id
   left join identities i on i.kind=a.actor_kind and i.external_id=a.actor_id
   where a.actor_id is not null and a.actor_kind in ('user','api_key','share_link')
     and a.state<>'closed' and d.key<>${RISK_RULE_KEY}
     and not coalesce((d.definition->'actions')?'risk_score_crossed',false)
   order by a.last_event_at desc,a.id`;
  const groups = new Map<string, (typeof rows)[number][]>();
  for (const row of rows) {
    const group = groups.get(row.key) ?? [];
    group.push(row);
    groups.set(row.key, group);
  }
  const old = await db<
    { identity_key: string }[]
  >`select identity_key from identity_risk where above_threshold`;
  const high = new Set(old.map((r) => r.identity_key));
  let crossed = 0;
  for (const [key, alerts] of groups) {
    const parts = scoreOf(alerts, alerts[0]?.admin === true, now);
    const score = parts.reduce((sum, p) => sum + p.points, 0);
    const above = score >= RISK_THRESHOLD;
    if (above && !high.has(key)) {
      const { kind, id } = parseIdentityKey(key);
      await db`select pg_advisory_xact_lock(hashtextextended(${EVENTS_INGEST_LOCK},0))`;
      await db`insert into events(source,at,action,actor_kind,actor_id,outcome,attrs,ingest_key)
    values('review',${now},'risk_score_crossed',${kind},${id},'success',
      ${db.json({ score, threshold: RISK_THRESHOLD })},gen_random_uuid()::text)`;
      crossed++;
    }
    await db`insert into identity_risk(identity_key,score,contributions,computed_at,above_threshold)
   values (${key},${score},${db.json(parts)},${now},${above})
   on conflict(identity_key) do update set score=excluded.score,contributions=excluded.contributions,
    computed_at=excluded.computed_at,above_threshold=excluded.above_threshold`;
  }
  await db`delete from identity_risk where identity_key<>all(${[...groups.keys()]}::text[])`;
  return { scored: groups.size, crossed };
}
export async function riskOfKeys(db: Sql | TransactionSql, keys: readonly string[]) {
  const rows = await db<
    { identity_key: string; score: number; computed_at: Date; contributions: unknown }[]
  >`
  select identity_key,score,computed_at,contributions from identity_risk where identity_key=any(${[...keys]}::text[])`;
  return new Map(
    rows.map((row) => [
      row.identity_key,
      { ...row, contributions: z.array(riskContributionSchema).parse(row.contributions) },
    ])
  );
}
