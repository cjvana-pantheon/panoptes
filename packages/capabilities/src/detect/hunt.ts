// Historical reviews only read stored application records. They persist a bounded
// result with sample record IDs. Opening an incident remains a separate human action.
import { validateRuleDocument, ruleListNames, type RuleDocument } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { type Alerting, asEvent, eventRow, maxSeverity } from './engine.js';
import { compileRule, evaluateRule } from './language.js';
import { listNames, loadLists } from './lists.js';

export const HUNT_ROW_CAP = 20000;
export const HUNT_STATEMENT_TIMEOUT_MS = 30000;
export const HUNT_MATCHES_MAX = 500;
export const HUNT_SAMPLES = 10;
export const HUNT_KEEP_DAYS = 90;

export function readsAddressData(document: RuleDocument) {
  const { events, match, alert } = document;
  const actionWhereFields = Object.values(events.action_where ?? {}).flatMap((list) =>
    (list ?? []).map((c) => c.field)
  );
  const stepFields =
    match.sequence?.steps.flatMap((s) => [
      ...(s.where ?? []).map((c) => c.field),
      ...(s.unless ?? []).map((c) => c.field),
    ]) ?? [];
  const distinctFields = (match.threshold?.distinct ?? []).flatMap((c) => [
    c.field,
    ...(c.fallback === undefined ? [] : Array.isArray(c.fallback) ? c.fallback : [c.fallback]),
  ]);
  const fields = [
    ...(events.where ?? []).map((c) => c.field),
    ...(events.unless ?? []).map((c) => c.field),
    ...actionWhereFields,
    ...stepFields,
    ...(match.threshold?.group_by ?? []),
    ...distinctFields,
    ...(match.anomaly?.spray_entropy ? [match.anomaly.spray_entropy.field] : []),
  ];
  return (
    !!match.first_seen ||
    alert.subject.includes('network') ||
    fields.some((f) => ['ip', 'country', 'asn', 'network', 'address_lists'].includes(f))
  );
}
export interface HuntResult {
  events_read: number;
  row_cap: number;
  row_cap_hit: boolean;
  statement_timeout_ms: number;
  timed_out: boolean;
  matches: number;
  matches_capped: boolean;
  reads_address_data: boolean;
  events_without_address_data: number | null;
  error?: 'not_compilable' | 'cancelled' | 'failed';
}
type Options = {
  db: Sql;
  huntId: string;
  now: Date | (() => Date);
  rowCap?: number;
  statementTimeoutMs?: number;
  signal?: AbortSignal;
  heartbeat?: () => Promise<void>;
  finishHunt?: (tx: TransactionSql, result: HuntResult) => Promise<Date>;
};
export async function runHunt({
  db,
  huntId,
  now,
  rowCap,
  statementTimeoutMs,
  signal,
  heartbeat,
  finishHunt,
}: Options): Promise<HuntResult> {
  // Fix the input snapshot at the start, then date the result when the run ends.
  const clock = typeof now === 'function' ? now : () => now;
  const startedAt = clock();
  const limit = Math.max(1, Math.min(rowCap ?? HUNT_ROW_CAP, HUNT_ROW_CAP));
  const timeout = Math.max(
    1,
    Math.min(statementTimeoutMs ?? HUNT_STATEMENT_TIMEOUT_MS, HUNT_STATEMENT_TIMEOUT_MS)
  );
  const result: HuntResult = {
    events_read: 0,
    row_cap: limit,
    row_cap_hit: false,
    statement_timeout_ms: timeout,
    timed_out: false,
    matches: 0,
    matches_capped: false,
    reads_address_data: false,
    events_without_address_data: null,
  };
  async function recordFailure() {
    await db`update hunts set state='failed',result=${db.json({ ...result })},finished_at=${clock()}
      where id=${huntId} and state='running'`;
  }
  const [query] = await db<{ document: unknown; since: Date; until: Date }[]>`
  update hunts set state='running' where id=${huntId} and state='queued' returning document,since,until`;
  if (!query) throw new Error('This review has already run or is unavailable.');
  try {
    const checked = validateRuleDocument(query.document);
    const built = checked.ok
      ? compileRule(checked.document, { knownLists: await listNames(db) })
      : undefined;
    if (!built?.ok) {
      result.error = 'not_compilable';
    } else {
      const { rule } = built;
      signal?.throwIfAborted();
      result.reads_address_data = readsAddressData(rule.document);
      const records = await db.begin(async (tx) => {
        await tx`select set_config('statement_timeout',${String(timeout)},true)`;
        const rows = await tx`
      select id::text,at,source,actor_kind,actor_id,target_kind,target_id,action,outcome,asn,country,
       host(ip) ip,user_agent,address_lists from events e
      where e.at>=${query.since} and e.at<${query.until} and e.action=any(${rule.actions}::text[])
      order by e.at,e.id limit ${limit + 1}`;
        return { rows: rows.map((r) => asEvent(eventRow.parse(r))) };
      });
      result.row_cap_hit = records.rows.length > limit;
      const input = records.rows.slice(0, limit);
      result.events_read = input.length;
      if (result.reads_address_data)
        result.events_without_address_data = input.filter(
          (e) => !e.ip && !e.country && e.asn === null && !e.address_lists.length
        ).length;
      const admin = rule.readsContext
        ? await db<
            { key: string }[]
          >`select kind||':'||external_id as key from identities where team_admin`
        : [];
      const { alerts } = evaluateRule(rule, input, {
        accepted: new Set(input.map((e) => e.id)),
        admins: new Set(admin.map((r) => r.key)),
        lists: await loadLists(db, ruleListNames(rule.document), startedAt),
      });
      const groups = new Map<string, Alerting>();
      for (const hit of alerts) {
        const key = JSON.stringify([hit.source, hit.identity, hit.network, hit.subjectKey]);
        const previous = groups.get(key);
        if (!previous) groups.set(key, hit);
        else {
          previous.eventIds = [...new Set([...previous.eventIds, ...hit.eventIds])];
          previous.firstAt = Math.min(previous.firstAt, hit.firstAt);
          previous.lastAt = Math.max(previous.lastAt, hit.lastAt);
          previous.severity = maxSeverity(previous.severity, hit.severity);
        }
      }
      await heartbeat?.();
      signal?.throwIfAborted();
      result.matches = groups.size;
      result.matches_capped = groups.size > HUNT_MATCHES_MAX;
      await db.begin(async (tx) => {
        signal?.throwIfAborted();
        await tx`select set_config('statement_timeout',${String(timeout)},true)`;
        // Take the job before the request, in the same order as lease recovery.
        // Neither completion becomes visible until every match is saved.
        const finishedAt = finishHunt ? await finishHunt(tx, result) : clock();
        const [owned] =
          await tx`select id from hunts where id=${huntId} and state='running' for update`;
        if (!owned) throw new Error('Review no longer running.');
        for (const hit of [...groups.values()].slice(0, HUNT_MATCHES_MAX)) {
          signal?.throwIfAborted();
          const count = hit.eventIds.length,
            minutes = Math.ceil((hit.lastAt - hit.firstAt) / 60000);
          const summary = rule.document.alert.title
            .replaceAll('{count}', String(count))
            .replaceAll('{minutes}', String(minutes));
          const evidence =
            hit.subjectKey === null
              ? { count, minutes }
              : { count, minutes, subject_key: hit.subjectKey };
          await tx`insert into hunt_matches(hunt_id,identity_key,network,event_count,first_at,last_at,sample_event_ids,severity,summary,evidence)
      values (${huntId},${hit.identity},${hit.network},${count},${new Date(hit.firstAt)},${new Date(hit.lastAt)},
       ${hit.eventIds.slice(0, HUNT_SAMPLES)}::bigint[],${hit.severity},${summary},${tx.json(evidence)})`;
        }
        signal?.throwIfAborted();
        await tx`update hunts set state='done',result=${tx.json({ ...result })},finished_at=${finishedAt} where id=${huntId}`;
        signal?.throwIfAborted();
      });
      return result;
    }
  } catch (error) {
    result.timed_out =
      typeof error === 'object' && error !== null && 'code' in error && error.code === '57014';
    result.error = signal?.aborted ? 'cancelled' : 'failed';
    await recordFailure();
    if (!result.timed_out) throw error;
    return result;
  }
  await recordFailure();
  return result;
}
