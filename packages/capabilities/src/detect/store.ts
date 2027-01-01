import { ruleListNames, SEVERITIES, type Severity } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import {
  type Alerting,
  type DetectionRule,
  type JudgedEvent,
  eventRow,
  asEvent,
  identityKeyOf,
  maxSeverity,
  parseIdentityKey,
  TRIMMED_CHARACTERS,
} from './engine.js';
import { listNames, loadLists } from './lists.js';
import {
  BASELINE_METRIC,
  BASELINE_WINDOW,
  enrichedBaselineSchema,
  type EnrichedBaseline,
} from './baselines.js';
import { networkOf } from './net.js';
import { allDetections, platformRules } from './registry.js';
import { evaluateRule } from './language.js';
import { recomputeRisk } from './risk.js';

export { listNames as knownListNames } from './lists.js';
export { refreshBaselines } from './baselines.js';
export const DETECTION_BATCH = 500;
export const ALERT_EVENT_IDS_MAX = 1000;
export const CASE_JOIN_WINDOW_MS = 86_400_000;
const ANOMALY_BASELINE_HISTORY_MS = 90 * 86_400_000;
const ANOMALY_BASELINE_HISTORY_LIMIT = 10_000;
const CONTEXT_LIMIT = 50_000;
/** How long one job keeps working on a rule in smaller pages. The next job continues from there. */
const SMALL_PAGES_MS = 30_000;

/** A page needs more context than one query may load. `read` is how many new events it held. */
class ContextLimitError extends Error {
  override name = 'ContextLimitError';
  constructor(
    message: string,
    readonly read = 0
  ) {
    super(message);
  }
}

export interface DetectionRunOptions {
  db: Sql;
  now: () => Date;
  batchSize?: number;
  signal?: AbortSignal;
  heartbeat?: () => Promise<void>;
  alertOpened?: (data: { alert_id: string; detection: string; severity: Severity }) => void;
  caseOpened?: (data: { case_id: string; severity: Severity }) => void;
}
export interface DetectionRunSummary {
  detections: number;
  events_judged: number;
  alerts_opened: number;
  alerts_updated: number;
  cases_opened: number;
  cases_joined: number;
  skipped_no_history: number;
}
export function definitionOf(rule: DetectionRule) {
  return { actions: rule.actions, window_seconds: rule.windowMs / 1000 };
}
// Sync installed files atomically. A changed file creates a new version and requires
// a fresh activation. An unchanged one keeps its cursor, proof and activation time.
export async function ensureDetectionRows(db: Sql | TransactionSql) {
  async function install(tx: TransactionSql) {
    await tx`select pg_advisory_xact_lock(hashtextextended('application-rule-catalog',0))`;
    for (const rule of platformRules()) {
      const document = tx.json(rule.document);
      const [row] = await tx<{ id: string; version: number; builtin: boolean; same: boolean }[]>`
    select d.id,d.version,d.builtin,v.document=${document}::jsonb as same
     from detections d left join detection_versions v on v.detection_id=d.id and v.version=d.version
     where d.key=${rule.key} for update of d`;
      if (row && !row.builtin) throw new Error('An installed rule key is already in use.');
      if (row?.same) continue;
      const version = (row?.version ?? 0) + 1;
      const [saved] = await tx<
        { id: string }[]
      >`insert into detections(key,title,description,severity,builtin,definition,kind,version,created_by)
     values(${rule.key},${rule.title},${rule.description},${rule.severity},true,${tx.json(definitionOf(rule))},'rule',${version},'system')
     on conflict(key) do update set title=excluded.title,description=excluded.description,severity=excluded.severity,
       definition=excluded.definition,kind='rule',version=excluded.version,enabled=false,enabled_at=null,
       last_replay_at=null,last_replay_passed=null,last_proved_at=null,updated_at=now() where detections.builtin
       returning id`;
      if (!saved) throw new Error('Could not install application rule.');
      await tx`insert into detection_versions(detection_id,version,document,created_by_kind)
    values(${saved.id},${version},${document},'system')`;
    }
  }
  if ('savepoint' in db) await db.savepoint(install);
  else await db.begin(install);
}
export async function highWaterMark(db: Sql | TransactionSql) {
  const [row] = await db<{ last: string }[]>`select coalesce(max(id),0)::text as last from events`;
  return row?.last ?? '0';
}
export interface Range {
  since: Date;
  until: Date;
}
function buildTargetScope(
  tx: TransactionSql,
  rows: readonly { target_kind: string | null; target_id: string | null }[]
) {
  const pairSet = new Set<string>();
  const pairKinds: string[] = [];
  const pairIds: string[] = [];
  const kindOnlySet = new Set<string>();
  const idOnlySet = new Set<string>();

  for (const row of rows) {
    const rawKind = row.target_kind;
    const rawId = row.target_id;
    const hasKind = rawKind !== null && rawKind.trim().length > 0;
    const hasId = rawId !== null && rawId.trim().length > 0;
    if (hasKind && hasId) {
      const pairKey = JSON.stringify([rawKind, rawId]);
      if (!pairSet.has(pairKey)) {
        pairSet.add(pairKey);
        pairKinds.push(rawKind);
        pairIds.push(rawId);
      }
      if (rawKind.trim() === 'target') idOnlySet.add(rawId);
    } else if (hasKind) {
      kindOnlySet.add(rawKind);
    } else if (hasId) {
      idOnlySet.add(rawId);
    }
  }

  const kindOnly = [...kindOnlySet];
  const idOnly = [...idOnlySet];
  const clauses = [];
  if (pairKinds.length > 0) {
    clauses.push(
      tx`(e.target_kind, e.target_id) in (select t.kind, t.id from unnest(${pairKinds}::text[], ${pairIds}::text[]) as t(kind, id))`
    );
  }
  if (kindOnly.length > 0) {
    clauses.push(
      tx`(e.target_kind = any(${kindOnly}::text[]) and (e.target_id is null or btrim(e.target_id) = ''))`
    );
  }
  if (idOnly.length > 0) {
    clauses.push(
      tx`((e.target_kind is null or btrim(e.target_kind) = '' or btrim(e.target_kind) = 'target') and e.target_id = any(${idOnly}::text[]))`
    );
  }
  const hasSubjects = clauses.length > 0;
  if (!hasSubjects) return { hasSubjects, fragment: tx`and false` };
  if (clauses.length === 1) return { hasSubjects, fragment: tx`and ${clauses[0]!}` };
  if (clauses.length === 2)
    return { hasSubjects, fragment: tx`and (${clauses[0]!} or ${clauses[1]!})` };
  return {
    hasSubjects,
    fragment: tx`and (${clauses[0]!} or ${clauses[1]!} or ${clauses[2]!})`,
  };
}

// Only static query fragments reach SQL. A rule selects an enum of action labels.
// A single source and subject are always required for multi-record matches.
export async function evaluatePage(
  tx: TransactionSql,
  rule: DetectionRule,
  options: {
    after: string;
    through: string;
    limit: number;
    now: Date;
    range?: Range;
    enabledAt?: Date | null;
  }
) {
  const { after, through, limit, range, now, enabledAt } = options;
  const fresh = await tx<
    {
      id: string;
      at: Date;
      source: string;
      actor_kind: string;
      actor_id: string | null;
      target_kind: string | null;
      target_id: string | null;
      ip: string | null;
      user_agent: string | null;
    }[]
  >`
  select id::text,at,source,actor_kind,actor_id,target_kind,target_id,host(ip) as ip,user_agent from events e where e.id>${after}::bigint and e.id<=${through}::bigint
   and action=any(${rule.actions}::text[])
   ${range ? tx`and at>=${range.since} and at<${range.until}` : tx``}
   ${enabledAt ? tx`and at>${enabledAt}` : tx``}
   order by e.id limit ${limit}`;
  const last = fresh.at(-1)?.id ?? through;
  const done = fresh.length < limit || last === through;
  const cursor = done ? through : last;
  if (!fresh.length) return { cursor, done, read: 0, alerts: [], skippedNoHistory: 0 };
  const instants = fresh.map((r) => r.at.getTime());
  const start = Math.min(...instants) - (rule.document.match.single ? 0 : rule.windowMs);
  // JS Dates round down to milliseconds. Include the final record even if the DB
  // stores fractional milliseconds. The accepted ID set still bounds new matches.
  const endExclusive = Math.max(...instants) + 1;
  // Context can only contribute within a source and a matching subject. Avoid
  // loading unrelated identities when evaluating long history windows.
  const sources = [...new Set(fresh.map((row) => row.source))];
  const usesTarget =
    rule.document.match.threshold?.group_by.includes('target_identity') ||
    rule.document.match.sequence?.steps.some((s) => s.key === 'target_identity');
  const identities = [
    ...new Set(
      fresh
        .flatMap((row) => [row.actor_id, usesTarget ? row.target_id : null])
        .filter((id) => id !== null)
    ),
  ];
  const networks = [
    ...new Set(fresh.map((row) => networkOf(row.ip)).filter((net): net is string => net !== null)),
  ];
  const userAgents = [
    ...new Set(
      fresh.map((row) => row.user_agent?.trim() ?? '').filter((ua): ua is string => ua.length > 0)
    ),
  ];
  const targetScope = buildTargetScope(tx, fresh);
  const scoped = rule.document.match.single
    ? tx`and e.id=any(${fresh.map((row) => row.id)}::bigint[])`
    : rule.document.alert.subject.includes('identity')
      ? identities.length === 0
        ? tx`and false`
        : usesTarget
          ? tx`and (e.actor_id=any(${identities}::text[]) or e.target_id=any(${identities}::text[]))`
          : tx`and e.actor_id=any(${identities}::text[])`
      : rule.document.alert.subject.includes('target')
        ? targetScope.fragment
        : rule.document.alert.subject.includes('network')
          ? networks.length > 0
            ? tx`and e.ip is not null and e.ip <<= any(${networks}::cidr[])`
            : tx`and false`
          : rule.document.alert.subject.includes('user_agent')
            ? userAgents.length > 0
              ? tx`and btrim(e.user_agent,${TRIMMED_CHARACTERS})=any(${userAgents}::text[])`
              : tx`and false`
            : tx``;
  const records = await tx`
   select e.id::text,e.at,e.source,e.actor_kind,e.actor_id,e.target_kind,e.target_id,e.action,e.outcome,
     e.asn,e.country,host(e.ip) as ip,e.user_agent,e.address_lists
   from events e where e.action=any(${rule.actions}::text[]) and e.id<=${through}::bigint
    and e.source=any(${sources}::text[]) ${scoped}
    and e.at>=${new Date(start)} and e.at<${new Date(endExclusive)}
    ${range ? tx`and e.at>=${range.since} and e.at<${range.until}` : tx``}
    ${enabledAt && !rule.needsBaseline ? tx`and e.at>${enabledAt}` : tx``}
    order by e.at,e.id limit ${CONTEXT_LIMIT + 1}`;
  if (records.length > CONTEXT_LIMIT)
    throw new ContextLimitError(
      'Too many context records. Select a shorter time range.',
      fresh.length
    );
  const input = records.map((row) => asEvent(eventRow.parse(row)));
  const admins = rule.readsContext
    ? await tx<{ key: string }[]>`
   select kind||':'||external_id as key from identities where team_admin and external_id=any(
   ${identities}::text[])`
    : [];
  const baselines = new Map<string, EnrichedBaseline>();
  if (
    rule.document.match.anomaly !== undefined &&
    rule.needsBaseline &&
    rule.document.match.anomaly.by === 'identity' &&
    identities.length > 0
  ) {
    const baselineRows = await tx<{ subject_kind: string; subject_id: string; stats: unknown }[]>`
      select subject_kind, subject_id, stats from baselines
      where metric = ${BASELINE_METRIC} and window_name = ${BASELINE_WINDOW}
        and subject_id = any(${identities}::text[])`;
    for (const row of baselineRows) {
      const parsed = enrichedBaselineSchema.safeParse(row.stats);
      if (parsed.success) {
        baselines.set(`${row.subject_kind}:${row.subject_id}`, parsed.data);
      }
    }
  }
  let baselineHistory: JudgedEvent[] = [];
  if (rule.document.match.anomaly !== undefined && rule.needsBaseline) {
    const by = rule.document.match.anomaly.by;
    let historyScope: typeof targetScope.fragment | null = null;
    if (by === 'identity') {
      const missingIdentityIds = [
        ...new Set(
          fresh
            .filter((row) => {
              const key = identityKeyOf(row.actor_kind, row.actor_id);
              return key !== null && !baselines.has(key);
            })
            .map((row) => row.actor_id)
            .filter((id): id is string => id !== null)
        ),
      ];
      if (missingIdentityIds.length > 0) {
        historyScope = tx`and e.actor_id=any(${missingIdentityIds}::text[])`;
      }
    } else if (by === 'network') {
      if (networks.length > 0) {
        historyScope = tx`and e.ip is not null and e.ip <<= any(${networks}::cidr[])`;
      }
    } else if (by === 'user_agent') {
      if (userAgents.length > 0) {
        historyScope = tx`and btrim(e.user_agent,${TRIMMED_CHARACTERS})=any(${userAgents}::text[])`;
      }
    } else if (targetScope.hasSubjects) {
      historyScope = targetScope.fragment;
    }
    if (historyScope !== null) {
      const historyStart = start - ANOMALY_BASELINE_HISTORY_MS;
      const historyRows = await tx`
        select e.id::text,e.at,e.source,e.actor_kind,e.actor_id,e.target_kind,e.target_id,e.action,e.outcome,
          e.asn,e.country,host(e.ip) as ip,e.user_agent,e.address_lists
        from events e where e.action=any(${rule.actions}::text[]) and e.id<=${through}::bigint
          and e.source=any(${sources}::text[]) ${historyScope}
          and e.at>=${new Date(historyStart)} and e.at<${new Date(start)}
        order by e.at desc,e.id desc limit ${ANOMALY_BASELINE_HISTORY_LIMIT}`;
      baselineHistory = historyRows.map((row) => asEvent(eventRow.parse(row)));
    }
  }
  const judged = evaluateRule(rule, input, {
    accepted: new Set(fresh.map((r) => r.id)),
    lists: await loadLists(tx, ruleListNames(rule.document), now),
    admins: new Set(admins.map((a) => a.key)),
    ...(baselines.size > 0 ? { baselines } : {}),
    ...(baselineHistory.length > 0 ? { baselineHistory } : {}),
  });
  return { cursor, done, read: fresh.length, ...judged };
}

export async function enqueueCase(
  tx: TransactionSql,
  caseId: string,
  severity: Severity,
  at: Date,
  now: Date
) {
  const result = await tx`
  insert into analysis_items(kind,subject_id,priority,created_at)
  select 'case',${caseId}::uuid,${SEVERITIES.indexOf(severity)},${now}
   where not exists(select 1 from analysis_items where kind='case' and subject_id=${caseId} and completed_at>=${at})
  on conflict(kind,subject_id) where state in ('queued','claimed') do nothing returning id`;
  return result.length > 0;
}
async function recordAlert(
  tx: TransactionSql,
  rule: DetectionRule,
  id: string,
  hit: Alerting,
  now: Date,
  historical: boolean
) {
  const who = hit.identity ? parseIdentityKey(hit.identity) : null;
  const since = new Date(hit.firstAt - CASE_JOIN_WINDOW_MS);
  const until = new Date(hit.lastAt + CASE_JOIN_WINDOW_MS);
  const first = new Date(hit.firstAt),
    last = new Date(hit.lastAt);
  const ids = hit.identity ? [hit.identity] : [];
  const networks = hit.network ? [hit.network] : [];
  // A case must share a source and a subject. This also serializes overlapping
  // rule evaluations without relying on a subject string as a database lock key.
  await tx`select pg_advisory_xact_lock(hashtextextended('case-activity',0))`;
  // Explicit historical jobs can be retried after their transaction commits.
  // An exact replay of retained evidence must not undo an operator's closure.
  if (historical && hit.eventIds.length <= ALERT_EVENT_IDS_MAX) {
    const [recorded] = await tx<{ case_id: string }[]>`
      select case_id from alerts where detection_id=${id} and rule_version=${rule.version ?? 1}
       ${hit.subjectKey === null ? tx`and subject_key is null` : tx`and subject_key=${hit.subjectKey}`}
       and case_id is not null and first_event_at<=${first} and last_event_at>=${last}
       and event_ids @> ${hit.eventIds}::bigint[] limit 1`;
    if (recorded)
      return { caseId: recorded.case_id, created: false, alertId: null, changed: false };
  }
  const [existing] = await tx<{ id: string; severity: Severity }[]>`
  select c.id,c.severity from cases c where c.status='open' and exists(
   select 1 from alerts a join events e on e.id=a.event_ids[1] where a.case_id=c.id
   and e.source=${hit.source} and a.state<>'closed'
   and a.first_event_at<=${until} and a.last_event_at>=${since}
   and ((a.actor_kind=${who?.kind ?? null} and a.actor_id=${who?.id ?? null})
     or a.network=${hit.network} or a.subject_key=${hit.subjectKey}))
  order by c.last_alert_at desc,c.id limit 1 for update`;
  const severity = existing ? maxSeverity(existing.severity, hit.severity) : hit.severity;
  let caseId = existing?.id;
  if (caseId) {
    await tx`update cases set severity=${severity},last_alert_at=greatest(last_alert_at,${last}),
   identity_keys=array(select distinct unnest(identity_keys||${ids}::text[])),
   network_keys=array(select distinct unnest(network_keys||${networks}::text[])),
   updated_at=${now} where id=${caseId}`;
  } else {
    const [created] = await tx<{ id: string }[]>`
   insert into cases(title,severity,written_by_kind,identity_keys,network_keys,opened_at,last_alert_at,updated_at)
    values(${rule.title},${severity},'system',${ids}::text[],${networks}::text[],${now},${last},${now}) returning id`;
    if (!created) throw new Error('Unable to create case.');
    caseId = created.id;
  }
  const merge = Math.min(CASE_JOIN_WINDOW_MS, rule.windowMs);
  const [prior] = await tx<
    {
      id: string;
      ids: string[];
      event_count: number;
      severity: Severity;
      last_id: string | null;
      first_event_at: Date;
      last_event_at: Date;
    }[]
  >`
  select id,event_ids::text[] ids,event_count,severity,first_event_at,last_event_at,evidence->>'last_id' as last_id from alerts
  where case_id=${caseId} and detection_id=${id} and state<>'closed'
    and actor_kind is not distinct from ${who?.kind ?? null}::text and actor_id is not distinct from ${who?.id ?? null}::text
    and network is not distinct from ${hit.network}::text
    ${hit.subjectKey === null ? tx`and subject_key is null` : tx`and subject_key=${hit.subjectKey}`}
    and rule_version=${rule.version ?? 1}
    and last_event_at>=${new Date(hit.firstAt - merge)} and first_event_at<=${new Date(hit.lastAt + merge)}
  order by last_event_at desc limit 1 for update`;
  const events = new Set(prior?.ids);
  const high = BigInt(prior?.last_id ?? 0);
  const added = hit.eventIds.filter(
    (event) =>
      !events.has(event) &&
      (!prior || prior.event_count < ALERT_EVENT_IDS_MAX || BigInt(event) > high)
  );
  const latest = added.reduce((n, value) => (BigInt(value) > n ? BigInt(value) : n), high);
  const count = (prior?.event_count ?? 0) + added.length;
  const sample = [...events, ...added].slice(0, ALERT_EVENT_IDS_MAX);
  const minutes = prior
    ? Math.ceil(
        (Math.max(hit.lastAt, prior.last_event_at.getTime()) -
          Math.min(hit.firstAt, prior.first_event_at.getTime())) /
          60000
      )
    : hit.evidence.minutes;
  const summary = rule.document.alert.title
    .replaceAll('{count}', String(count))
    .replaceAll('{minutes}', String(minutes));
  const data = tx.json({ count, minutes, last_id: String(latest) });
  if (prior) {
    if (added.length)
      await tx`update alerts set severity=${maxSeverity(prior.severity, hit.severity)},
    first_event_at=least(first_event_at,${first}),last_event_at=greatest(last_event_at,${last}),
    event_ids=${sample}::bigint[],event_count=${count},summary=${summary},evidence=${data},
    updated_at=${now} where id=${prior.id}`;
    return { caseId, created: false, alertId: null, changed: added.length > 0 };
  }
  const [alert] = await tx<{ id: string }[]>`
  insert into alerts(detection_id,case_id,at,severity,actor_kind,actor_id,network,subject_key,event_ids,event_count,
    first_event_at,last_event_at,summary,evidence,rule_version,updated_at)
  values(${id},${caseId},${now},${hit.severity},${who?.kind ?? null},${who?.id ?? null},${hit.network},${hit.subjectKey},
    ${sample}::bigint[],${count},${first},${last},${hit.summary},${data},${rule.version ?? 1},${now}) returning id`;
  if (!alert) throw new Error('Unable to record alert.');
  await enqueueCase(tx, caseId, severity, now, now);
  return { caseId, created: !existing, alertId: alert.id, changed: true };
}

async function run(options: DetectionRunOptions, key?: string, range?: Range) {
  const { db } = options;
  await ensureDetectionRows(db);
  const upTo = await highWaterMark(db);
  const rules = await allDetections(db, await listNames(db));
  if (key !== undefined && !rules.some((rule) => rule.key === key))
    throw new Error('Unknown rule.');
  const limit = Math.max(1, Math.min(options.batchSize ?? DETECTION_BATCH, DETECTION_BATCH));
  const result: DetectionRunSummary = {
    detections: 0,
    events_judged: 0,
    alerts_opened: 0,
    alerts_updated: 0,
    cases_joined: 0,
    cases_opened: 0,
    skipped_no_history: 0,
  };
  const evaluated = new Set<string>();
  async function evaluate(rule: DetectionRule, size: number, stopAt = Infinity) {
    let after = '0';
    for (;;) {
      options.signal?.throwIfAborted();
      const batch = await db.begin(async (tx) => {
        await tx`select set_config('statement_timeout','30000',true)`;
        const [row] = await tx<
          {
            id: string;
            enabled: boolean;
            version: number;
            enabled_at: Date | null;
            cursor: string;
          }[]
        >`
     select id,enabled,version,enabled_at,cursor_event_id::text as cursor from detections where key=${rule.key} for update`;
        if (
          !row ||
          row.version !== rule.version ||
          (!range && (!row.enabled || BigInt(row.cursor) >= BigInt(upTo)))
        )
          return null;
        const now = options.now();
        const page = await evaluatePage(tx, rule, {
          after: range ? after : row.cursor,
          through: upTo,
          limit: size,
          now,
          ...(range ? { range } : { enabledAt: row.enabled_at }),
        });
        const updates = [];
        for (const hit of page.alerts) {
          options.signal?.throwIfAborted();
          const update = await recordAlert(tx, rule, row.id, hit, now, range !== undefined);
          updates.push({ ...update, severity: hit.severity });
        }
        await tx`update detections set last_run_at=${now}
     ${range ? tx`` : tx`,cursor_event_id=${page.cursor}::bigint`} where id=${row.id}`;
        return { page, updates };
      });
      if (!batch) break;
      evaluated.add(rule.key);
      after = batch.page.cursor;
      result.events_judged += batch.page.read;
      result.skipped_no_history += batch.page.skippedNoHistory;
      for (const update of batch.updates) {
        if (!update.alertId) {
          if (update.changed) result.alerts_updated++;
          continue;
        }
        result.alerts_opened++;
        options.alertOpened?.({
          alert_id: update.alertId,
          detection: rule.key,
          severity: update.severity,
        });
        if (update.created) {
          result.cases_opened++;
          options.caseOpened?.({ case_id: update.caseId, severity: update.severity });
        } else result.cases_joined++;
      }
      if (batch.page.done || options.now().getTime() >= stopAt) break;
      await options.heartbeat?.();
    }
  }
  // Returns the number of new events in a page that needs too much context, or 0 if no page did.
  // The rule's cursor stays before that page. Any other error stops the run, and so does a check
  // of stored activity, because its range can be shortened.
  async function eventsInOversizedPage(rule: DetectionRule, size: number, stopAt?: number) {
    try {
      await evaluate(rule, size, stopAt);
      return 0;
    } catch (error) {
      if (range || !(error instanceof ContextLimitError)) throw error;
      return error.read;
    }
  }
  const oversized: { rule: DetectionRule; read: number }[] = [];
  for (const rule of rules) {
    if (key !== undefined && rule.key !== key) continue;
    const read = await eventsInOversizedPage(rule, limit);
    if (read > 0) oversized.push({ rule, read });
  }
  await db.begin((tx) => recomputeRisk(tx, options.now()));
  // Fewer new events need less context but take more pages, so this waits for the other rules and
  // the risk scores. Pages do not grow again in the same job, because each page that is too large
  // costs a full query. Time runs out only after a page that fits, so every job makes progress.
  const alerts = () => result.alerts_opened + result.alerts_updated;
  const scored = alerts();
  const unfinished: string[] = [];
  for (const { rule, read } of oversized) {
    const stopAt = options.now().getTime() + SMALL_PAGES_MS;
    let left = read;
    while (left > 1) left = await eventsInOversizedPage(rule, Math.floor(left / 2), stopAt);
    if (left === 1) unfinished.push(rule.key);
  }
  if (alerts() > scored) await db.begin((tx) => recomputeRisk(tx, options.now()));
  // The other rules are done. Fail the job so that it does not look as if every rule finished.
  if (unfinished.length > 0)
    throw new ContextLimitError(
      `Too many context records for these rules: ${unfinished.join(', ')}.`
    );
  return { ...result, detections: evaluated.size };
}
export function evaluateNewEvents(options: DetectionRunOptions) {
  return run(options);
}
export function rerunDetection(options: DetectionRunOptions & Range & { key: string }) {
  return run(options, options.key, { since: options.since, until: options.until });
}
