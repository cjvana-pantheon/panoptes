import { env } from 'node:process';
import { loadLogSources } from '@panoptes/capabilities';
import {
  LOG_SOURCE_STOPPED_MIN_HOURS,
  inboxNoticeSchema,
  inboxRecords,
  type InboxNotice,
} from '@panoptes/core';
import type { Sql, TransactionSql as Tx } from '@panoptes/db';
import { discordRelay, type Delivery, type Relay } from './inbox-discord.js';
import { runAlertSinksCycle, type SinkDispatchOptions } from './notifications/dispatch.js';
import { noticeRank, noticeStillOpen, unansweredWork } from './notifications/notices.js';

const capacity = 20;
const batch = 250;

// Due work is keyed by the deadline, feed incidents by the last healthy period.
// Newly installed desks count older deadlines only in their daily total.
async function collect(tx: Tx, now: Date, last: Date | null) {
  await tx`delete from inbox_health h where h.kind='provider' and not exists(
    select 1 from provider_feeds p where p.configured and p.current_scope and md5(p.source)::uuid=h.fingerprint)`;
  await tx`insert into inbox_health(kind,fingerprint,since_at)
    select 'provider',md5(source)::uuid,greatest(installed_at,coalesce(last_ok_at,created_at))
    from provider_feeds cross join inbox_runtime where configured and current_scope
    on conflict(kind,fingerprint) do update set since_at=excluded.since_at,id=excluded.id
    where inbox_health.since_at<excluded.since_at`;
  await tx`with late as (
    select h.id from inbox_health h where h.kind='provider'
      and h.since_at<=${now}::timestamptz-interval '30 minutes'
      and not exists(select 1 from inbox_notices n where n.event_key=h.id and n.kind='provider_stale')
    order by h.since_at,h.id limit ${batch}
  ) select inbox_publish('provider_stale',id,'provider',id,null,${now}) from late`;
  const stopped = (
    await loadLogSources(tx, now, { quietHours: LOG_SOURCE_STOPPED_MIN_HOURS })
  ).filter((source) => source.status === 'stopped');
  const names = stopped.map((source) => `${source.source_type}:${source.source_name}`);
  await tx`delete from inbox_health where kind='log_source'
    and not fingerprint=any(select md5(name)::uuid from unnest(${names}::text[]) as name)`;
  await tx`insert into inbox_health(kind,fingerprint,since_at,label)
    select 'log_source',md5(s.name)::uuid,s.since_at,s.name
    from unnest(${names}::text[],${stopped.map((source) => source.last_arrival_at)}::timestamptz[])
      as s(name,since_at) cross join inbox_runtime r where s.since_at>=r.installed_at
    on conflict(kind,fingerprint) do update set since_at=excluded.since_at`;
  // One failed collector can silence hundreds of sources, so those that stop together share a notice.
  await tx`with shared as materialized (select gen_random_uuid() as key), fresh as (
    update inbox_health h set notice_key=shared.key from shared
    where h.kind='log_source' and h.notice_key is null returning h.id,h.since_at,h.notice_key
  ) select inbox_publish('log_source_stopped',notice_key,'log_source',
      (array_agg(id order by since_at,id))[1],null,${now},null,count(*)::int)
    from fresh group by notice_key`;
  await tx`with work as (
      select t.*,md5(t.kind||t.id::text||extract(epoch from t.due_at)::text)::uuid as occurrence
      from workflow_tickets t cross join inbox_runtime r
      where t.active and t.due_at between r.installed_at and ${now}
    ), late as (
      select w.* from work w where not exists(
        select 1 from inbox_notices n where n.kind='overdue' and n.event_key=w.occurrence)
      order by w.due_at,w.id limit ${batch}
    ) select inbox_publish('overdue',occurrence,kind,id,severity,${now}) from late`;
  // One reminder covers everything that waits, so an old backlog is a single message. It repeats
  // every 4 hours while something critical is active, otherwise daily.
  await tx`with waiting as (${unansweredWork(tx, now)}), summary as (
      select count(*)::int as total,(count(*) filter(where is_case))::int as cases,
        case when bool_or(severity='critical') then 'critical' else 'high' end as severity,
        case when bool_or(severity='critical' and active_at>${now}::timestamptz-interval '24 hours')
          then interval '4 hours' else interval '24 hours' end as pause
      from waiting
    ) select inbox_publish('unanswered',gen_random_uuid(),'summary',null,severity,${now},null,total,cases)
      from summary where total>0 and not exists(select 1 from inbox_notices n
        where n.kind='unanswered' and n.created_at>${now}::timestamptz-pause)`;
  const morning = new Date(now);
  morning.setUTCHours(8, 0, 0, 0);
  if (last && last < morning && now >= morning) {
    await tx`select inbox_publish('digest',md5(${morning.toISOString()})::uuid,'summary',null,null,${now},null,
      count(*) filter(where kind='finding' and severity in ('high','critical'))::int,
      count(*) filter(where kind='case')::int,
      count(*) filter(where due_at<=${now})::int)
      from workflow_tickets where active`;
  }
}

async function record(tx: Tx, notice: InboxNotice, result: Delivery, now: Date) {
  const acknowledged =
    await tx`update inbox_attempts set result=${result.state} where notice_id=${notice.id}
    and attempt=${notice.attempts} and result='posting'`;
  if (!acknowledged.count) return;
  const temporary = result.state === 'unavailable' || result.state === 'limited';
  const next = result.state === 'limited' ? result.seconds : notice.attempts * 60;
  const until = new Date(now.getTime() + Math.ceil(next * 1000));
  if (result.state === 'limited') await tx`update inbox_runtime set paused_until=${until}`;
  const status =
    temporary && notice.attempts < 3
      ? 'queued'
      : result.state === 'unknown' || result.state === 'sent'
        ? result.state
        : 'failed';
  const retryAt = status === 'queued' ? until : null;
  await tx`update inbox_notices set delivery=${status},retry_at=${retryAt},
    grouped=${retryAt ? 0 : notice.grouped}
    where id=${notice.id} and delivery='posting'`;
  // The inbox_runtime lock permits one outstanding POST. Its single attempt
  // row owns the budget and the acknowledgement, even after a worker restart.
  // On a known temporary failure release each member for a fresh eligibility
  // check. Never replay the old count, or retry a lost acknowledgement.
  if (notice.grouped) {
    const memberStatus = status === 'sent' ? 'grouped' : status;
    await tx`with members as (
      select id from inbox_notices where delivery='posting' and attempts=${notice.attempts}
      limit ${Math.min(notice.grouped, batch - 1)}
    ) update inbox_notices n set delivery=${memberStatus},retry_at=${retryAt}
      from members m where n.id=m.id`;
  }
  await tx`insert into audit_log(at,actor_kind,capability,target_kind,target_id,outcome,args)
    values(${now},'system','notifications.delivery','notice',${notice.id},
      ${result.state === 'sent' ? 'ok' : 'error'},
      ${tx.json({ attempt: notice.attempts, result: result.state, grouped: notice.grouped })})`;
}

// Check the current state at send time and on every retry.
async function candidates(tx: Tx, now: Date) {
  const rows = await tx`with samples as (
      select n.* from inbox_notices n where delivery='queued' and (retry_at is null or retry_at<=${now})
      order by ${noticeRank(tx)} desc,created_at,id limit ${batch} for update
    ) select n.*,
    (n.created_at>=${now}::timestamptz-interval '24 hours'
      and (n.kind='test' or exists(select 1 from inbox_topics t where t.kind=n.kind and t.discord))
      and ${noticeStillOpen(tx, now)}) as relevant
    from samples n order by ${noticeRank(tx)} desc,n.created_at,n.id`;
  const send: InboxNotice[] = [],
    skip: string[] = [];
  for (const row of rows) {
    const notice = inboxNoticeSchema.parse(row);
    if (row.relevant === true) send.push(notice);
    else skip.push(notice.id);
  }
  if (skip.length)
    await tx`update inbox_notices set delivery='skipped',retry_at=null where id=any(${skip}::uuid[])`;
  return send;
}

async function reserve(tx: Tx, now: Date, channel: Relay['channel']) {
  const [row] = await tx`select * from inbox_runtime for update`;
  const state = inboxRecords.inbox_runtime.fromRow(row);
  if (state.checked_at && state.checked_at > now) return null;
  await tx`update inbox_runtime set checked_at=${now},channel=${channel}`;
  if (
    !state.checked_at ||
    Math.floor(now.getTime() / 60000) !== Math.floor(state.checked_at.getTime() / 60000)
  )
    await collect(tx, now, state.checked_at);
  const [inFlight] = await tx`select n.*,a.started_at from inbox_notices n join inbox_attempts a
    on n.id=a.notice_id and n.attempts=a.attempt
    where n.delivery='posting' and a.result='posting' limit 1`;
  if (inFlight) {
    if (
      inFlight.started_at instanceof Date &&
      now.getTime() - inFlight.started_at.getTime() < 60000
    )
      return null;
    // A lost acknowledgement may mean the send succeeded. Never repeat it.
    await record(tx, inboxNoticeSchema.parse(inFlight), { state: 'unknown' }, now);
  }
  if (channel !== 'ready') {
    await tx`update inbox_notices set delivery='skipped',retry_at=null where delivery='queued'`;
    return null;
  }
  if (state.paused_until && state.paused_until > now) return null;
  const [budget] = await tx<{ used: number }[]>`select count(*)::int as used from (
    select 1 from inbox_attempts where started_at>${now}::timestamptz-interval '1 hour'
    limit ${capacity}
  ) recent`;
  if (!budget || budget.used >= capacity) return null;
  const [head, ...others] = await candidates(tx, now);
  if (!head) return null;
  // A shared outcome must leave every member with the same retry allowance.
  const group =
    budget.used === capacity - 1 && head.kind !== 'test'
      ? others.filter((x) => x.kind !== 'test' && x.attempts === head.attempts).map((x) => x.id)
      : [];
  if (group.length)
    await tx`update inbox_notices set delivery='posting',attempts=attempts+1,retry_at=null,grouped=0
      where id=any(${group}::uuid[])`;
  const [updated] = await tx`update inbox_notices set delivery='posting',attempts=attempts+1,
    grouped=${group.length},retry_at=null where id=${head.id} returning *`;
  const reserved = inboxNoticeSchema.parse(updated);
  await tx`insert into inbox_attempts(notice_id,attempt,started_at,result) values (
    ${head.id},${reserved.attempts},${now},'posting')`;
  return reserved;
}

export async function runInboxCycle(
  db: Sql,
  now: Date,
  relay: Relay,
  signal?: AbortSignal,
  sinkOptions?: {
    readonly env?: Readonly<Record<string, string | undefined>>;
    readonly dispatch?: SinkDispatchOptions;
  }
): Promise<void> {
  if (signal?.aborted) return;
  const notice = await db.begin((tx) => reserve(tx, now, relay.channel));
  if (notice && relay.channel === 'ready') {
    // Return the connection to the pool before attempting a delivery.
    const started = performance.now();
    const result = await relay.send(notice, signal).catch((): Delivery => ({ state: 'unknown' }));
    const finished = new Date(now.getTime() + Math.ceil(performance.now() - started));
    await db.begin(async (tx) => {
      await tx`select singleton from inbox_runtime for update`;
      await record(tx, notice, result, finished);
    });
  }
  if (signal?.aborted) return;
  await runAlertSinksCycle(db, now, sinkOptions?.env ?? env, {
    ...sinkOptions?.dispatch,
    ...(signal ? { signal } : {}),
  });
}
export function inboxCycle(db: Sql, now: Date, signal?: AbortSignal): Promise<void> {
  return runInboxCycle(db, now, discordRelay(env), signal);
}
