import { env } from 'node:process';
import { inboxNoticeSchema, inboxRecords, type InboxNotice } from '@panoptes/core';
import type { Sql, TransactionSql as Tx } from '@panoptes/db';
import { discordRelay, type Delivery, type Relay } from './inbox-discord.js';
import { runAlertSinksCycle, type SinkDispatchOptions } from './notifications/dispatch.js';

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
  await tx`with work as (
      select t.*,md5(t.kind||t.id::text||extract(epoch from t.due_at)::text)::uuid as occurrence
      from workflow_tickets t cross join inbox_runtime r
      where t.active and t.due_at between r.installed_at and ${now}
    ), late as (
      select w.* from work w where not exists(
        select 1 from inbox_notices n where n.kind='overdue' and n.event_key=w.occurrence)
      order by w.due_at,w.id limit ${batch}
    ) select inbox_publish('overdue',occurrence,kind,id,severity,${now}) from late`;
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
      select * from inbox_notices where delivery='queued' and (retry_at is null or retry_at<=${now})
      order by created_at,id limit ${batch} for update
    ) select n.*,
    (n.created_at>=${now}::timestamptz-interval '24 hours'
      and (n.kind='test' or exists(select 1 from inbox_topics t where t.kind=n.kind and t.discord))
      and case
        when n.kind='overdue' then exists(select 1 from workflow_tickets t
          where (t.kind,t.id)=(n.subject,n.subject_id) and t.due_at<=${now}
            and md5(t.kind||t.id::text||extract(epoch from t.due_at)::text)::uuid=n.event_key)
        when n.kind='proposal' then exists(select 1 from response_actions a
          where a.id=n.subject_id and a.state='proposed' and a.expires_at>${now})
        when n.kind='response' then exists(select 1 from response_actions a
          where a.id=n.subject_id and a.state=n.outcome)
        when n.kind='provider_stale' then exists(select 1 from inbox_health h join provider_feeds p
          on md5(p.source)::uuid=h.fingerprint where h.id=n.event_key and p.configured and p.current_scope
            and coalesce(p.last_ok_at,p.created_at)<=h.since_at)
        when n.kind='job_failed' then exists(select 1 from inbox_health h where h.id=n.event_key)
        when n.subject='alert' then exists(select 1 from alerts a where a.id=n.subject_id and a.state<>'closed')
        when n.subject='case' then exists(select 1 from cases c where c.id=n.subject_id and c.status='open'
          and (n.kind<>'case_raised' or n.severity=c.severity))
        when n.subject='finding' then exists(select 1 from findings f where f.id=n.subject_id
          and f.status in ('open','triaged','awaiting_promotion')
          and (n.kind<>'finding' or f.severity in ('critical','high')))
        else n.kind in ('test','digest') end) as relevant
    from samples n order by n.created_at,n.id`;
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
