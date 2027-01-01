// Searches everything already stored for one indicator, including events from before the
// indicator was added, and says per host whether the activity has stopped.

import {
  IOC_ACTIVITY_STATUSES,
  IOC_ACTIVITY_VERDICTS,
  IOC_LOG_BEHIND_SECONDS,
  IOC_UNCLEAR_REASONS,
  type IocActivityStatus,
  PanoptesError,
  type SiemIocType,
  judgeIocActivity,
  overallIocVerdict,
  siemIocFromRow,
  siemIocRecordSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { type Capability, defineCapability } from './define.js';

const RESULTS_JUDGED_MAX = 1000;
const RESULTS_SHOWN_MAX = 200;
const LOGS_SHOWN_MAX = 50;

type SqlFragment = ReturnType<TransactionSql>;

/** White space to JavaScript, and so to ingest, but not to `btrim` and `split_part`. */
const OTHER_SPACES = '[\\u00a0\\u1680\\u2000-\\u200a\\u2028\\u2029\\u202f\\u205f\\u3000\\ufeff]';

/**
 * Matches at least every stored event that `matchSiemIocs` would mark at ingest. It also accepts a
 * `sha256:` prefix that ingest does not, because a missed match is worse here than an extra one.
 */
function siemMatch(db: TransactionSql, type: SiemIocType, value: string): SqlFragment {
  switch (type) {
    case 'ip':
    case 'cidr':
      // An indicator can hold an IPv4 address in its IPv6 form, which `<<=` never matches.
      return db`(src_ip <<= ${value}::inet or dest_ip <<= ${value}::inet
        or exists (select 1 from unnest(indicators) as i
          where case when strpos(i, '/') = 0 and pg_input_is_valid(btrim(i), 'inet')
            then regexp_replace(host(btrim(i)::inet), '^::ffff:(?=[0-9]+[.])', '')::inet
              <<= ${value}::inet end))`;
    case 'domain':
      return domainMatch(
        db,
        db`array[host, target, attrs->>'domain', attrs->>'dest_domain'] || indicators`,
        value
      );
    case 'sha256':
      return db`(strpos(lower(concat_ws(' ', attrs->>'sha256', attrs->>'file_hash',
          array_to_string(indicators, ' '))), ${value}) > 0
        and exists (
          select 1 from unnest(array[attrs->>'sha256', attrs->>'file_hash'] || indicators) as h
          where regexp_replace(lower(btrim(h)), '^sha256:', '') = ${value}))`;
    case 'user_agent': {
      const agent = db`btrim(lower(regexp_replace(user_agent, ${OTHER_SPACES}, ' ', 'g')))`;
      return db`lower(${value}) in (${agent}, split_part(${agent}, ' ', 1))`;
    }
    case 'ja3':
      return db`(lower(btrim(attrs->>'ja3')) = ${value}
        or exists (select 1 from unnest(indicators) as i
          where lower(btrim(i)) in (${value}, 'ja3:' || ${value})))`;
  }
}

function domainMatch(db: TransactionSql, names: SqlFragment, value: string): SqlFragment {
  // The plain search rules out most rows, which keeps the exact check off millions of them.
  return db`(strpos(lower(array_to_string(${names}, ' ')), ${value}) > 0
    and exists (
      select 1 from unnest(${names}) as raw,
        lateral (select regexp_replace(lower(btrim(raw)), '[.]$', '') as name) as d
      where d.name ~ '^[a-z0-9.-]+$'
        and (d.name = ${value} or right(d.name, length(${value}) + 1) = '.' || ${value})))`;
}

function edrMatch(db: TransactionSql, type: SiemIocType, value: string): SqlFragment {
  switch (type) {
    case 'ip':
    case 'cidr':
      return db`dest_ip <<= ${value}::inet`;
    case 'domain':
      return domainMatch(db, db`array[hostname, attrs->>'domain', attrs->>'dest_domain']`, value);
    case 'sha256':
      return db`(sha256 = ${value} or strpos(lower(image_digest), 'sha256:' || ${value}) > 0)`;
    case 'user_agent':
    case 'ja3':
      return db`false`;
  }
}

interface ResultRow {
  source_type: string;
  source_name: string;
  host: string | null;
  hits: number;
  ahead: number;
  refused: number;
  outbound: number;
  first_seen: Date;
  last_seen: Date;
  longest_gap: number;
  results_total: number;
  hosts_total: number;
  hits_total: number;
  before_added_total: number;
  host_through: Date | null;
  host_received: Date;
}

export const siemIocActivity = defineCapability({
  name: 'siem.ioc_activity',
  title: 'Check whether an indicator is still active',
  description:
    'Searches stored SIEM and EDR events for one indicator, including events from before it was ' +
    'added, and reports for each host and log when it was last seen, how many tries were refused, ' +
    'and whether it has stopped. A host counts as stopped only while it keeps sending other ' +
    'events; otherwise its status is unclear. An indicator without matches lists the logs that ' +
    'were searched, and says how many of them are behind.',
  scope: 'read',
  write: false,
  mcp: true,
  repeatableRead: true,
  input: z.strictObject({
    id: z.guid(),
    hours: z.int().min(1).max(720).default(168),
  }),
  output: z.object({
    ioc: siemIocRecordSchema,
    checked_at: z.date(),
    since: z.date(),
    verdict: z.enum(IOC_ACTIVITY_VERDICTS),
    hits: z.int().min(0),
    hits_before_added: z.int().min(0),
    hosts_total: z.int().min(0),
    results_total: z.int().min(0),
    results: z.array(
      z.object({
        host: untrustedTextSchema.nullable(),
        source_type: z.string(),
        source_name: untrustedTextSchema,
        status: z.enum(IOC_ACTIVITY_STATUSES),
        unclear_reason: z.enum(IOC_UNCLEAR_REASONS).nullable(),
        hits: z.int().min(1),
        refused: z.int().min(0),
        outbound: z.int().min(0),
        first_seen: z.date(),
        last_seen: z.date(),
        longest_gap_seconds: z.int().min(0),
        quiet_seconds: z.int().min(0),
        required_quiet_seconds: z.int().min(0),
        host_through: z.date(),
      })
    ),
    logs_searched_total: z.int().min(0),
    logs_behind: z.int().min(0),
    logs_searched: z.array(
      z.object({
        source_type: z.string(),
        source_name: untrustedTextSchema,
        last_event_at: z.date(),
        behind: z.boolean(),
      })
    ),
  }),
  async handler(ctx, input) {
    const { db } = ctx;
    const now = ctx.now();
    const since = new Date(now.getTime() - input.hours * 3_600_000);

    const [iocRow] = await db<{ ioc_type: SiemIocType; ioc_value: string; created_at: Date }[]>`
      select id, ioc_type, ioc_value, severity, confidence, source, description,
             tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at
      from public.siem_iocs where id = ${input.id}::uuid`;
    if (!iocRow) throw new PanoptesError('not_found', 'no SIEM IOC has this id');
    const { ioc_type: type, ioc_value: value } = iocRow;
    const network = type === 'ip' || type === 'cidr';
    const inEdr = type !== 'user_agent' && type !== 'ja3';

    // Hits have no upper time limit: a host whose clock is ahead writes them in the future.
    const rows = await db<ResultRow[]>`
      with hits as (
        select false as is_edr, observed_at, source_type, source_name, host,
               outcome in ('blocked', 'denied') as refused,
               ${network ? db`coalesce(dest_ip <<= ${value}::inet, false)` : db`false`} as outbound
        from public.siem_events
        where observed_at >= ${since} and ${siemMatch(db, type, value)}
        union all
        select true, observed_at, 'ebpf_edr', producer, hostname, false, ${network}
        from public.edr_events
        where observed_at >= ${since} and ${edrMatch(db, type, value)}
      ), spaced as (
        select *, observed_at > ${now} as ahead,
          extract(epoch from observed_at - lag(observed_at) over (
            partition by is_edr, source_type, source_name, host order by observed_at)) as gap
        from hits
      ), results as materialized (
        select is_edr, source_type, source_name, host,
               count(*)::int as hits,
               (count(*) filter (where ahead))::int as ahead,
               (count(*) filter (where refused))::int as refused,
               (count(*) filter (where outbound))::int as outbound,
               min(observed_at) as first_seen,
               coalesce(max(observed_at) filter (where not ahead), max(observed_at)) as last_seen,
               coalesce(ceil(max(gap) filter (where not ahead)), 0)::int as longest_gap,
               (count(*) over ())::int as results_total,
               (sum(count(*)) over ())::int as hits_total,
               (sum(count(*) filter (where observed_at < ${iocRow.created_at})) over ())::int
                 as before_added_total
        from spaced group by is_edr, source_type, source_name, host
        order by max(observed_at) desc, source_type, source_name, host
        limit ${RESULTS_JUDGED_MAX}
      ), heard as (
        select false as is_edr, source_type, source_name, coalesce(host, '') as host_key,
               max(observed_at) filter (where observed_at <= ${now}) as host_through,
               max(received_at) as host_received
        from public.siem_events
        where observed_at >= ${since} and (source_type, source_name, coalesce(host, '')) in (
          select source_type, source_name, coalesce(host, '') from results where not is_edr)
        group by 1, 2, 3, 4
        union all
        select true, 'ebpf_edr', producer, hostname,
               max(observed_at) filter (where observed_at <= ${now}), max(received_at)
        from public.edr_events
        where observed_at >= ${since}
          and (producer, hostname) in (select source_name, host from results where is_edr)
        group by 1, 2, 3, 4
      )
      select r.*, heard.host_through, heard.host_received,
             (select count(distinct coalesce(host, '')) from results)::int as hosts_total
      from results r join heard
        on heard.is_edr = r.is_edr and heard.source_type = r.source_type
        and heard.source_name = r.source_name and heard.host_key = coalesce(r.host, '')
      order by r.last_seen desc, r.source_type, r.source_name, r.host`;

    // Rollups outlive the events they count, so a log counts as searched only if one is stored.
    const sinceHour = new Date(Math.floor(since.getTime() / 3_600_000) * 3_600_000);
    const logs = await db<{ source_type: string; source_name: string; last_event_at: Date }[]>`
      with listed as (
        select source_type, source_name, max(bucket_start) as last_hour
        from public.siem_rollups_hourly
        where bucket_start >= ${sinceHour} and bucket_start <= ${now} and event_count > 0
        group by source_type, source_name
      ), stored as (
        select source_type, source_name, (
          select e.observed_at from public.siem_events e
          where e.source_type = l.source_type and e.source_name = l.source_name
            and e.observed_at >= greatest(l.last_hour, ${since}::timestamptz)
            and e.observed_at < l.last_hour + interval '1 hour' and e.observed_at <= ${now}
          order by e.observed_at desc limit 1) as last_event_at
        from listed l
        union all
        (select 'ebpf_edr', 'edr_events', observed_at from public.edr_events
         where ${inEdr} and observed_at between ${since} and ${now}
         order by observed_at desc limit 1)
      )
      select * from stored where last_event_at is not null
      order by last_event_at desc, source_type, source_name`;

    const isBehind = (log: { last_event_at: Date }) =>
      now.getTime() - log.last_event_at.getTime() > IOC_LOG_BEHIND_SECONDS * 1000;
    const logsBehind = logs.filter(isBehind).length;
    const rank = (status: IocActivityStatus) => IOC_ACTIVITY_STATUSES.indexOf(status);
    const results = rows
      .map((row) => {
        const hostThrough = row.host_through ?? row.last_seen;
        const judged = judgeIocActivity({
          hits: row.hits,
          hitsAhead: row.ahead,
          firstSeen: row.first_seen,
          lastSeen: row.last_seen,
          longestGapSeconds: row.longest_gap,
          hostNamed: row.host !== null,
          hostThrough,
          hostReceived: row.host_received,
          now,
        });
        return { row, hostThrough, ...judged };
      })
      .sort((a, b) => rank(a.status) - rank(b.status));
    const [first] = rows;

    return {
      ioc: siemIocFromRow(iocRow),
      checked_at: now,
      since,
      verdict: overallIocVerdict(
        results.map((result) => result.status),
        {
          complete: (first?.results_total ?? 0) === rows.length,
          logsSearched: logs.length,
          logsBehind,
        }
      ),
      hits: first?.hits_total ?? 0,
      hits_before_added: first?.before_added_total ?? 0,
      hosts_total: first?.hosts_total ?? 0,
      results_total: first?.results_total ?? 0,
      results: results.slice(0, RESULTS_SHOWN_MAX).map(({ row, hostThrough, ...judged }) => ({
        host: row.host === null ? null : untrusted(row.host),
        source_type: row.source_type,
        source_name: untrusted(row.source_name),
        status: judged.status,
        unclear_reason: judged.reason,
        hits: row.hits,
        refused: row.refused,
        outbound: row.outbound,
        first_seen: row.first_seen,
        last_seen: row.last_seen,
        longest_gap_seconds: row.longest_gap,
        quiet_seconds: judged.quietSeconds,
        required_quiet_seconds: judged.requiredQuietSeconds,
        host_through: hostThrough,
      })),
      logs_searched_total: logs.length,
      logs_behind: logsBehind,
      logs_searched: logs.slice(0, LOGS_SHOWN_MAX).map((log) => ({
        source_type: log.source_type,
        source_name: untrusted(log.source_name),
        last_event_at: log.last_event_at,
        behind: isBehind(log),
      })),
    };
  },
});

export const iocActivityCapabilities: readonly Capability<unknown, unknown>[] = Object.freeze([
  siemIocActivity,
]);
