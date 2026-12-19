import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { recomputeRisk } from './risk.js';

export const BASELINE_METRIC = 'activity';
export const BASELINE_WINDOW = '90d';
export const baselineSchema = z.object({
  active_days: z.int(),
  events: z.int(),
  enough_history: z.boolean(),
  countries: z.array(z.string()),
  network_numbers: z.array(z.int()),
  networks: z.int(),
  usual_hours_utc: z.array(z.int()),
  busiest_day: z.record(z.string(), z.number()),
});

// Profiles keep counts only. Old observations are removed on each refresh.
export async function refreshBaselines(db: Sql, now: Date, signal?: AbortSignal) {
  signal?.throwIfAborted();
  return db
    .begin(async (tx) => {
      // Bound lock contention and the full aggregation even if the caller exits.
      await tx`set local lock_timeout='5s'`;
      await tx`set local statement_timeout='30s'`;
      await tx`select pg_advisory_xact_lock(hashtextextended('refresh-profiles',0))`.signal(signal);
      await tx`delete from baselines where metric=${BASELINE_METRIC} and window_name=${BASELINE_WINDOW}`.signal(
        signal
      );
      const [counts] = await tx<{ identities: number; events: number }[]>`
   with observations as (
    select case when actor_kind='admin' then 'user' else actor_kind end as kind,
      actor_id as subject,at at time zone 'UTC' as stamp,country,asn,ip,action
    from events where at<=${now} and at>${now}::timestamptz-interval '90 days'
      and actor_id is not null and actor_kind in ('user','admin','api_key','share_link')
      and outcome='success' and action<>'risk_score_crossed'
   ), daily as (
    select kind,subject,action,stamp::date,count(*) as total
    from observations group by 1,2,3,4
   ), peaks as (
    select kind,subject,jsonb_object_agg(action,peak) by_action
    from (select kind,subject,action,max(total) peak from daily group by 1,2,3) actions
    group by 1,2
   ), profiles as (
    select kind,subject,count(*)::int as events,count(distinct stamp::date)::int as active_days,
     coalesce(array_agg(distinct country order by country) filter(where country is not null),'{}') as countries,
     coalesce(array_agg(distinct asn order by asn) filter(where asn is not null),'{}') as asns,
     count(distinct network(set_masklen(ip,case when family(ip)=4 then 24 else 48 end)))::int networks,
     array_agg(distinct extract(hour from stamp)::int order by extract(hour from stamp)::int) as hours
    from observations group by 1,2
   ), inserted as (
    insert into baselines(subject_kind,subject_id,metric,window_name,stats,sample_count,computed_at)
     select kind,subject,${BASELINE_METRIC},${BASELINE_WINDOW},jsonb_build_object(
       'active_days',active_days,'events',events,'enough_history',active_days>=3,'countries',countries,
       'network_numbers',asns,'networks',networks,'usual_hours_utc',hours,'busiest_day',by_action
     ),events,${now}
     from profiles join peaks using(kind,subject) returning sample_count
   ) select count(*)::int identities,coalesce(sum(sample_count),0)::int events from inserted`.signal(
        signal
      );
      signal?.throwIfAborted();
      // Daily refresh carries time decay forward between new alerts.
      await recomputeRisk(tx, now);
      signal?.throwIfAborted();
      return counts ?? { identities: 0, events: 0 };
    })
    .signal(signal);
}
