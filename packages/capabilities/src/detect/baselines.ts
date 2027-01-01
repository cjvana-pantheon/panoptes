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

export const enrichedBaselineSchema = baselineSchema.extend({
  action_daily_median: z.record(z.string(), z.number()).optional(),
  action_daily_mad: z.record(z.string(), z.number()).optional(),
  action_days: z.record(z.string(), z.int()).optional(),
  usual_user_agents: z.array(z.string()).optional(),
  hourly_counts: z.record(z.string(), z.int()).optional(),
  known_networks: z.array(z.string()).optional(),
});
export type EnrichedBaseline = z.output<typeof enrichedBaselineSchema>;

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
      actor_id as subject,at at time zone 'UTC' as stamp,country,asn,ip,action,
      nullif(left(btrim(user_agent),200),'') as ua
    from events where at<=${now} and at>${now}::timestamptz-interval '90 days'
      and actor_id is not null and actor_kind in ('user','admin','api_key','share_link')
      and outcome='success' and action<>'risk_score_crossed'
   ), daily as (
    select kind,subject,action,stamp::date as day,count(*)::int as total
    from observations group by 1,2,3,4
   ), action_medians as (
    select kind,subject,action,max(total) as peak,count(*)::int as days,
      percentile_cont(0.5) within group (order by total::double precision) as med
    from daily group by 1,2,3
   ), action_mads as (
    select d.kind,d.subject,d.action,
      percentile_cont(0.5) within group (order by abs(d.total::double precision - m.med)) as mad
    from daily d join action_medians m using(kind,subject,action)
    group by 1,2,3
   ), action_stats as (
    select m.kind,m.subject,
      jsonb_object_agg(m.action,m.peak) as by_action,
      jsonb_object_agg(m.action,(round(m.med::numeric,4))::double precision) as action_daily_median,
      jsonb_object_agg(m.action,(round(a.mad::numeric,4))::double precision) as action_daily_mad,
      jsonb_object_agg(m.action,m.days) as action_days
    from action_medians m join action_mads a using(kind,subject,action)
    group by 1,2
   ), hourly as (
    select kind,subject,jsonb_object_agg(hr::text,cnt order by hr) as hourly_counts
    from (
      select kind,subject,extract(hour from stamp)::int as hr,count(*)::int as cnt
      from observations group by 1,2,3
    ) h
    group by 1,2
   ), ranked_uas as (
    select kind,subject,ua,
      row_number() over (partition by kind,subject order by count(*) desc,ua asc) as rn
    from observations where ua is not null group by 1,2,3
   ), uas as (
    select kind,subject,coalesce(array_agg(ua order by rn),'{}') as usual_user_agents
    from ranked_uas where rn<=20 group by 1,2
   ), ranked_nets as (
    select kind,subject,
      network(set_masklen(ip,case when family(ip)=4 then 24 else 48 end))::text as net,
      row_number() over (
        partition by kind,subject
        order by count(*) desc,network(set_masklen(ip,case when family(ip)=4 then 24 else 48 end))::text asc
      ) as rn
    from observations where ip is not null group by 1,2,3
   ), nets as (
    select kind,subject,coalesce(array_agg(net order by rn),'{}') as known_networks
    from ranked_nets where rn<=50 group by 1,2
   ), profiles as (
    select kind,subject,count(*)::int as events,count(distinct stamp::date)::int as active_days,
     coalesce(array_agg(distinct country order by country) filter(where country is not null),'{}') as countries,
     coalesce(array_agg(distinct asn order by asn) filter(where asn is not null),'{}') as asns,
     count(distinct network(set_masklen(ip,case when family(ip)=4 then 24 else 48 end)))::int networks,
     array_agg(distinct extract(hour from stamp)::int order by extract(hour from stamp)::int) as hours
    from observations group by 1,2
   ), inserted as (
    insert into baselines(subject_kind,subject_id,metric,window_name,stats,sample_count,computed_at)
     select p.kind,p.subject,${BASELINE_METRIC},${BASELINE_WINDOW},jsonb_build_object(
       'active_days',p.active_days,'events',p.events,'enough_history',p.active_days>=3,
       'countries',p.countries,'network_numbers',p.asns,'networks',p.networks,
       'usual_hours_utc',p.hours,'busiest_day',s.by_action,
       'action_daily_median',s.action_daily_median,'action_daily_mad',s.action_daily_mad,
       'action_days',s.action_days,
       'usual_user_agents',coalesce(u.usual_user_agents,'{}'::text[]),
       'hourly_counts',coalesce(h.hourly_counts,'{}'::jsonb),
       'known_networks',coalesce(n.known_networks,'{}'::text[])
     ),p.events,${now}
     from profiles p
     join action_stats s using(kind,subject)
     left join hourly h using(kind,subject)
     left join uas u using(kind,subject)
     left join nets n using(kind,subject)
     returning sample_count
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
