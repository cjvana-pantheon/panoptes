-- Notify when a SIEM log source stops arriving beyond its normal hourly cadence.

alter table public.inbox_topics
  drop constraint inbox_topics_kind_check,
  add constraint inbox_topics_kind_check check (kind in (
    'alert', 'case_opened', 'case_raised', 'digest', 'finding', 'job_failed',
    'log_source_stopped', 'overdue', 'playbook', 'proposal', 'provider_stale',
    'response', 'unanswered', 'workflow'));

alter table public.inbox_notices
  drop constraint inbox_notices_kind_check,
  add constraint inbox_notices_kind_check check (kind in (
    'alert', 'case_opened', 'case_raised', 'digest', 'finding', 'job_failed',
    'log_source_stopped', 'overdue', 'playbook', 'proposal', 'provider_stale',
    'response', 'unanswered', 'workflow', 'test')),
  drop constraint inbox_notices_subject_check,
  add constraint inbox_notices_subject_check check (subject in (
    'finding', 'alert', 'case', 'detection', 'job', 'log_source', 'provider',
    'response', 'summary'));

alter table public.inbox_health
  drop constraint inbox_health_kind_check,
  add constraint inbox_health_kind_check check (kind in ('job', 'log_source', 'provider')),
  add column label text check (
    label is null or (length(btrim(label)) between 1 and 200 and label !~ '[[:cntrl:]]')
  ),
  -- The notice that announced this source. Sources that stop together share one.
  add column notice_key uuid;

-- Whoever already hears about stale provider feeds also hears when a SIEM log source stops.
insert into public.inbox_topics (kind, inbox, discord)
  select 'log_source_stopped', coalesce(bool_or(inbox), true), coalesce(bool_or(discord), false)
  from public.inbox_topics where kind = 'provider_stale';

update public.alert_sinks set topics = topics || 'log_source_stopped'::text
  where topics @> array['provider_stale']
    and not topics @> array['log_source_stopped'];

-- When the first events of this hour arrived. updated_at moves whenever a late event is added, so
-- it can't show the rhythm of a source. Null on rows from earlier releases.
alter table public.siem_rollups_hourly add column first_arrived_at timestamptz;
