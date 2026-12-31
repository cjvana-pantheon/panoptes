-- Runtime detections reach the inbox, and work that nobody picks up keeps coming back.

alter table public.inbox_topics
  drop constraint inbox_topics_kind_check,
  add constraint inbox_topics_kind_check check (kind in (
    'alert', 'case_opened', 'case_raised', 'digest', 'finding', 'job_failed', 'overdue',
    'playbook', 'proposal', 'provider_stale', 'response', 'unanswered', 'workflow'));

alter table public.inbox_notices
  drop constraint inbox_notices_kind_check,
  add constraint inbox_notices_kind_check check (kind in (
    'alert', 'case_opened', 'case_raised', 'digest', 'finding', 'job_failed', 'overdue',
    'playbook', 'proposal', 'provider_stale', 'response', 'unanswered', 'workflow', 'test')),
  drop constraint inbox_notices_subject_check,
  add constraint inbox_notices_subject_check check (subject in (
    'finding', 'alert', 'case', 'detection', 'job', 'provider', 'response', 'summary'));

-- Whoever already hears about new alerts or cases also hears when nobody picks them up.
insert into public.inbox_topics (kind, inbox, discord)
  select 'unanswered', coalesce(bool_or(inbox), true), coalesce(bool_or(discord), false)
  from public.inbox_topics where kind in ('alert', 'case_opened');

update public.alert_sinks set topics = topics || 'unanswered'::text
  where kind not in ('jira', 'linear')
    and topics && array['alert', 'case_opened']
    and not topics @> array['unanswered'];

create function public.inbox_on_runtime_detection() returns trigger language plpgsql
set search_path = pg_catalog as $$
declare
  levels text[] := array['info', 'low', 'medium', 'high', 'critical'];
  returned boolean := tg_op = 'UPDATE' and old.status in ('resolved', 'mitigated', 'false_positive');
begin
  -- A sensor that delivers an old backlog must not page anyone about it.
  if new.severity not in ('high', 'critical')
     or new.status not in ('open', 'investigating')
     or new.last_seen_at < new.updated_at - interval '24 hours' then
    return null;
  end if;
  if tg_op = 'UPDATE'
     and array_position(levels, new.severity) <= array_position(levels, old.severity)
     -- Returning activity reopens a detection. A person who reopens one also moves triaged_at.
     and (not returned or new.triaged_at is distinct from old.triaged_at) then
    return null;
  end if;
  -- A fingerprint includes the container, so a crash loop makes a detection per restart.
  -- One notice an hour covers the same rule on the same host, and one more if activity returns
  -- after someone closed it.
  perform public.inbox_publish(
    'alert',
    md5(concat_ws('|', new.rule_id, lower(new.hostname), new.severity,
      floor(extract(epoch from new.updated_at) / 3600), returned))::uuid,
    'detection', new.id, new.severity, new.updated_at, null, new.event_count);
  return null;
end $$;
revoke all on function public.inbox_on_runtime_detection() from public;

create trigger inbox_runtime_detection
  after insert or update of severity, status on public.edr_detections
  for each row execute function public.inbox_on_runtime_detection();
