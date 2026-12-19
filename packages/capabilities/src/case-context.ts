import {
  CASE_CONTEXT_LIMITS as limit,
  CASE_TARGET_KINDS,
  EVENT_ACTIONS,
  PanoptesError,
  PROVIDER_SOURCE_PATTERN,
  collectorName,
  evidenceSchema,
  redactCaseText,
  untrusted,
  type CaseContext,
  type CaseEvidence,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';

type Slice<K extends 'actors' | 'alerts' | 'timeline' | 'events' | 'services'> =
  CaseContext[K][number];
type Omission = CaseContext['omissions'][number];
interface SnapshotRow {
  subject: Pick<
    CaseContext,
    'opened_at' | 'updated_at' | 'last_alert_at' | 'assigned' | 'status' | 'verdict'
  > & {
    title: string;
    severity: CaseEvidence['severity'];
  };
  services: Array<Omit<Slice<'services'>, 'name'> & { name: string }>;
  actors: Array<
    Omit<Slice<'actors'>, 'name' | 'role'> & {
      name: string | null;
      role: string | null;
    }
  >;
  alerts: Array<
    Omit<Slice<'alerts'>, 'rule' | 'summary'> & { rule: string; summary: string | null }
  >;
  timeline: Array<Omit<Slice<'timeline'>, 'text'> & { text: string | null }>;
  events: Array<
    Omit<Slice<'events'>, 'target_kind' | 'provider'> & {
      target_kind: string | null;
      source: string;
    }
  >;
  totals: CaseContext['totals'];
  unsupported: boolean;
  uncited: boolean;
  excluded_notes: boolean;
  revision: string;
  signals: CaseEvidence['signals'];
}

// Only signed-in reviewers and the paired investigator can access signed
// conclusions. Keep the original aggregate contract on every other read path.
export function caseProposals(db: TransactionSql, signedIn: boolean) {
  return signedIn ? db`proposals` : db`proposals #- '{evidence,context}'`;
}

// Lock the parent as timeline signing does. Read all projections from a single
// statement snapshot. No event payload, raw network or authentication fields,
// arbitrary case JSON or prior analysis text is selected. Only indexed explicit
// links used by cases.get can bring an event into scope.
export async function caseContext(db: TransactionSql, id: string) {
  const [locked] = await db`select id from cases where id=${id} for update`;
  if (!locked) throw new PanoptesError('not_found', 'case unavailable');
  const [row] = await db<SnapshotRow[]>`
    with subject as (
      select id, title, severity, status, verdict, opened_at, updated_at, last_alert_at,
        assignee_account_id, identity_keys from cases where id=${id}
    ), attached as (
      select a.id, a.at, a.updated_at, a.state, a.severity, a.first_event_at, a.last_event_at,
        a.event_count, a.actor_kind, a.actor_id, a.rule_version, a.detection_id,
        a.summary, d.title as rule, a.event_ids,
        row_number() over (order by a.last_event_at desc, a.id) as ref
      from alerts a join detections d on d.id=a.detection_id where a.case_id=${id}
    ), cited as (
      select ref, unnest(event_ids) as event_id from attached
      union select null, event_id from report_case_events where case_id=${id}
    ), links as (
      select event_id, bool_or(ref is null) as direct,
        coalesce(array_agg(ref order by ref) filter (where ref<=${limit.alerts}), '{}') as alerts
      from cited where event_id is not null group by event_id
    ), activity as (
      select e.id, e.at, e.action, e.outcome, e.actor_kind, e.actor_id, e.source,
        e.target_kind, e.target_id, l.direct, l.alerts,
        e.action=any(${EVENT_ACTIONS.slice()}::text[]) as supported
      from links l join events e on e.id=l.event_id
    ), retained as (
      select c.ref, count(*) as n from cited c join activity a on a.id=c.event_id
      where c.ref is not null and a.supported group by c.ref
    ), summaries as (
      select a.*, coalesce(r.n,0) as retained_events from attached a left join retained r using(ref)
    ), moments as (
      select floor(extract(epoch from (at-min(at) over()))/60) as minute,
        action, actor_kind as actor, outcome from activity where supported
    ), signals as (
      select minute, action, actor, outcome, count(*) as count
      from moments group by minute, action, actor, outcome
      order by minute, action, actor, outcome limit 51
    ), sources as (
      select source, count(*) as events,
        row_number() over (order by max(at) desc, source) as ref
      from activity where supported and starts_with(source, 'otlp.') group by source
    ), people as (
      select actor_kind as kind, actor_id as uid, at from activity where supported
      union all select actor_kind, actor_id, last_event_at from attached
      union all select split_part(k,':',1), substring(k from position(':' in k)+1), null
        from subject, unnest(identity_keys) k where k ~ '^(user|api_key|share_link):.'
    ), distinct_people as (
      select case when kind='admin' then 'user' else kind end as kind, uid,
        row_number() over (order by max(at) desc nulls last,
          case when kind='admin' then 'user' else kind end, uid) as ref
      from people where kind is not null and uid is not null and uid<>''
      group by case when kind='admin' then 'user' else kind end, uid
    ), labels as (
      select p.*, i.display_name as name, i.role
      from distinct_people p left join identities i
        on p.kind='user' and i.kind=p.kind and i.external_id=p.uid
    ), history as (
      select t.id, t.record_id, t.at, t.recorded_at, t.category, t.state, t.previous_state,
        t.actor_kind, t.severity, t.event_count, t.reconstructed, t.assignee_id, t.actor_id,
        case when t.category='note' and n.author_kind='account'
          and not starts_with(n.body,'Reviewed Codex draft')
          and not starts_with(n.body,'Reviewed model draft') then n.body
          when t.category='conclusion' then c.brief end as text
      from case_transitions t
      left join case_notes n on t.category='note' and n.id=t.record_id and n.case_id=t.case_id
      left join case_conclusions c on t.category='conclusion' and c.id=t.record_id and c.case_id=t.case_id
      where t.case_id=${id} and t.category<>'draft'
    ), visible as (
      select * from history where category<>'note' or text is not null
    ), latest as (
      -- A burst of automated transitions must not crowd out human observations.
      -- Reserve up to four recent notes and four decisions, then use recency.
      select * from visible order by
        (category in ('note','conclusion') and
          row_number() over (partition by category order by at desc, recorded_at desc, id desc)<=4) desc,
        at desc, recorded_at desc, id desc limit ${limit.timeline}
    ), sampled as (
      select * from activity where supported order by at desc, id desc limit ${limit.events}
    ), projected as (
      select a.id, a.at, a.action, a.outcome, a.actor_kind as actor, p.ref as actor_ref,
        a.target_kind, case when a.target_id is not null and a.target_kind is not null
          then dense_rank() over (order by a.target_kind,a.target_id) end as target_ref,
        s.ref as service_ref,
        case when starts_with(a.source,'provider-') then left(a.source,100) else '' end as source,
        a.alerts, a.direct
      from sampled a
      left join distinct_people p on p.ref<=${limit.actors} and p.uid=a.actor_id
        and p.kind=case when a.actor_kind='admin' then 'user' else a.actor_kind end
      left join sources s on s.ref<=${limit.services} and s.source=a.source
    ), presented as (
      select a.ref, a.at, a.severity, a.state, a.first_event_at, a.last_event_at,
        a.event_count, a.retained_events, a.actor_kind as actor, p.ref as actor_ref, a.rule_version,
        case when length(a.rule)<=20000 then a.rule else '[redacted]' end as rule,
        case when length(a.summary)>20000 then '[redacted]' else a.summary end as summary
      from summaries a left join distinct_people p on p.ref<=${limit.actors} and p.uid=a.actor_id
        and p.kind=case when a.actor_kind='admin' then 'user' else a.actor_kind end
      where a.ref<=${limit.alerts}
    )
    select
      (select jsonb_build_object('title',case when length(title)<=20000 then title else '[redacted]' end,
        'severity',severity,'status',status,'verdict',verdict,'opened_at',opened_at,
        'updated_at',updated_at,'last_alert_at',last_alert_at,'assigned',assignee_account_id is not null)
        from subject) as subject,
      (select coalesce(jsonb_agg(s order by minute,action,actor,outcome),'[]') from signals s) as signals,
      (select coalesce(jsonb_agg(jsonb_build_object('ref',ref,'name',substring(source from 6),
        'events',events) order by ref),'[]') from sources where ref<=${limit.services}) as services,
      (select coalesce(jsonb_agg(to_jsonb(l)-'uid' order by ref),'[]')
        from labels l where ref<=${limit.actors}) as actors,
      (select coalesce(jsonb_agg(a order by ref),'[]') from presented a) as alerts,
      (select coalesce(jsonb_agg(to_jsonb(e)-'id' order by at,id),'[]') from projected e) as events,
      (select coalesce(jsonb_agg(jsonb_build_object('at',at,'category',category,'state',state,
        'previous_state',previous_state,'actor_kind',actor_kind,'severity',severity,
        'event_count',event_count,'reconstructed',reconstructed,'text',text)
        order by at, recorded_at, id),'[]') from latest) as timeline,
      jsonb_build_object(
        'services',(select count(*) from sources),
        'actors',(select count(*) from labels),
        'alerts',(select count(*) from attached),
        'events',(select count(*) from activity where supported),
        'timeline',(select count(*) from visible),
        'notes',(select count(*) from visible where category='note'),
        'conclusions',(select count(*) from visible where category='conclusion'),
        'reported_events',(select coalesce(sum(event_count),0) from attached),
        'missing_events',(select count(*) from links)-(select count(*) from activity)
      ) as totals,
      exists(select 1 from activity where not supported) as unsupported,
      exists(select 1 from summaries where event_count>retained_events) as uncited,
      exists(select 1 from history where category='note' and text is null) as excluded_notes,
      -- Include even a masked or out-of-window change without returning the data.
      (select encode(sha256(convert_to(string_agg(encode(sha256(convert_to(value,'UTF8')),'hex'),
        '' order by section, ordinal),'UTF8')),'hex') from (
          select 1 as section, id::text as ordinal, to_jsonb(s)::text as value from subject s
          union all select 2, id::text, to_jsonb(a)::text from attached a
          union all select 3, id::text, to_jsonb(e)::text from activity e
          union all select 4, ref::text, to_jsonb(l)::text from labels l
          union all select 5, id::text, to_jsonb(v)::text from visible v
        ) revisions) as revision`;
  if (!row) throw new PanoptesError('not_found', 'case unavailable');
  return { revision: row.revision, evidence: project(row) };
}

function iso(value: string) {
  return new Date(value).toISOString();
}

function project(row: SnapshotRow): CaseEvidence {
  const omissions = new Set<Omission>();
  const { totals, subject } = row;
  if (totals.events > limit.events) omissions.add('event_limit');
  if (totals.actors > limit.actors) omissions.add('actor_limit');
  if (totals.alerts > limit.alerts) omissions.add('alert_limit');
  if (totals.services > limit.services) omissions.add('service_limit');
  if (totals.timeline > limit.timeline) omissions.add('timeline_limit');
  if (row.signals.length > 50) omissions.add('signal_limit');
  if (row.excluded_notes) omissions.add('nonhuman_notes');
  if (row.unsupported) omissions.add('unsupported_action');
  if (row.uncited) omissions.add('uncited_events');
  if (totals.missing_events) omissions.add('unavailable_events');

  function safeText(value: string | null, max: number, label = false) {
    if (!value) return null;
    const marked = redactCaseText(value);
    if (!marked || marked.includes('[redacted]')) {
      omissions.add('sensitive_text');
      if (label || marked === '[redacted]' || !marked) return null;
    }
    if (marked.length <= max) return untrusted(marked);
    omissions.add('text_limit');
    if (label) return null;
    const last = marked.lastIndexOf(' ', max);
    return last < 1 ? null : untrusted(marked.slice(0, last));
  }

  const services = row.services.map(({ ref, events, name }) => {
    const safe = collectorName.safeParse(name);
    return {
      ref,
      events,
      name: safeText(safe.success ? safe.data : '[redacted]', limit.name, true),
    };
  });
  const actors = row.actors.map(({ ref, kind, name, role }) => ({
    ref,
    kind,
    name: safeText(name, limit.name, true),
    role: safeText(role, limit.name, true),
  }));
  const timeline = row.timeline.map((entry) => ({
    ...entry,
    at: iso(entry.at),
    text: safeText(entry.text, limit.note),
  }));
  const alerts = row.alerts.map((a) => ({
    ...a,
    rule: safeText(a.rule, limit.title),
    summary: safeText(a.summary, limit.summary),
    at: iso(a.at),
    first_event_at: iso(a.first_event_at),
    last_event_at: iso(a.last_event_at),
  }));
  const events = row.events.map(({ source, target_kind, ...e }) => {
    const target = CASE_TARGET_KINDS.find((value) => value === target_kind) ?? null;
    if (target_kind && !target) omissions.add('unrecognized_target');
    return {
      ...e,
      at: iso(e.at),
      target_kind: target,
      target_ref: target ? e.target_ref : null,
      provider: PROVIDER_SOURCE_PATTERN.exec(source)?.[1] ?? null,
    };
  });
  const title = safeText(subject.title, limit.title);
  const context = {
    title,
    status: subject.status,
    verdict: subject.verdict,
    assigned: subject.assigned,
    opened_at: iso(subject.opened_at),
    updated_at: iso(subject.updated_at),
    last_alert_at: iso(subject.last_alert_at),
    totals,
    services,
    actors,
    timeline,
    alerts,
    events,
    redacted: omissions.has('sensitive_text') || omissions.has('unrecognized_target'),
    truncated: [...omissions].some((reason) => reason.endsWith('_limit')),
    omissions: [...omissions],
  };
  return evidenceSchema.parse({
    severity: subject.severity,
    alerts: totals.alerts,
    events: totals.events,
    truncated: row.signals.length > 50,
    signals: row.signals.slice(0, 50),
    context,
  });
}
