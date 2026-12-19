-- Sort and filter work with the policy visible to the query planner. Calling
-- workflow_deadline for each ticket repeats the same policy read for every
-- date comparison. Keep the triggers on that function for single-row writes.
create or replace view workflow_tickets with (security_invoker=true) as
with records as (
  select 'case'::text as kind, id, title, severity, status, opened_at,
    assignee_account_id as owner_account_id, status='open' as active
  from cases
  union all
  select 'finding', id, title, severity, status, first_seen_at,
    owner_account_id, status in ('open','triaged','awaiting_promotion')
  from findings
), targets as (
  select r.*, coalesce(m.labels,'{}'::text[]) as labels,
    case
      when not r.active then m.closed_target_at
      -- A missing policy leaves active work visible with an unknown target,
      -- even if the ticket has an override. Match workflow_deadline on close.
      when p.singleton then r.opened_at + coalesce(m.due_days, case r.severity
        when 'critical' then p.critical when 'high' then p.high
        when 'medium' then p.medium when 'low' then p.low end) * interval '24 hours'
    end as target_at
  from records r
    left join workflow_ticket_meta m using(kind,id)
    left join workflow_policy p on p.singleton
)
select targets.*, case when active then target_at end as due_at from targets;
