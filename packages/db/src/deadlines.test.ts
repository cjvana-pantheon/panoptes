import { expect, it } from 'vitest';
import { withRuntimeTestDb } from './testing.js';

it('keeps the queue and the recorded target on the same 24-hour clock', () =>
  withRuntimeTestDb(async (app, owner) => {
    await app.begin(async (tx) => {
      await tx`set local time zone 'America/Denver'`;
      await tx`update workflow_policy set critical=1, high=5, medium=7, low=11`;
      await tx`insert into cases(title,severity,opened_at,written_by_kind)
        select level,level,'2026-03-07 12:30:00.123456-07','system'
          from unnest(array['critical','high','medium','low','info']) level`;
      await tx`insert into assets(kind,key,name) values ('repo','sample','Sample')`;
      await tx`insert into findings(title,severity,first_seen_at,asset_id,source,rule_id,fingerprint,status)
        select c.title,c.severity,c.opened_at,a.id,'posture','example',c.title,
          case c.severity when 'high' then 'triaged' when 'medium' then 'awaiting_promotion' else 'open' end
        from cases c cross join assets a`;
      await tx`insert into workflow_ticket_meta(kind,id,due_days,labels)
        select kind,id,case severity when 'info' then 3 when 'low' then 2 else 9 end,array['sample']
        from workflow_tickets where kind='finding' and severity in ('info','low','critical')`;

      // Compare the projection with the close trigger's function for every severity.
      expect(
        await tx`select count(*)::int as n, count(due_at)::int as dated,
        bool_and(due_at is not distinct from workflow_deadline(opened_at,severity,due_days)) as matches,
        bool_and(due_at is not distinct from target_at) as active_targets
        from workflow_tickets left join workflow_ticket_meta using (kind,id)`
      ).toEqual([{ n: 10, dated: 9, matches: true, active_targets: true }]);
      expect(
        await tx`select due_at='2026-03-08 13:30:00.123456-06'::timestamptz as exact
        from workflow_tickets where kind='case' and severity='critical'`
      ).toEqual([{ exact: true }]);
      expect(
        await tx`select severity,labels,extract(epoch from due_at-opened_at)::int/86400 as days
        from workflow_tickets where kind='finding' and labels<>'{}' order by severity`
      ).toEqual([
        { severity: 'critical', labels: ['sample'], days: 9 },
        { severity: 'info', labels: ['sample'], days: 3 },
        { severity: 'low', labels: ['sample'], days: 2 },
      ]);
      await tx`update cases set status='closed',closed_at=now() where severity='high'`;
      await tx`update findings set status=case severity when 'high' then 'fixed'
        when 'info' then 'accepted_risk' else 'false_positive' end, resolved_at=now()
        where severity in ('high','info','low')`;
      await tx`update workflow_policy set high=15,low=20,critical=4,revision=gen_random_uuid()`;
      expect(
        await tx`select kind,severity,due_at,extract(epoch from target_at-opened_at)::int/86400 as days
        from workflow_tickets where not active order by kind,severity`
      ).toEqual([
        { kind: 'case', severity: 'high', due_at: null, days: 5 },
        { kind: 'finding', severity: 'high', due_at: null, days: 5 },
        { kind: 'finding', severity: 'info', due_at: null, days: 3 },
        { kind: 'finding', severity: 'low', due_at: null, days: 2 },
      ]);
      await tx`update cases set status='open',closed_at=null where severity='high'`;
      await tx`update findings set status='open',resolved_at=null where severity='high'`;
      expect(
        await tx`select kind,severity,due_at=opened_at+
        (case when severity='high' then 15 when kind='case' then 4 else 9 end)*interval '24 hours' as current
        from workflow_tickets where severity in ('high','critical') order by kind,severity`
      ).toEqual([
        { kind: 'case', severity: 'critical', current: true },
        { kind: 'case', severity: 'high', current: true },
        { kind: 'finding', severity: 'critical', current: true },
        { kind: 'finding', severity: 'high', current: true },
      ]);
      expect(
        await tx`select target_at=first_seen_at+120*interval '1 hour' as preserved
        from report_finding_history where transition='fixed'`
      ).toEqual([{ preserved: true }]);
    });
    // Even if an owner removes the singleton, tickets and historical targets remain visible.
    await owner`delete from workflow_policy`;
    expect(
      await app`select count(*)::int as n, count(due_at)::int as dated, count(target_at)::int as history
      from workflow_tickets`
    ).toEqual([{ n: 10, dated: 0, history: 2 }]);
  }));

it('uses the runtime role for all underlying reads and preserves policy privileges', () =>
  withRuntimeTestDb(async (app, owner) => {
    expect(await app`select * from workflow_tickets`).toHaveLength(0);
    await app`insert into cases(title,severity,written_by_kind) values ('Assigned','high','system')`;
    await expect(app`delete from workflow_policy`).rejects.toMatchObject({ code: '42501' });
    await expect(app`insert into workflow_policy default values`).rejects.toMatchObject({
      code: '42501',
    });
    await owner`revoke select on workflow_policy from panoptes_app`;
    await expect(app`select due_at from workflow_tickets`).rejects.toMatchObject({ code: '42501' });
  }));

type Measurement = {
  'QUERY PLAN': [
    { Plan: { 'Actual Rows': number; 'Shared Hit Blocks': number; 'Shared Read Blocks': number } },
  ];
};

it('bounds page accesses for a large queue sorted by deadline', () =>
  withRuntimeTestDb(async (app, owner) => {
    await app`insert into cases(title,severity,written_by_kind,opened_at)
      select 'Example '||n,'high','system',timestamptz '2026-01-01' + n*interval '1 minute'
        from generate_series(1,2000) n`;
    await owner`analyze cases`;
    await owner`analyze workflow_policy`;
    const [row] = await app<Measurement[]>`explain (analyze,buffers,timing off,format json)
      select id,kind,due_at from workflow_tickets where active
        and (coalesce(due_at,'infinity'),kind,id) >
          ('2026-01-31 10:00:00+00','case','00000000-0000-0000-0000-000000000000')
      order by due_at nulls last,kind,id limit 201`;
    if (!row) throw new Error('Expected a measured plan');
    const plan = row['QUERY PLAN'][0].Plan;
    expect(plan['Actual Rows']).toBe(201);
    // Include cache hits as well as reads. A per-ticket policy lookup alone costs 2,000.
    expect(plan['Shared Hit Blocks'] + plan['Shared Read Blocks']).toBeLessThan(1000);
  }));
