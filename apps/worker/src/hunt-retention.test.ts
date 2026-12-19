import { invoke } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { operations } from './operations.js';

describe('historical run retention', () => {
  it('expires terminal runs through the worker, keeping open and closed cases and their citations', () =>
    withRuntimeTestDb(async (app) => {
      const ctx = { db: app, actor: { kind: 'system' as const }, now: () => new Date() };
      await app`insert into events(at,source,actor_kind,action,outcome,ingest_key)
        select now()-interval '16 months','example','system','export','success','sample-'||n
        from generate_series(1,3) n`;
      await app`insert into hunts(state,started_by_kind,since,until,document,finished_at)
        values ('done','system',now()-interval '17 months',now()-interval '15 months',
          '{"title":"Example"}',now()-interval '15 months')`;
      const matches = await app<{ hunt_id: string; match_id: string }[]>`
        insert into hunt_matches(hunt_id,severity,first_at,last_at,event_count,sample_event_ids)
        select id,'low',since,until,1,array[n]::bigint[] from hunts cross join generate_series(1,3) n
        returning hunt_id,id as match_id`;
      const [first, second] = matches;
      if (!first || !second) throw new Error('Expected sample matches');
      await invoke(ctx, 'hunts.open_case', first);
      await app`update cases set status='closed',closed_at=now()`;
      await invoke(ctx, 'hunts.open_case', second);
      expect(await invoke(ctx, 'hunts.get', { id: first.hunt_id })).toMatchObject({
        state: 'done',
      });
      await operations.reports(app);
      expect(await invoke(ctx, 'hunts.list', {})).toEqual({ items: [], next_cursor: null });
      await expect(invoke(ctx, 'hunts.get', { id: first.hunt_id })).rejects.toMatchObject({
        code: 'not_found',
      });
      expect(await app`select id from hunt_matches`).toHaveLength(0);
      expect(await app`select status from cases order by status`).toEqual([
        { status: 'closed' },
        { status: 'open' },
      ]);
      expect(await app`select id from analysis_items`).toHaveLength(2);
      expect(
        await app`select e.id from report_case_events r join events e on r.event_id=e.id
          join cases c on c.id=r.case_id`
      ).toHaveLength(2);
      expect(await app`select id from events`).toHaveLength(2);
      await operations.reports(app);
      expect(
        await app`select actor_kind,outcome,args-'cutoff' as counts,
          (args->>'cutoff')::timestamptz = at-interval '2160 hours' as exact
          from audit_log where capability='retention.hunts'`
      ).toEqual([
        {
          actor_kind: 'system',
          outcome: 'ok',
          counts: { removed: 1, matches: 3 },
          exact: true,
        },
      ]);
    }));

  it('uses completion time and keeps the exact UTC boundary, unfinished runs and their matches', () =>
    withRuntimeTestDb(async (app) => {
      await app.begin(async (tx) => {
        await tx`set local timezone='UTC'`;
        await tx`insert into hunts(state,started_by_kind,since,until,document,created_at,finished_at,detection_key)
          select state,'system',now()-interval '6 months',now()-interval '5 months','{}',
            now()-interval '120 days',finished,key from (values
              ('done',now()-interval '90 days','boundary'),
              ('failed',now()-interval '90 days 1 microsecond','expired'),
              ('done',now()-interval '2 days','recent'),
              ('done',null,'unknown'),
              ('running',now()-interval '91 days','active'),
              ('queued',null,'waiting')
          ) t(state,finished,key)`;
        await tx`insert into hunt_matches(hunt_id,severity,first_at,last_at,event_count,sample_event_ids)
          select id,'low',since,until,1,'{}' from hunts`;
        await tx`set local timezone='America/New_York'`;
        expect(await tx`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 1 }]);
        const kept = ['active', 'boundary', 'recent', 'unknown', 'waiting'].map((key) => ({ key }));
        expect(await tx`select detection_key as key from hunts order by 1`).toEqual(kept);
        expect(
          await tx`select h.detection_key as key from hunts h join hunt_matches m
          on m.hunt_id=h.id order by 1`
        ).toEqual(kept);
        expect(
          await tx`select (args->>'cutoff')::timestamptz=now()-interval '2160 hours' as exact
          from audit_log where capability='retention.hunts'`
        ).toEqual([{ exact: true }]);
      });
    }));

  it('yields to a competing worker and case writer, then preserves the committed hold on retry', () =>
    withRuntimeTestDb(async (app, owner) => {
      await app`insert into events(at,source,actor_kind,action,outcome,ingest_key)
        values(now()-interval '16 months','sample','system','export','success','linked')`;
      await app`insert into cases(title,severity,written_by_kind) values ('Review','low','system')`;
      await app`insert into hunts(state,started_by_kind,since,until,document,finished_at)
        values ('done','system',now()-interval '17 months',now()-interval '15 months','{}',now()-interval '15 months')`;
      await app`insert into hunt_matches(hunt_id,severity,first_at,last_at,event_count,sample_event_ids)
        select id,'low',since,until,1,array[1]::bigint[] from hunts`;
      await owner.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended('events.retention',0))`;
        expect(await app`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 0 }]);
      });
      await owner.begin(async (tx) => {
        await tx`select id from hunt_matches for update`;
        await app.begin(async (worker) => {
          await worker`set local statement_timeout='2s'`;
          expect(await worker`select public.prune_hunts_batch() as removed`).toEqual([
            { removed: 0 },
          ]);
        });
        expect(await tx`select id from audit_log where capability='retention.hunts'`).toHaveLength(
          0
        );
        await tx`update hunt_matches set case_id=(select id from cases)`;
      });
      expect(await app`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 1 }]);
      await operations.reports(app);
      expect(await app`select event_id from report_case_events`).toEqual([{ event_id: '1' }]);
      expect(await app`select id from events`).toEqual([{ id: '1' }]);
    }));

  it('rolls back removals with audit, then resumes a bounded backlog even after daily event cleanup', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into hunts(state,started_by_kind,since,until,document,finished_at)
        select 'failed','system',now()-interval '110 days',now()-interval '105 days','{}',
          now()-interval '91 days'-n*interval '1 minute' from generate_series(1,23) n`;
      await expect(
        app.begin(async (tx) => {
          expect(await tx`select public.prune_hunts_batch() as removed`).toEqual([{ removed: 20 }]);
          expect(
            await tx`select id from audit_log where capability='retention.hunts'`
          ).toHaveLength(1);
          throw new Error('Interrupted batch');
        })
      ).rejects.toThrow('Interrupted batch');
      expect(await app`select id from hunts`).toHaveLength(23);
      expect(await app`select id from audit_log where capability='retention.hunts'`).toHaveLength(
        0
      );
      await operations.reports(app);
      expect(await app`select id from hunts`).toHaveLength(3);
      await operations.reports(app);
      expect(await app`select id from hunts`).toHaveLength(0);
      expect(
        await app`select (args->>'removed')::int as removed from audit_log
        where capability='retention.hunts' order by id`
      ).toEqual([{ removed: 20 }, { removed: 3 }]);
    }));
});
