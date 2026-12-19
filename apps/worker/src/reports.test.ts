import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { minimizeCycle } from './minimize.js';
import { reportsCycle } from './reports.js';

describe('retention worker', () => {
  it('holds closed alert, case and hunt citations across cleanup and masks older addresses', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      await app`insert into events(at,source,actor_kind,action,outcome,ip,ingest_key)
        select now()-interval '16 months','sample','system','export','success',
          case n when 2 then '2001:db8:42::1'::inet else '192.0.2.12'::inet end,'retained-'||n
        from generate_series(1,6) n`;
      await app`insert into detections(key,title,definition,created_by,severity)
        values('example','Example','{}','system','medium')`;
      await app`insert into alerts(detection_id,event_ids,state,first_event_at,last_event_at,severity)
        select id,array[1]::bigint[],'closed',now(),now(),'medium' from detections`;
      await app`insert into cases(title,written_by_kind,status,severity,timeline,evidence)
        values('Record review','system','closed','medium','[{"event_id":"2"}]',
         '[{"event_ids":[3,"unknown",999999999999999999999999]}, {"type":"event","id":4}]')`;
      await app`insert into hunts(since,until,document,started_by_kind)
        values(now()-interval '17 months',now(),'{}','system')`;
      await app`insert into hunt_matches(hunt_id,case_id,severity,first_at,last_at,event_count,sample_event_ids)
        select h.id,c.id,'medium',now(),now(),1,array[5]::bigint[] from cases c cross join hunts h`;
      await owner`delete from hunts`;
      await app`insert into audit_log(actor_kind,capability,outcome) values('system','example','ok')`;
      await Promise.all([reportsCycle(app), reportsCycle(app)]);
      await reportsCycle(app);
      await minimizeCycle(app, now);
      expect(await app`select id::int,ip::text as masked from events order by id`).toEqual(
        [1, 2, 3, 4, 5].map((id) => ({
          id,
          masked: id === 2 ? '2001:db8:42::/48' : '192.0.2.0/24',
        }))
      );
      expect(await app`select event_id::int from report_case_events order by event_id`).toEqual(
        [2, 3, 4, 5].map((event_id) => ({ event_id }))
      );
      expect(await app`select removed,complete,batches from report_retention_runs`).toEqual([
        { removed: '1', complete: true, batches: 1 },
      ]);
      expect(await app`select id from audit_log where capability='example'`).toHaveLength(1);
      expect(
        await app`select args from audit_log where capability='retention.prune'`
      ).toMatchObject([{ args: { removed: 1, complete: true } }]);
    }));

  it('uses the database clock for the 30-day minimum and yields during other cleanup', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      await app`insert into events(at,source,actor_kind,action,outcome,ip,ingest_key)
        select now()-interval '40 days','example','user','export','denied','198.51.100.52','record-'||n
        from generate_series(1,10003) n`;
      await app`insert into events(at,source,actor_kind,action,outcome,ip,ingest_key)
        values(now()-interval '29 days','example','user','export','denied','198.51.100.53','recent')`;
      await owner.begin(async (tx) => {
        await tx`select pg_advisory_xact_lock(hashtextextended('events.retention',0))`;
        await minimizeCycle(app, now);
        await reportsCycle(app);
        expect(await tx`select id from events where ip_truncated_at is not null`).toHaveLength(0);
        expect(await tx`select day from report_retention_runs`).toHaveLength(0);
      });
      await minimizeCycle(app, now);
      expect(await app`select count(*)::int as n from events where ip='198.51.100.0/24'`).toEqual([
        { n: 10003 },
      ]);
      await minimizeCycle(app, new Date(now.getTime() + 90 * 86400000));
      expect(await app`select ingest_key from events where ip_truncated_at is null`).toEqual([
        { ingest_key: 'recent' },
      ]);
    }));

  it('yields to evidence writers and observes their committed holds on retry', () =>
    withRuntimeTestDb(async (app, owner) => {
      await app`insert into events(at,source,actor_kind,action,outcome,ingest_key)
        values(now()-interval '18 months','example','user','export','success','case-event')`;
      await owner.begin(async (tx) => {
        await tx`insert into cases(title,written_by_kind,severity,evidence)
          values('Review','system','critical','[{"event_id":1}]')`;
        await reportsCycle(app);
        expect(await app`select day from report_retention_runs`).toHaveLength(0);
      });
      await reportsCycle(app);
      expect(await app`select id from events`).toHaveLength(1);
      expect(await app`select removed,complete from report_retention_runs`).toEqual([
        { removed: '0', complete: true },
      ]);
    }));

  it('commits removal and checkpoint together and uses a strict UTC boundary in every time zone', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into events(at,source,actor_kind,action,outcome,ingest_key)
        values(now()-interval '20 months','example','system','export','success','uncited')`;
      await expect(
        app.begin(async (tx) => {
          await tx`select prune_activity_batch()`;
          expect(await tx`select id from events`).toHaveLength(0);
          throw new Error('Interrupted batch');
        })
      ).rejects.toThrow('Interrupted batch');
      expect(await app`select id from events`).toHaveLength(1);
      expect(await app`select day from report_retention_runs`).toHaveLength(0);
      expect(await app`select id from audit_log where capability='retention.prune'`).toHaveLength(
        0
      );
      await app.begin(async (tx) => {
        await tx`set local timezone='UTC'`;
        await tx`insert into events(at,source,actor_kind,action,outcome,ingest_key)
          values(now()-interval '13 months','example','system','export','success','boundary'),
            (now()-interval '13 months 1 microsecond','example','system','export','success','earlier')`;
        await tx`set local timezone='America/New_York'`;
        await tx`select prune_activity_batch()`;
      });
      expect(await app`select ingest_key from events`).toEqual([{ ingest_key: 'boundary' }]);
      expect(await app`select removed from report_retention_runs`).toEqual([{ removed: '2' }]);
    }));

  it('prunes finished scan_jobs older than 30 days during minimizeCycle without touching live or recent jobs', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date();
      const oldAt = new Date(now.getTime() - 45 * 86_400_000);
      const recentAt = new Date(now.getTime() - 10 * 86_400_000);
      await app`
        insert into scan_jobs (kind, payload, state, created_at, finished_at)
        values
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'done', ${oldAt}, ${oldAt}),
          ('code.scan', '{"repo":"demo/app"}'::jsonb, 'failed', ${oldAt}, ${oldAt}),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'queued', ${oldAt}, null),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'claimed', ${oldAt}, null),
          ('inventory.sync', '{"repo":"demo/app"}'::jsonb, 'done', ${recentAt}, ${recentAt})`;

      await minimizeCycle(app, now);
      // Even with a skewed future app clock, the DB-clock 30-day floor protects recent jobs.
      await minimizeCycle(app, new Date(now.getTime() + 90 * 86_400_000));

      const remaining = await app<{ state: string; created_at: Date }[]>`
        select state, created_at from scan_jobs order by state, created_at`;
      expect(remaining).toEqual([
        { state: 'claimed', created_at: oldAt },
        { state: 'done', created_at: recentAt },
        { state: 'queued', created_at: oldAt },
      ]);
    }));

  it('resumes with the same daily cutoff and one audit record per committed batch', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into events(at,source,actor_kind,action,outcome,ingest_key)
        select now()-interval '14 months','example','user','export','success','batch-'||n
        from generate_series(1,5010) n`;
      expect(await app`select prune_activity_batch() as more`).toEqual([{ more: true }]);
      const [partial] = await app<
        { cutoff: Date; removed: string; complete: boolean }[]
      >`select cutoff,removed,complete from report_retention_runs`;
      expect(partial).toMatchObject({ removed: '5000', complete: false });
      await reportsCycle(app);
      expect(await app`select cutoff,removed,complete from report_retention_runs`).toEqual([
        { cutoff: partial?.cutoff, removed: '5010', complete: true },
      ]);
      expect(
        await app`select count(*)::int as n,sum((args->>'removed')::int)::int as removed
        from audit_log where capability='retention.prune'`
      ).toEqual([{ n: 2, removed: 5010 }]);
    }));
});
