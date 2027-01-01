import { enqueueJob, ensureDetectionRows, invoke } from '@panoptes/capabilities';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, it, expect } from 'vitest';
import { z } from 'zod';
import { runNext, runLoop, type LoopOptions } from './loop.js';
import { claimNext, renew, finish, recoverJobs, QUEUE_ERROR } from './loop-queue.js';
import { operations, runOperations } from './operations.js';
import { scheduleCycle } from './schedule.js';

const base = new Date('2026-01-15T10:00:00.000Z');
const at = (seconds: number) => new Date(base.getTime() + seconds * 1000);
const actor = { kind: 'system' as const };
const call = (db: Sql) => ({ db, actor, now: base });
const context = (db: Sql): LoopOptions => ({
  db,
  signal: new AbortController().signal,
  now: () => base,
});
const job = { kind: 'detections.evaluate', lease_seconds: 10, max_attempts: 2 };

describe('activity queue execution', () => {
  it('runs the scheduled evaluator once, updates baselines, replays a saved interval and completes a stored query', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      await scheduleCycle(db, base);
      expect(await db`select id from jobs`).toHaveLength(0);
      await db`update detections set enabled=true,enabled_at=${at(-3600)} where key='role_then_export'`;
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
        values ('fixture','user','operator',${at(-150)},'role_change','success','r1'),
          ('fixture','user','operator',${at(-60)},'export','success','r2')`;
      await Promise.all([scheduleCycle(db, base), scheduleCycle(db, base)]);
      expect(await db`select id from jobs`).toHaveLength(3);
      const worker = context(db);
      expect(await runNext(worker)).toBe(true);
      expect(await runNext(worker)).toBe(true);
      expect(await runNext(worker)).toBe(true);
      expect(await runNext(worker)).toBe(false);
      expect(await db`select state from jobs where state='done'`).toHaveLength(3);
      expect(await db`select * from alerts`).toHaveLength(1);
      expect(await db`select * from cases`).toHaveLength(1);
      expect(await db`select * from baselines where sample_count=2`).toHaveLength(1);
      await scheduleCycle(db, at(60));
      expect(await db`select id from jobs where state='queued'`).toHaveLength(0);
      const request = { db, actor, now: () => base };
      const range = {
        key: 'role_then_export',
        since: at(-300).toISOString(),
        until: base.toISOString(),
      };
      await invoke(request, 'detections.run', range);
      expect(await runNext(worker)).toBe(true);
      const hunt = z.object({ id: z.guid() }).parse(await invoke(request, 'hunts.start', range));
      expect(await runNext(worker)).toBe(true);
      expect((await db`select state,result from hunts where id=${hunt.id}`)[0]).toMatchObject({
        state: 'done',
        result: { matches: 1 },
      });
      expect(await db`select * from hunt_matches where hunt_id=${hunt.id}`).toHaveLength(1);
      expect(await db`select * from cases`).toHaveLength(1);
      expect(await db`select * from jobs where state='done'`).toHaveLength(5);
      await scheduleCycle(db, at(86_401));
      expect(
        await db`select * from jobs where kind='baselines.refresh' and state='queued'`
      ).toHaveLength(1);
    }));

  it('analyzes the events of the last day every hour, one run at a time and after alert rules', () =>
    withRuntimeTestDb(async (db) => {
      const analyses = async () =>
        (await db`select state from jobs where kind='behavior.analyze' order by created_at`).map(
          (row) => String(row.state)
        );
      const addEvent = (key: string, seconds: number, action = 'login') =>
        db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
          values ('northwind-ledger','user','operator',${at(seconds)},${action},'success',${key})`;

      // Nothing that the analysis would read: too old, not there yet, or written by the desk.
      await addEvent('old', -86_401);
      await addEvent('future', 1);
      await addEvent('own', -60, 'risk_score_crossed');
      await scheduleCycle(db, base);
      expect(await analyses()).toEqual([]);

      await ensureDetectionRows(db);
      await db`update detections set enabled=true,enabled_at=${at(-3600)} where key='role_then_export'`;
      await addEvent('window-start', -86_400);
      await Promise.all([scheduleCycle(db, base), scheduleCycle(db, base)]);
      await scheduleCycle(db, base);
      expect(await analyses()).toEqual(['queued']);
      expect(await db`select payload from jobs where kind='behavior.analyze'`).toMatchObject([
        { payload: { window: '24h' } },
      ]);
      await addEvent('window-end', 0);

      // Alerts must not wait for an analysis, which can take minutes.
      const first = await claimNext(db, base);
      expect(first?.kind).toBe('detections.evaluate');
      if (!first) throw new Error('missing detection claim');
      expect(await finish(db, first, base, {})).toBe(true);
      const worker = context(db);
      while (await runNext(worker));
      expect(await analyses()).toEqual(['done']);
      expect(await db`select event_count from behavioral_profiles`).toMatchObject([
        { event_count: 2 },
      ]);
      expect(await db`select result from jobs where kind='behavior.analyze'`).toEqual([
        { result: { profiles: 1, insights: 0, campaigns: 0, cross_layer_enriched: 0 } },
      ]);

      await scheduleCycle(db, at(3_599));
      expect(await analyses()).toEqual(['done']);
      await scheduleCycle(db, at(3_600));
      expect(await analyses()).toEqual(['done', 'queued']);
    }));

  it('rolls back an analysis when saving its job fails and waits an hour from failure', () =>
    withRuntimeTestDb(async (db, owner) => {
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
        values ('northwind-ledger','user','operator',${base},'read','success','read-1')`;
      await scheduleCycle(db, base);
      await owner`alter table jobs add constraint interrupted
        check (kind <> 'behavior.analyze' or state <> 'done')`;
      const failedAt = at(100);
      const worker = { ...context(db), now: () => failedAt };
      while (await runNext(worker));
      expect(
        await db`select state,attempts,finished_at,error,result from jobs
        where kind='behavior.analyze'`
      ).toEqual([
        {
          state: 'failed',
          attempts: 1,
          finished_at: failedAt,
          error: QUEUE_ERROR.failed,
          result: null,
        },
      ]);
      expect(await db`select id from behavioral_profiles`).toHaveLength(0);

      await scheduleCycle(db, at(3_699));
      expect(await db`select id from jobs where kind='behavior.analyze'`).toHaveLength(1);
      await scheduleCycle(db, at(3_700));
      expect(
        await db`select state from jobs where kind='behavior.analyze' order by created_at`
      ).toEqual([{ state: 'failed' }, { state: 'queued' }]);
    }));

  it('keeps one insight for ongoing activity and leaves a dismissed one dismissed', () =>
    withRuntimeTestDb(async (db) => {
      const insights = () =>
        db`select id::text, status, pattern_class from behavioral_insights order by id`;
      // A synthetic script that polls every minute from one address.
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ip,user_agent,ingest_key)
        select 'northwind-ledger','api_key','poller',${base}::timestamptz-g*interval '1 minute',
          'export','success','192.0.2.10'::inet,'curl/8.0','poll-'||g
        from generate_series(1,300) g`;
      const worker = context(db);
      await scheduleCycle(db, base);
      while (await runNext(worker));
      const found = await insights();
      expect(found.length).toBeGreaterThan(0);
      await db`update behavioral_insights set status='dismissed',reviewed_severity=severity,
        reviewed_at=${base}`;

      await scheduleCycle(db, at(3_601));
      while (await runNext({ ...worker, now: () => at(3_601) }));
      expect(
        await db`select id from jobs where kind='behavior.analyze' and state='done'`
      ).toHaveLength(2);
      expect(await insights()).toEqual(found.map((row) => ({ ...row, status: 'dismissed' })));
    }));

  it('allows one holder, renews a lease and refuses late writes from expired attempts', () =>
    withRuntimeTestDb(async (db) => {
      await enqueueJob(call(db), job);
      const both = await Promise.all([claimNext(db, base), claimNext(db, base)]);
      const first = both.find((value) => value !== null);
      if (!first) throw new Error('missing first claim');
      expect(both.filter(Boolean)).toHaveLength(1);
      expect(await renew(db, first, at(8))).toBe(true);
      expect(await recoverJobs(db, at(11))).toBe(0);
      expect(await renew(db, first, at(18))).toBe(false);
      expect(await finish(db, first, at(18), {})).toBe(false);
      expect(await recoverJobs(db, at(18))).toBe(1);
      expect(await claimNext(db, at(47))).toBeNull();
      const next = await claimNext(db, at(48));
      if (!next) throw new Error('missing retry');
      expect(next.claimed_by).not.toEqual(first.claimed_by);
      expect(await finish(db, first, at(49), {})).toBe(false);
      expect(await finish(db, next, at(49), { events: 4 })).toBe(true);
      expect((await db`select * from jobs`)[0]).toMatchObject({
        state: 'done',
        result: { events: 4 },
        attempts: 2,
        error: null,
        claimed_by: null,
      });
    }));

  it('does not dispatch unknown or malformed rows and stores only approved numeric results', () =>
    withRuntimeTestDb(async (db) => {
      await db`insert into jobs(kind,payload,run_after) values
        ('unsupported','{}',${base}),('hunts.run','{"hunt":"wrong"}',${base})`;
      let dispatched = 0;
      const worker = {
        ...context(db),
        handler: () => {
          dispatched++;
          return Promise.resolve({ events: 4, name: 'omit', extra: 77 });
        },
      };
      expect(await runNext(worker)).toBe(true);
      expect(dispatched).toBe(0);
      expect(await runNext(worker)).toBe(false);
      expect((await db`select * from jobs where kind='hunts.run'`)[0]).toMatchObject({
        state: 'failed',
        error: QUEUE_ERROR.invalid,
      });
      await enqueueJob(call(db), job);
      await runNext(worker);
      expect(dispatched).toBe(1);
      expect((await db`select result from jobs where state='done'`)[0]?.result).toEqual({
        events: 4,
      });
    }));

  it('bounds retries, discards handler errors and stops on cancellation', () =>
    withRuntimeTestDb(async (db) => {
      await enqueueJob(call(db), job);
      const lines: string[] = [];
      const worker = {
        ...context(db),
        handler: () => Promise.reject(new Error('private fixture text')),
        note: (line: string) => lines.push(line),
      };
      await runNext(worker);
      expect((await db`select * from jobs`)[0]).toMatchObject({
        state: 'queued',
        error: QUEUE_ERROR.failed,
        run_after: at(30),
      });
      expect(await runNext({ ...worker, now: () => at(29) })).toBe(false);
      await runNext({ ...worker, now: () => at(30) });
      expect((await db`select * from jobs`)[0]).toMatchObject({
        state: 'failed',
        error: QUEUE_ERROR.failed,
        attempts: 2,
      });
      expect(lines.join('')).not.toContain('fixture text');
      const stop = new AbortController();
      stop.abort();
      await enqueueJob(call(db), job);
      await runLoop({ ...worker, signal: stop.signal });
      expect(await db`select * from jobs where state='queued'`).toHaveLength(1);
    }));

  it('marks an abandoned terminal query failed, including its saved request', () =>
    withRuntimeTestDb(async (db) => {
      const result = await db<
        { id: string }[]
      >`insert into hunts(document,since,until,started_by_kind)
        values ('{}',${at(-60)},${base},'system') returning id`;
      const id = result[0]?.id;
      if (!id) throw new Error('missing query');
      await enqueueJob(call(db), {
        kind: 'hunts.run',
        payload: { hunt: id },
        lease_seconds: 10,
        max_attempts: 1,
      });
      await claimNext(db, base);
      expect(await recoverJobs(db, at(11))).toBe(1);
      expect((await db`select state from hunts where id=${id}`)[0]?.state).toBe('failed');
      expect((await db`select state from jobs`)[0]?.state).toBe('failed');
    }));

  it('separates service retries, stops cleanly and minimizes old event addresses through the bounded operation', () =>
    withRuntimeTestDb(async (db) => {
      expect(Object.keys(operations).sort()).toEqual([
        'cve_reviews',
        'expire',
        'inbox',
        'investigator',
        'minimize',
        'models',
        'playbooks',
        'providers',
        'reports',
        'rescans',
        'schedule',
        'sessions',
        'ticketing',
        'workflow',
      ]);
      const stop = new AbortController();
      let runs = 0;
      const notices: string[] = [];
      await runOperations(
        db,
        stop.signal,
        (msg) => notices.push(msg),
        {
          failing: () => Promise.reject(new Error('never report')),
          working: () => {
            if (++runs === 2) stop.abort();
            return Promise.resolve();
          },
        },
        10
      );
      expect(runs).toBe(2);
      expect(notices[0]).toMatch(/^failing cycle failed/);
      expect(notices.join('')).not.toContain('never report');
      await db`insert into events(source,actor_kind,action,outcome,at,ip,ingest_key) values
        ('sample','system','read','success',now()-interval '45 days','192.0.2.22','old'),
        ('sample','system','read','success',now(),'192.0.2.25','fresh')`;
      await operations.minimize(db, new Date());
      expect(
        (await db`select host(ip) as address from events where ingest_key='old'`)[0]?.address
      ).toBe('192.0.2.0');
      expect(
        (await db`select host(ip) as address from events where ingest_key='fresh'`)[0]?.address
      ).toBe('192.0.2.25');
    }));

  it('forwards AbortSignal to runOperations cycles, logs safe error_class tags, and filters legacy non-rule detections in scheduleCycle', () =>
    withRuntimeTestDb(async (db) => {
      // 1. Legacy non-rule detection row must NOT trigger detections.evaluate.
      await db`insert into detections (key,title,severity,enabled,definition,created_by,kind)
        values ('legacy_code_det','Legacy code detection','high',true,'{}','system','code')`;
      await db`insert into events(source,actor_kind,actor_id,at,action,outcome,ingest_key)
        values ('fixture','user','operator',${at(-60)},'export','success','legacy-evt-1')`;
      await scheduleCycle(db, base);
      expect(await db`select id from jobs where kind='detections.evaluate'`).toHaveLength(0);

      // 2. runOperations passes stop AbortSignal to every cycle and resolves promptly on abort.
      const stop = new AbortController();
      const entered = Promise.withResolvers<void>();
      let receivedSignal: AbortSignal | undefined;
      let abortedInsideCycle = false;
      const notices: string[] = [];
      const running = runOperations(
        db,
        stop.signal,
        (msg) => notices.push(msg),
        {
          failing: () => {
            const err = new TypeError('secret-dsn-do-not-log');
            return Promise.reject(err);
          },
          waiting: (_db, _now, sig) => {
            receivedSignal = sig;
            entered.resolve();
            return new Promise<void>((resolve) => {
              if (sig?.aborted) {
                abortedInsideCycle = true;
                resolve();
                return;
              }
              sig?.addEventListener(
                'abort',
                () => {
                  abortedInsideCycle = true;
                  resolve();
                },
                { once: true }
              );
            });
          },
        },
        10
      );
      await entered.promise;
      await new Promise((r) => setTimeout(r, 30));
      stop.abort();
      await running;
      expect(receivedSignal).toBe(stop.signal);
      expect(abortedInsideCycle).toBe(true);
      expect(notices[0]).toContain('(TypeError)');
      expect(notices.join('')).not.toContain('secret-dsn-do-not-log');
    }));
});
