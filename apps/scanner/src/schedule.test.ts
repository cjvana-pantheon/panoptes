// The scanner's schedule against a real database as the runtime role.

import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  COLLECT_EVERY_MS,
  DAILY_MS,
  type Engines,
  REFRESH_EVERY_MS,
  SYNC_EVERY_MS,
  queueDueScans,
  runSchedule,
} from './schedule.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const at = (ms: number) => new Date(NOW.getTime() + ms);
const call = (db: Sql, now: Date) => ({ db, actor: { kind: 'system' } as const, now });
const NONE: Engines = {
  inventory: false,
  posture: false,
  intel: false,
  supply: false,
  images: false,
  addresses: false,
  code: false,
  pulls: false,
  surface: false,
  hosts: false,
  discovery: false,
  monitor: false,
};
const ALL: Engines = {
  inventory: true,
  posture: true,
  intel: true,
  supply: true,
  images: true,
  addresses: true,
  code: true,
  pulls: true,
  surface: true,
  hosts: true,
  discovery: true,
  monitor: true,
};
const REPO_AND_INTEL: Engines = {
  ...ALL,
  surface: false,
  hosts: false,
  discovery: false,
  monitor: false,
};
const ZERO = {
  inventory: 0,
  posture: 0,
  intel: 0,
  supply: 0,
  images: 0,
  addresses: 0,
  code: 0,
  history: 0,
  pulls: 0,
  surface: 0,
  hosts: 0,
  discovery: 0,
  monitor: 0,
  truncate: 0,
  ciem: 0,
  dspm: 0,
  hosted_drift: 0,
  desktop_integrity: 0,
  sbom: 0,
  pqc: 0,
  pqc_tls: 0,
  cloud_posture: 0,
  k8s_posture: 0,
  host_cis: 0,
  nuclei_passive: 0,
};

async function seed(db: Sql) {
  await db`insert into repos (name, url, branches, enabled) values
    ('lantern/shop', '/srv/git/shop.git', ${['main', 'staging']}, true),
    ('lantern/site', 'https://github.com/lantern-example/site', ${['main']}, true),
    ('lantern/paused', 'https://github.com/lantern-example/paused', ${['main']}, false)`;
}
async function queued(db: Sql) {
  const rows = await db<
    { kind: string; repo: string | null; branch: string | null; domain: string | null }[]
  >`
    select kind, payload ->> 'repo' as repo, payload ->> 'branch' as branch,
           payload ->> 'domain' as domain
    from scan_jobs
    where state = 'queued' order by kind, 2 nulls first, 3 nulls first, 4 nulls first`;
  return rows.map((row) =>
    [row.kind, row.repo, row.branch, row.domain].filter((part) => part !== null).join(' ')
  );
}
const finishAll = (db: Sql) => db`update scan_jobs set state = 'done' where state = 'queued'`;

describe('queueDueScans', () => {
  it('queues each enabled engine once per interval, whether or not the last scan has finished', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      expect(await queueDueScans(call(app, NOW), REPO_AND_INTEL)).toEqual({
        ...ZERO,
        inventory: 3,
        posture: 1,
        intel: 1,
        supply: 2,
        images: 2,
        addresses: 1,
        code: 3,
        history: 2,
        pulls: 1,
      });
      expect(await queued(app)).toEqual([
        'addresses.refresh',
        'code.scan lantern/shop main',
        'code.scan lantern/shop staging',
        'code.scan lantern/site main',
        'dependabot.check lantern/site',
        'history.scan lantern/shop',
        'history.scan lantern/site',
        'images.scan lantern/shop',
        'images.scan lantern/site',
        'intel.refresh',
        'inventory.sync lantern/shop main',
        'inventory.sync lantern/shop staging',
        'inventory.sync lantern/site main',
        'pulls.scan lantern/site',
        'supply.check lantern/shop',
        'supply.check lantern/site',
      ]);
      // Still waiting: nothing is queued twice.
      expect(await queueDueScans(call(app, at(60_000)), REPO_AND_INTEL)).toEqual(ZERO);
      await finishAll(app);
      // Finished, but inside the interval.
      expect(await queueDueScans(call(app, at(SYNC_EVERY_MS - 1000)), REPO_AND_INTEL)).toEqual(
        ZERO
      );
      // An hour on, inventory and pull requests run again; intel waits for 6 hours, daily jobs for a day.
      expect(await queueDueScans(call(app, at(SYNC_EVERY_MS + 1000)), REPO_AND_INTEL)).toEqual({
        ...ZERO,
        inventory: 3,
        pulls: 1,
      });
      await finishAll(app);
      // Six hours on, intel refresh runs again alongside hourly inventory and pull requests.
      expect(await queueDueScans(call(app, at(REFRESH_EVERY_MS + 1000)), REPO_AND_INTEL)).toEqual({
        ...ZERO,
        inventory: 3,
        intel: 1,
        pulls: 1,
      });
      await finishAll(app);
      // A day on, everything is due again.
      expect(await queueDueScans(call(app, at(DAILY_MS + 1000)), REPO_AND_INTEL)).toEqual({
        ...ZERO,
        inventory: 3,
        posture: 1,
        intel: 1,
        supply: 2,
        images: 2,
        addresses: 1,
        code: 3,
        history: 2,
        pulls: 1,
      });
      expect(
        await app`select 1 from scan_jobs where payload ->> 'repo' = 'lantern/paused'`
      ).toEqual([]);
    }));

  it('queues nothing for an engine that is switched off, and schedules opt-in parity engines daily when enabled', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      await app`insert into domains (name, added_by_kind) values ('example.org', 'system')`;
      await app`
        insert into discovered_hosts (name, parent, first_seen_at, last_seen_at)
        values ('api.example.org', 'example.org', ${NOW}, ${NOW})`;
      expect(await queueDueScans(call(app, NOW), NONE)).toEqual(ZERO);
      expect(await queued(app)).toEqual([]);
      expect(await queueDueScans(call(app, NOW), { ...NONE, posture: true })).toEqual({
        ...ZERO,
        posture: 1,
      });
      expect(await queued(app)).toEqual(['dependabot.check lantern/site']);
      expect(await queueDueScans(call(app, NOW), { ...NONE, code: true })).toEqual({
        ...ZERO,
        code: 3,
        history: 2,
      });
      expect(await queueDueScans(call(app, NOW), { ...NONE, pulls: true })).toEqual({
        ...ZERO,
        pulls: 1,
      });
      expect(
        await queueDueScans(call(app, NOW), {
          ...NONE,
          ciem: true,
          dspm: true,
          hostedDrift: true,
        })
      ).toEqual({
        ...ZERO,
        ciem: 2,
        dspm: 2,
        hosted_drift: 1,
      });
      expect(
        await queueDueScans(call(app, at(60_000)), {
          ...NONE,
          ciem: true,
          dspm: true,
          hostedDrift: true,
        })
      ).toEqual(ZERO);
      expect(
        await queueDueScans(call(app, NOW), {
          ...NONE,
          syft: true,
          pqc: true,
          cloudPosture: true,
          k8sPosture: true,
          hostCis: true,
          nucleiPassive: true,
        })
      ).toEqual({
        ...ZERO,
        sbom: 2,
        pqc: 2,
        pqc_tls: 1,
        cloud_posture: 1,
        k8s_posture: 3,
        host_cis: 1,
        nuclei_passive: 1,
      });
    }));

  it('queues surface, hosts, discovery, monitor collection and address truncation at their intervals', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      await app`insert into domains (name, added_by_kind) values ('example.org', 'system')`;
      await app`
        insert into discovered_hosts (name, parent, first_seen_at, last_seen_at)
        values ('api.example.org', 'example.org', ${NOW}, ${NOW})`;

      // Without a monitor source configured, truncation still schedules daily, collect does not.
      expect(await queueDueScans(call(app, NOW), ALL, { monitorConfigured: false })).toEqual({
        ...ZERO,
        inventory: 3,
        posture: 1,
        intel: 1,
        supply: 2,
        images: 2,
        addresses: 1,
        code: 3,
        history: 2,
        pulls: 1,
        surface: 1,
        hosts: 1,
        discovery: 1,
        monitor: 0,
        truncate: 1,
      });
      await finishAll(app);

      // Once configured, monitor.collect schedules every 5 minutes at priority 20; daily jobs wait.
      expect(await queueDueScans(call(app, at(1_000)), ALL, { monitorConfigured: true })).toEqual({
        ...ZERO,
        monitor: 1,
      });
      expect(
        await app<{ priority: number }[]>`
          select priority from scan_jobs where kind = 'monitor.collect'`
      ).toEqual([{ priority: 20 }]);
      await finishAll(app);
      expect(
        await queueDueScans(call(app, at(COLLECT_EVERY_MS)), ALL, { monitorConfigured: true })
      ).toEqual(ZERO);
      expect(
        await queueDueScans(call(app, at(COLLECT_EVERY_MS + 2_000)), ALL, {
          monitorConfigured: true,
        })
      ).toEqual({
        ...ZERO,
        monitor: 1,
      });
    }));

  it('does not let a targeted drift.hosted run suppress the daily desk-wide sweep, and serializes concurrent passes via advisory lock', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      // Insert a manual targeted drift.hosted job (with provider + target_key in payload).
      await app`
        insert into scan_jobs (kind, payload, state, created_at, run_after)
        values ('drift.hosted', ${app.json({ provider: 'netlify_headers', target_key: 'ops' })}, 'done', ${NOW}, ${NOW})`;
      // Daily desk-wide drift.hosted must still be scheduled!
      expect(await queueDueScans(call(app, at(60_000)), { ...NONE, hostedDrift: true })).toEqual({
        ...ZERO,
        hosted_drift: 1,
      });
      // Concurrent schedule ticks serialize cleanly under the advisory lock with zero double-enqueue.
      await finishAll(app);
      const [first, second] = await Promise.all([
        queueDueScans(call(app, at(DAILY_MS + 120_000)), { ...NONE, hostedDrift: true }),
        queueDueScans(call(app, at(DAILY_MS + 120_000)), { ...NONE, hostedDrift: true }),
      ]);
      expect(first.hosted_drift + second.hosted_drift).toBe(1);
    }));

  it('schedules desktop.integrity every 6 hours (unaffected by targeted runs) and multi-env monitor.collect per source', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      // A manual targeted desktop.integrity check does NOT suppress the 6-hourly desk-wide sweep.
      await app`
        insert into scan_jobs (kind, payload, state, created_at, run_after)
        values ('desktop.integrity', ${app.json({ app_key: 'acme-desktop' })}, 'done', ${NOW}, ${NOW})`;

      expect(
        await queueDueScans(call(app, at(60_000)), { ...NONE, desktopIntegrity: true })
      ).toEqual({
        ...ZERO,
        desktop_integrity: 1,
      });
      await finishAll(app);
      // Within 6 hours -> not queued again.
      expect(
        await queueDueScans(call(app, at(REFRESH_EVERY_MS)), { ...NONE, desktopIntegrity: true })
      ).toEqual(ZERO);
      // Past 6 hours -> queued again.
      expect(
        await queueDueScans(call(app, at(REFRESH_EVERY_MS + 120_000)), {
          ...NONE,
          desktopIntegrity: true,
        })
      ).toEqual({
        ...ZERO,
        desktop_integrity: 1,
      });

      // Multi-env monitorSources schedules separate per-source collect jobs with distinct dedupe keys.
      expect(
        await queueDueScans(
          call(app, NOW),
          { ...NONE, monitor: true },
          { monitorSources: ['monitor-staging', 'monitor-production'] }
        )
      ).toEqual({
        ...ZERO,
        monitor: 2,
        truncate: 1,
      });
      const collectRows = await app<{ dedupe_key: string; source: string | null }[]>`
        select dedupe_key, payload ->> 'source' as source
        from scan_jobs where kind = 'monitor.collect' order by dedupe_key`;
      expect(collectRows).toEqual([
        { dedupe_key: 'monitor.collect:monitor-production', source: 'monitor-production' },
        { dedupe_key: 'monitor.collect:monitor-staging', source: 'monitor-staging' },
      ]);
      // Still within 5 minutes -> neither re-queues.
      await finishAll(app);
      expect(
        await queueDueScans(
          call(app, at(60_000)),
          { ...NONE, monitor: true },
          { monitorSources: ['monitor-staging', 'monitor-production'] }
        )
      ).toEqual(ZERO);
    }));
});

describe('runSchedule', () => {
  it('reports each pass that reached the database, keeps going after one that failed, and stops when aborted', () =>
    withRuntimeTestDb(async (app, owner) => {
      await seed(app);
      const controller = new AbortController();
      const logs: Record<string, unknown>[] = [];
      let passes = 0;
      const running = runSchedule({
        db: app,
        signal: controller.signal,
        engines: { ...NONE, inventory: true, posture: true },
        passEveryMs: 30,
        now: () => NOW,
        log: (line) => logs.push(line),
        onPass: () => {
          passes += 1;
          return Promise.resolve();
        },
      });
      const until = async (done: () => boolean) => {
        const deadline = Date.now() + 10_000;
        while (!done()) {
          if (Date.now() > deadline) throw new Error('waited 10 s for the schedule');
          await new Promise((resolve) => setTimeout(resolve, 20));
        }
      };
      await until(() => passes >= 2);
      expect(await queued(app)).toHaveLength(4);
      expect(logs).toContainEqual({
        message: 'scans scheduled',
        ...ZERO,
        inventory: 3,
        posture: 1,
      });
      await owner`revoke select on repos from panoptes_app`;
      await until(() => logs.some((line) => line.message === 'schedule error'));
      expect(logs).toContainEqual({
        message: 'schedule error',
        error_class: 'PostgresError',
        sqlstate: '42501',
      });
      const failedAt = passes;
      await new Promise((resolve) => setTimeout(resolve, 150));
      expect(passes).toBe(failedAt);
      await owner`grant select on repos to panoptes_app`;
      await until(() => passes > failedAt);
      controller.abort();
      await running;
      const settled = passes;
      await new Promise((resolve) => setTimeout(resolve, 100));
      expect(passes).toBe(settled);
    }));

  it('drains an in-flight schedule pass cleanly before resolving on abort', () =>
    withRuntimeTestDb(async (app) => {
      await seed(app);
      const controller = new AbortController();
      const entered = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      let passCount = 0;
      let passFinished = false;
      const running = runSchedule({
        db: app,
        signal: controller.signal,
        engines: { ...NONE, inventory: true },
        passEveryMs: 25,
        now: () => NOW,
        log: () => undefined,
        onPass: async () => {
          passCount += 1;
          if (passCount === 2) {
            entered.resolve();
            await release.promise;
            passFinished = true;
          }
        },
      });
      await entered.promise;
      controller.abort();
      let resolvedEarly = false;
      void running.then(() => {
        resolvedEarly = true;
      });
      await new Promise((r) => setTimeout(r, 40));
      expect(resolvedEarly).toBe(false);
      expect(passFinished).toBe(false);
      release.resolve();
      await running;
      expect(passFinished).toBe(true);
    }));
});
