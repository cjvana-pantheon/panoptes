import { randomUUID } from 'node:crypto';
import {
  mkdtemp,
  open,
  readdir,
  rm,
  stat,
  chmod,
  readFile,
  symlink,
  writeFile,
  utimes,
} from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it, expect } from 'vitest';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { limitsSchema } from '@panoptes/core';
import { planAction } from '@panoptes/core/chatgpt';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { invoke } from '@panoptes/capabilities';
import { exampleProvider, success } from './__tests__/provider.js';
import { PlanFiles } from './files.js';
import { PlanError } from './errors.js';
import { LocalPlan, type PlanOptions } from './service.js';
import { accountFor, signIn } from '../session.js';
import { seedCase } from '../../../../e2e/investigator-fixture.js';

async function readFileAndMode(filePath: string): Promise<{ mode: number; text: string }> {
  const handle = await open(filePath, 'r');
  try {
    const info = await handle.stat();
    const text = await handle.readFile('utf8');
    return { mode: info.mode, text };
  } finally {
    await handle.close();
  }
}

async function run(
  check: (data: Awaited<ReturnType<typeof fixture>>) => Promise<void>,
  mode: PlanOptions['mode'] = 'browser'
) {
  const dir = await mkdtemp(join(tmpdir(), 'plan-check-'));
  try {
    await withRuntimeTestDb(async (db) => {
      const data = await fixture(db, dir, mode);
      try {
        await check(data);
      } finally {
        await data.plan.stop();
      }
    });
  } finally {
    await rm(dir, { recursive: true, force: true });
  }
}
async function fixture(db: Sql, directory: string, mode: PlanOptions['mode']) {
  let clock = Date.now();
  const advance = (ms: number) => {
    clock += ms;
  };
  const now = () => new Date(clock);
  const { setup, transport } = exampleProvider();
  const input = { display_name: 'Example', email: 'operator@example.test' };
  const bootstrap = await issueAdminSigninLink(db, now, input);
  const id = bootstrap.account_id;
  const session = await signIn(db, now, bootstrap.signin_token, undefined, 'example');
  if (!session) throw new Error('expected a session');
  const user = await accountFor(db, now(), session.value);
  if (!user) throw new Error('expected a user');
  const opts = { db, directory, now, transport, mode };
  const plan = new LocalPlan(opts);
  await plan.initialize();
  const ctx = { db, actor: user.actor, now };
  const limits = async () => limitsSchema.parse(await invoke(ctx, 'investigator.limits', {}));
  const configure = async (enabled: boolean, attempt_limit = 1, reserve_percent = 25) => {
    const current = await limits();
    return invoke(ctx, 'investigator.configure', {
      enabled,
      revision: current.revision,
      reserve_percent,
      attempt_limit,
    });
  };
  const start = async () => {
    const sign = await plan.act(user, { action: 'start', revision: (await limits()).revision });
    if (!sign.login) throw new Error('No pending sign in');
    return sign.login;
  };
  const complete = (attempt: string) => plan.act(user, { action: 'complete', attempt });
  const pair = async () => {
    const login = await start();
    setup.approve();
    const result = await complete(login.attempt);
    if (!result.profile) throw new Error('Expected successful pairing');
    return result.profile;
  };
  const status = () => plan.act(user, { action: 'status' });
  return {
    db,
    id,
    user,
    plan,
    opts,
    ctx,
    start,
    complete,
    configure,
    pair,
    status,
    limits,
    setup,
    transport,
    advance,
    now,
    directory,
  };
}

// The example provider waits for a second profile read to begin. Keep that read
// open until the failed attempt is recorded so the write reliably sees contention.
async function failWhileBusy(data: Awaited<ReturnType<typeof fixture>>, issue: 'limit' | 'model') {
  const { setup, db, id, plan, directory, pair, configure } = data;
  const profile = await pair();
  await configure(true, 5);
  await seedCase(db);
  const entered = Promise.withResolvers<void>();
  const finish = Promise.withResolvers<void>();
  setup.draft = async () => {
    entered.resolve();
    await finish.promise;
    throw new PlanError(issue);
  };
  const step = plan.step(id);
  try {
    await Promise.race([
      entered.promise,
      step.then(() => {
        throw new Error('Expected a draft');
      }),
    ]);
    await new PlanFiles(directory, db).use(id, async () => {
      finish.resolve();
      await expect(step).rejects.toMatchObject({ code: 'conflict' });
    });
  } finally {
    finish.resolve();
  }
  expect(await db`select outcome,failure from investigator_runs`).toEqual([
    { outcome: 'failed', failure: 'unavailable' },
  ]);
  expect(setup.attempts).toBe(1);
  return profile;
}

describe('local managed ChatGPT sign-in', () => {
  it('binds a login to the initiating account, session and short-lived attempt', () =>
    run(async ({ plan, start, user, complete, status, setup, limits, advance }) => {
      const pending = await start();
      expect(pending.mode).toBe('browser');
      expect((await status()).login).toEqual(pending);
      expect((await complete(randomUUID())).notice).toBe('session');
      const foreign = { ...user, session_id: randomUUID() };
      const replay = await plan.act(foreign, { action: 'complete', attempt: pending.attempt });
      expect(replay).toMatchObject({ notice: 'session', login: null, direct: false });
      expect((await complete(pending.attempt)).login).toEqual(pending);
      setup.deny();
      expect(await complete(pending.attempt)).toMatchObject({
        notice: 'denied',
        login: null,
        direct: false,
      });
      const late = await start();
      advance(300001);
      expect(await complete(late.attempt)).toMatchObject({
        notice: 'expired',
        login: null,
        direct: false,
      });
      expect((await limits()).linked).toBe(false);
    }));
  it('does not accept a caller-supplied login, callback or account path', () => {
    for (const extra of [
      { home: '/tmp' },
      { token: 'example' },
      { callback: 'http://localhost' },
      { profile: randomUUID() },
    ])
      expect(planAction.safeParse({ action: 'start', revision: 1, ...extra }).success).toBe(false);
    expect(planAction.safeParse({ action: 'complete' }).success).toBe(false);
  });
  it('cancels and discards temporary device homes on demand and at shutdown', () =>
    run(async ({ start, plan, directory, user, status, setup }) => {
      const login = await start();
      expect(login).toMatchObject({ mode: 'device', code: 'ABCD-1234' });
      expect((await plan.act(user, { action: 'start', revision: 0 })).notice).toBe('busy');
      expect((await plan.act(user, { action: 'cancel', attempt: login.attempt })).notice).toBe(
        'cancelled'
      );
      setup.approve();
      expect(await status()).toMatchObject({ login: null, direct: false });
      await start();
      await plan.stop();
      expect((await readdir(directory)).filter((n) => n.startsWith('codex-'))).toHaveLength(0);
    }, 'device'));
  it('leaves prior settings alone on offline start, superseded preferences and ended sessions', () =>
    run(async ({ start, plan, user, configure, setup, complete, db, limits }) => {
      setup.offline = true;
      expect(await plan.act(user, { action: 'start', revision: 0 })).toMatchObject({
        notice: 'network',
        login: null,
      });
      setup.offline = false;
      const changed = await start();
      await configure(false, 4, 90);
      setup.approve();
      expect((await complete(changed.attempt)).notice).toBe('changed');
      expect(await limits()).toMatchObject({
        linked: false,
        attempt_limit: 4,
        reserve_percent: 90,
      });
      const ended = await start();
      await db`delete from sessions where id=${user.session_id}`;
      setup.approve();
      expect(await complete(ended.attempt)).toMatchObject({
        notice: 'session',
        direct: false,
        login: null,
      });
    }));
  it('starts paused, enforces model choices, preserves private state over restart and disconnects', () =>
    run(async ({ id, user, pair, directory, plan, configure, setup, opts, status, limits }) => {
      const profile = await pair();
      expect(await status()).toMatchObject({
        direct: true,
        profile,
        remaining: 80,
        welcome: true,
        login: null,
      });
      expect(await limits()).toMatchObject({
        linked: true,
        enabled: false,
        runner_state: 'online',
      });
      const settings = join(directory, id + '.local');
      const settingsInfo = await readFileAndMode(settings);
      expect(settingsInfo.mode & 0o077).toBe(0);
      const home = join(directory, 'codex-' + id + '-' + profile);
      expect((await stat(home)).mode & 0o077).toBe(0);
      expect(settingsInfo.text).not.toMatch(
        /authorize|openai.com|code_challenge|operator@example|ABCD-1234|refresh_token/
      );
      expect((await plan.act(user, { action: 'start', revision: 1 })).notice).toBe('changed');
      expect((await plan.act(user, { action: 'dismiss' })).welcome).toBe(false);
      expect((await plan.act(user, { action: 'model', profile, slug: 'unknown' })).notice).toBe(
        'model'
      );
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-large' })).model
      ).toBe('example-large');
      await configure(true);
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-small' })).notice
      ).toBe('changed');
      await plan.stop();
      const next = new LocalPlan(opts);
      try {
        await next.initialize();
        expect(await next.act(user, { action: 'status' })).toMatchObject({
          direct: true,
          welcome: false,
          model: 'example-large',
        });
        expect((await next.act(user, { action: 'signout', profile: randomUUID() })).notice).toBe(
          'changed'
        );
        expect(await next.act(user, { action: 'signout', profile })).toMatchObject({
          profile: null,
          direct: false,
          remaining: null,
        });
        expect(await limits()).toMatchObject({ linked: false, enabled: false });
        expect(setup.logouts).toBe(1);
        expect(await readdir(directory)).not.toContain('codex-' + id + '-' + profile);
      } finally {
        await next.stop();
      }
    }));
  it('withholds a draft on missing windows, at reserve and before enablement', () =>
    run(async ({ plan, setup, limits, id, pair, configure, db, user, status, advance }) => {
      const profile = await pair();
      await seedCase(db);
      await plan.step(id);
      expect(setup.responses).toHaveLength(0);
      await configure(true, 1, 25);
      for (const remaining of [null, 0, 25]) {
        setup.remaining = remaining;
        advance(120001);
        await plan.step(id);
        expect((await limits()).attempts).toBe(0);
        expect((await status()).problem).toBe(remaining === null ? 'unavailable' : 'limit');
      }
      setup.remaining = 26;
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe(null);
      await configure(true, 1, 26);
      expect((await status()).problem).toBe('limit');
      await configure(true, 1, 25);
      expect((await status()).problem).toBe(null);
      await Promise.all([plan.step(id), plan.step(id)]);
      expect(await limits()).toMatchObject({ attempts: 1, tokens: 75 });
      expect(setup.responses).toHaveLength(1);
      expect(setup.responses[0]).toContain('Sign-in activity');
      expect(setup.responses[0]).not.toMatch(
        /192\.0\.2\.7|Private example|panoptes_|operator@example/
      );
      expect(await db`select outcome from investigator_runs`).toEqual([{ outcome: 'draft' }]);
      expect(await db`select id from cases where status='closed'`).toHaveLength(0);
      await seedCase(db, 'Another case');
      await plan.step(id);
      expect(setup.responses).toHaveLength(1);
      expect((await limits()).attempts).toBe(1);
    }));
  it('skips allowance checks after three failures and keeps a manual retry paused until enabled', () =>
    run(async ({ db, id, ctx, plan, setup, pair, configure, limits, advance }) => {
      await pair();
      await configure(true, 5);
      const case_id = await seedCase(db);
      setup.draftLimit = true;
      for (let n = 1; n <= 3; n++) {
        await plan.step(id);
        expect(setup.attempts).toBe(n);
        advance(300_001);
      }
      setup.draftLimit = false;
      const inspections = setup.inspections;
      await plan.step(id);
      expect(setup.inspections).toBe(inspections);
      expect(await invoke(ctx, 'investigator.list', {})).toMatchObject({
        queued: 0,
        manual_retry_required: 1,
      });
      await configure(false, 5);
      expect(await invoke(ctx, 'investigator.request', { case_id })).toEqual({ queued: true });
      await plan.step(id);
      expect(setup.inspections).toBe(inspections);
      expect((await limits()).attempts).toBe(3);
      await configure(true, 5);
      await plan.step(id);
      expect(setup.attempts).toBe(4);
      expect(setup.responses).toHaveLength(1);
      expect(await db`select id from investigator_runs where outcome='draft'`).toHaveLength(1);
    }));
  it('rechecks the revision after quota and before taking any case', () =>
    run(async ({ plan, id, pair, configure, db, transport, limits, setup }) => {
      await pair();
      await configure(true);
      const inspect = transport.inspect.bind(transport);
      transport.inspect = async (home, signal) => {
        const quota = await inspect(home, signal);
        await configure(false);
        return quota;
      };
      await seedCase(db);
      await plan.step(id);
      expect(await limits()).toMatchObject({ attempts: 0, enabled: false });
      expect(setup.attempts).toBe(0);
    }));
  it('does not revisit a failed draft on the next pass if the extra status read also fails', () =>
    run(async ({ db, id, plan, setup, pair, configure, advance, status, limits }) => {
      await pair();
      await configure(true, 5);
      await seedCase(db);
      const before = setup.inspections;
      setup.draft = () => {
        setup.offline = true;
        return Promise.reject(new PlanError('remote'));
      };
      await plan.step(id);
      setup.offline = false;
      advance(301_000);
      await plan.step(id);
      expect(await status()).toMatchObject({ direct: true, problem: 'remote' });
      expect(await limits()).toMatchObject({
        enabled: true,
        attempts: 1,
        pending: false,
        runner_state: 'unavailable',
      });
      expect(setup.inspections).toBe(before + 2);
      expect(setup.attempts).toBe(1);
    }));
  it('requires a pause before a connection retry can release an unexplained draft hold', () =>
    run(async ({ db, id, user, plan, setup, pair, configure, advance, limits }) => {
      const profile = await pair();
      await configure(true, 5);
      await seedCase(db);
      const before = setup.inspections;
      const success = setup.draft;
      setup.draft = () => Promise.reject(new PlanError('remote'));
      await plan.step(id);
      setup.draft = success;
      const retry = { action: 'retry', profile } as const;
      // A tab with an older status can submit Retry connection while
      // the other tab still has drafts enabled.
      expect(await plan.act(user, retry)).toMatchObject({
        direct: true,
        problem: 'remote',
        notice: 'changed',
      });
      advance(301_000);
      await plan.step(id);
      expect(setup.inspections).toBe(before + 2);
      expect(setup.responses).toHaveLength(1);
      expect(await limits()).toMatchObject({
        enabled: true,
        attempts: 1,
        runner_state: 'unavailable',
      });
      await configure(false, 5);
      expect(await plan.act(user, retry)).toMatchObject({ problem: null, notice: null });
      await plan.step(id);
      expect(setup.inspections).toBe(before + 3);
      expect(setup.responses).toHaveLength(1);
      expect(await limits()).toMatchObject({ enabled: false, attempts: 1, runner_state: 'online' });
      await configure(true, 5);
      await plan.step(id);
      expect(setup.responses).toHaveLength(2);
      expect(await limits()).toMatchObject({ enabled: true, attempts: 2, tokens: 75 });
    }));
  it('confirms the exact reserve once after an unclear last allowed attempt', () =>
    run(async ({ db, id, plan, setup, pair, configure, status, limits }) => {
      await pair();
      await configure(true, 1, 40);
      await seedCase(db);
      const before = setup.inspections;
      setup.draft = () => {
        setup.remaining = 40;
        return Promise.reject(new PlanError('remote'));
      };
      await plan.step(id);
      expect(await status()).toMatchObject({ direct: true, problem: 'limit' });
      expect(await limits()).toMatchObject({ attempts: 1, tokens: 0, runner_state: 'limited' });
      expect(await db`select outcome from investigator_runs`).toEqual([{ outcome: 'failed' }]);
      expect(setup.inspections).toBe(before + 2);
      expect(setup.attempts).toBe(1);
      expect(setup.responses).toHaveLength(1);
    }));
  it('keeps the missing selection on hold after an unclassified exit even if the catalog returns', () =>
    run(async ({ db, id, user, plan, setup, pair, configure, status, advance, limits }) => {
      const profile = await pair();
      await configure(true, 5);
      await seedCase(db);
      const models = setup.models;
      const before = setup.inspections;
      setup.draft = () => {
        setup.models = models.slice(1);
        setup.remaining = 0;
        return Promise.reject(new PlanError('unavailable'));
      };
      await plan.step(id);
      expect(await status()).toMatchObject({
        problem: 'model',
        model: 'example-small',
        remaining: null,
      });
      setup.models = models;
      setup.remaining = 80;
      advance(301_000);
      await plan.step(id);
      expect(setup.inspections).toBe(before + 2);
      expect(setup.attempts).toBe(1);
      await configure(false, 5);
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe('model');
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-large' })).problem
      ).toBeNull();
      expect((await limits()).enabled).toBe(false);
    }));
  it.each(['limit', 'model', 'validation', 'network'] as const)(
    'does not probe after a known %s result',
    (kind) =>
      run(async ({ db, id, plan, setup, pair, configure, status }) => {
        await pair();
        await configure(true, 5);
        await seedCase(db);
        const before = setup.inspections;
        setup.draft = () => Promise.reject(new PlanError(kind));
        await plan.step(id);
        expect((await status()).problem).toBe(kind);
        expect(setup.inspections).toBe(before + 1);
        expect(setup.attempts).toBe(1);
      })
  );
  it('does not contact the provider again if the operator paused before the refusal', () =>
    run(async ({ db, id, plan, setup, pair, configure, limits }) => {
      await pair();
      await configure(true, 5);
      await seedCase(db);
      const before = setup.inspections;
      setup.draft = async () => {
        await configure(false, 5);
        throw new PlanError('remote');
      };
      await plan.step(id);
      expect(await limits()).toMatchObject({ enabled: false, attempts: 1, pending: false });
      expect(setup.inspections).toBe(before + 1);
      expect(setup.attempts).toBe(1);
    }));
  it.each(['pause', 'signout', 'stop'] as const)('drops a late inspection after %s', (action) =>
    run(async ({ db, id, plan, setup, user, pair, configure, transport, limits, status }) => {
      const profile = await pair();
      await configure(true, 5);
      await seedCase(db);
      setup.draft = () => Promise.reject(new PlanError('remote'));
      const inspect = transport.inspect.bind(transport);
      const started = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      const before = setup.inspections;
      transport.inspect = async (home, signal) => {
        const result = await inspect(home, signal);
        if (!setup.attempts) return result;
        started.resolve();
        await release.promise;
        return { ...result, remaining: 0 };
      };
      const running = plan.step(id);
      try {
        await Promise.race([
          started.promise,
          running.then(() => {
            throw new Error('Expected status read');
          }),
        ]);
        await plan.step(id);
        if (action === 'pause') await configure(false, 5);
        if (action === 'signout') await plan.act(user, { action: 'signout', profile });
        if (action === 'stop') await plan.stop();
      } finally {
        release.resolve();
        await running;
      }
      if (action !== 'stop') expect((await status()).problem).toBeNull();
      const result = await limits();
      expect(result.runner_state).not.toBe('limited');
      if (action === 'signout') expect(result.linked).toBe(false);
      if (action === 'pause') expect(result.enabled).toBe(false);
      expect(setup.inspections).toBe(before + 2);
      expect(setup.attempts).toBe(1);
      expect(await db`select id from investigator_runs where outcome='draft'`).toHaveLength(0);
    })
  );
  it('reads the saved hold if a status request reaches the profile during a short write', () =>
    run(async ({ status, pair, setup, directory, db, id, limits }) => {
      await pair();
      const checks = setup.inspections;
      let reading: ReturnType<typeof status> | undefined;
      await new PlanFiles(directory, db).use(id, async (s) => {
        s.problem = 'limit';
        s.remaining = null;
        reading = status();
        // Do not release the writer until the reader is actually waiting.
        // Both profiles and lock observations use a database unique to this test.
        const waiting = async () => {
          const [row] = await db<{ waiting: boolean }[]>`
            select exists(select 1 from pg_locks where locktype='advisory' and not granted
              and database=(select oid from pg_database where datname=current_database())) as waiting`;
          return row?.waiting;
        };
        await Promise.race([
          expect.poll(waiting, { interval: 10 }).toBe(true),
          reading.then(() => {
            throw new Error('Read did not wait for the saved hold');
          }),
        ]);
      });
      expect(await reading).toMatchObject({ direct: true, problem: 'limit', remaining: null });
      expect(await limits()).toMatchObject({ runner_state: 'limited', attempts: 0 });
      expect(setup.inspections).toBe(checks);
    }));

  it('bounds a busy status read without waiting on another account or retrying a change', () =>
    run(async ({ plan, user, pair, setup, status, directory, db, id, now, limits }) => {
      const profile = await pair();
      const checks = setup.inspections;
      const second = await issueAdminSigninLink(db, now, {
        email: 'second@example.test',
        display_name: 'Second',
      });
      const session = await signIn(db, now, second.signin_token, undefined, 'second');
      if (!session) throw new Error('Expected second sign-in');
      const other = await accountFor(db, now(), session.value);
      if (!other) throw new Error('Expected second account');
      await new PlanFiles(directory, db).use(id, async () => {
        await expect(plan.act(user, { action: 'retry', profile })).rejects.toMatchObject({
          code: 'conflict',
        });
        expect(await plan.act(other, { action: 'status' })).toMatchObject({
          direct: false,
          profile: null,
        });
        await expect(status()).rejects.toMatchObject({ code: 'conflict' });
      });
      expect(await status()).toMatchObject({ profile, direct: true, problem: null });
      expect(await limits()).toMatchObject({ attempts: 0 });
      expect(setup.inspections).toBe(checks);
    }));

  it('recovers an allowance refusal after a concurrent profile read without repeating the draft', () =>
    run(async (data) => {
      const { status, limits, setup, plan, id, opts, configure, user } = data;
      const profile = await failWhileBusy(data, 'limit');
      const before = setup.inspections;
      expect(await status()).toMatchObject({ direct: true, problem: 'limit', remaining: null });
      expect(await limits()).toMatchObject({
        runner_state: 'limited',
        attempts: 1,
        pending: false,
        enabled: true,
      });
      await plan.step(id);
      expect(setup.attempts).toBe(1);
      expect(setup.inspections).toBe(before);
      await configure(false, 5);
      const reopened = new LocalPlan(opts);
      try {
        await reopened.initialize();
        expect((await reopened.act(user, { action: 'status' })).problem).toBe('limit');
        expect((await reopened.act(user, { action: 'retry', profile })).problem).toBeNull();
        expect(await limits()).toMatchObject({
          enabled: false,
          attempts: 1,
          runner_state: 'online',
        });
        expect(setup.attempts).toBe(1);
      } finally {
        await reopened.stop();
      }
    }));
  it('keeps a model refusal after contention even if the worker returns after the cooldown', () =>
    run(async (data) => {
      const { plan, id, status, limits, advance, setup, user, configure } = data;
      const profile = await failWhileBusy(data, 'model');
      advance(301000);
      await plan.step(id);
      expect(await status()).toMatchObject({ problem: 'model', models: [], remaining: null });
      expect(await limits()).toMatchObject({ runner_state: 'unavailable', attempts: 1 });
      await configure(false, 5);
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe('model');
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-large' })).problem
      ).toBeNull();
      expect((await status()).model).toBe('example-large');
      expect(setup.attempts).toBe(1);
    }, 'device'));
  it('applies the pending status on the first read after restarting, then removes it', () =>
    run(async (data) => {
      const { plan, directory, opts, user, setup, limits } = data;
      await failWhileBusy(data, 'limit');
      const dir = join(directory, data.id + '.holds');
      expect((await stat(dir)).mode & 0o777).toBe(0o700);
      const records = async () => readdir(dir);
      const files = await records();
      expect(files).toHaveLength(1);
      const file = join(dir, files[0] ?? '');
      const holdInfo = await readFileAndMode(file);
      expect(holdInfo.mode & 0o777).toBe(0o600);
      expect(Object.keys(JSON.parse(holdInfo.text) as Record<string, unknown>).sort()).toEqual([
        'issue',
        'model',
        'profile',
        'retryAt',
        'runner',
      ]);
      await plan.stop();
      const next = new LocalPlan(opts);
      try {
        await next.initialize();
        expect(await next.act(user, { action: 'status' })).toMatchObject({
          problem: 'limit',
          remaining: null,
        });
        expect(await records()).toHaveLength(0);
        expect((await limits()).attempts).toBe(1);
        expect(setup.attempts).toBe(1);
      } finally {
        await next.stop();
      }
    }));
  it('discards a deferred hold for a different grant, profile or replaced model', () =>
    run(async ({ pair, db, directory, id, now, status, plan, user }) => {
      const profile = await pair();
      const [settings] = await db<
        { paired_id: string }[]
      >`select paired_id from investigator_preferences where account_id=${id}`;
      if (!settings) throw new Error('Expected a paired account');
      const files = new PlanFiles(directory, db);
      const update = {
        profile,
        runner: settings.paired_id,
        issue: 'model' as const,
        model: 'example-small',
        retryAt: now().getTime() + 120000,
      };
      await files.defer(id, { ...update, runner: randomUUID() });
      await files.defer(id, { ...update, profile: randomUUID() });
      await files.defer(id, { ...update, model: 'example-large' });
      expect(await status()).toMatchObject({
        problem: null,
        remaining: 80,
        model: 'example-small',
      });
      await plan.act(user, { action: 'signout', profile });
      const other = await pair();
      expect(other).not.toBe(profile);
      await files.defer(id, update);
      expect(await status()).toMatchObject({ profile: other, problem: null, remaining: 80 });
      expect(await readdir(join(directory, id + '.holds'))).toHaveLength(0);
    }));
  it('keeps a missing selection on hold through background work, retries, outages and restart', () =>
    run(async ({ db, id, user, opts, plan, setup, pair, configure, status, limits, advance }) => {
      const profile = await pair();
      const catalog = setup.models;
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-large' })).model
      ).toBe('example-large');
      await configure(true, 3);
      await seedCase(db);
      setup.models = catalog.filter((m) => m.slug !== 'example-large');
      await plan.step(id);
      expect(await status()).toMatchObject({
        model: 'example-large',
        problem: 'model',
        remaining: 80,
      });
      const retry = { action: 'retry', profile } as const;
      for (let attempt = 0; attempt < 2; attempt++) {
        expect(await plan.act(user, retry)).toMatchObject({
          model: 'example-large',
          problem: 'model',
        });
      }
      expect(
        (await plan.act(user, { action: 'model', profile, slug: 'example-small' })).notice
      ).toBe('changed');
      setup.offline = true;
      expect((await plan.act(user, retry)).problem).toBe('network');
      setup.offline = false;
      setup.models = catalog;
      advance(180001);
      await plan.step(id);
      await plan.stop();
      const next = new LocalPlan(opts);
      try {
        await next.initialize();
        expect(await next.act(user, retry)).toMatchObject({
          model: 'example-large',
          problem: 'model',
        });
        await next.step(id);
        expect((await limits()).attempts).toBe(0);
        expect(setup.attempts).toBe(0);
        await configure(false, 3);
        expect((await next.act(user, { action: 'model', profile, slug: 'unknown' })).notice).toBe(
          'model'
        );
        expect(
          await next.act(user, { action: 'model', profile, slug: 'example-small' })
        ).toMatchObject({ problem: null, model: 'example-small' });
        await next.step(id);
        expect(setup.attempts).toBe(0);
        await configure(true, 3);
        await next.step(id);
        expect(setup.attempts).toBe(1);
      } finally {
        await next.stop();
      }
    }));
  it('does not treat a restored catalog as permission to resume or skip the reserve', () =>
    run(async ({ plan, user, pair, setup, limits }) => {
      const profile = await pair();
      const retry = { action: 'retry', profile } as const;
      setup.catalog = false;
      expect(await plan.act(user, retry)).toMatchObject({
        model: 'example-small',
        models: [],
        problem: 'model',
      });
      setup.catalog = true;
      setup.remaining = 25;
      expect(await plan.act(user, retry)).toMatchObject({ problem: 'model', remaining: 25 });
      expect(
        await plan.act(user, { action: 'model', profile, slug: 'example-small' })
      ).toMatchObject({ problem: 'limit', remaining: 25 });
      expect((await limits()).attempts).toBe(0);
      setup.remaining = 55;
      expect(await plan.act(user, retry)).toMatchObject({ problem: null, remaining: 55 });
    }, 'device'));
  it('does not assign a default to a saved profile whose previous choice was cleared', () =>
    run(async ({ directory, id, user, plan, pair, setup }) => {
      const profile = await pair();
      const file = join(directory, id + '.local');
      const legacy = JSON.parse(await readFile(file, 'utf8')) as Record<string, unknown>;
      delete legacy.needsModelChoice;
      await writeFile(file, JSON.stringify({ ...legacy, model: null, problem: 'model' }));
      setup.catalog = false;
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe('model');
      setup.catalog = true;
      expect(await plan.act(user, { action: 'retry', profile })).toMatchObject({
        problem: 'model',
        model: null,
      });
      expect(
        await plan.act(user, { action: 'model', profile, slug: 'example-small' })
      ).toMatchObject({ problem: null, model: 'example-small' });
    }));
  it('keeps the model hold and the replacement scoped to the selected desk account', () =>
    run(async ({ db, user, now, pair, plan, setup, status }) => {
      const profile = await pair();
      await plan.act(user, { action: 'model', profile, slug: 'example-large' });
      const second = await issueAdminSigninLink(db, now, {
        email: 'second@example.test',
        display_name: 'Second',
      });
      const session = await signIn(db, now, second.signin_token, undefined, 'second');
      if (!session) throw new Error('Expected second sign-in');
      const other = await accountFor(db, now(), session.value);
      if (!other) throw new Error('Expected second account');
      const limits = limitsSchema.parse(
        await invoke({ db, actor: other.actor, now }, 'investigator.limits', {})
      );
      const { login } = await plan.act(other, { action: 'start', revision: limits.revision });
      if (!login) throw new Error('Expected a second login');
      setup.approve();
      const connected = await plan.act(other, { action: 'complete', attempt: login.attempt });
      if (!connected.profile) throw new Error('Expected second profile');
      setup.models = setup.models.filter((m) => m.slug !== 'example-large');
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe('model');
      expect(
        (await plan.act(other, { action: 'model', profile, slug: 'example-small' })).notice
      ).toBe('changed');
      expect(await plan.act(other, { action: 'retry', profile: connected.profile })).toMatchObject({
        problem: null,
        model: 'example-small',
      });
      expect(await status()).toMatchObject({ problem: 'model', model: 'example-large' });
      await plan.act(other, { action: 'signout', profile: connected.profile });
      expect(await status()).toMatchObject({ direct: true, problem: 'model' });
    }));
  it('recovers from a missing model, network outage or a provider limit and closes revoked links', () =>
    run(async ({ db, id, user, plan, setup, pair, configure, status, limits, advance }) => {
      setup.catalog = false;
      const profile = await pair();
      expect((await status()).problem).toBe('model');
      setup.catalog = true;
      setup.offline = true;
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe('network');
      setup.offline = false;
      expect((await plan.act(user, { action: 'retry', profile })).problem).toBe(null);
      await configure(true, 3);
      await seedCase(db);
      setup.draftLimit = true;
      await plan.step(id);
      expect((await status()).problem).toBe('limit');
      expect((await limits()).attempts).toBe(1);
      await plan.step(id);
      expect(setup.attempts).toBe(1);
      setup.draftLimit = false;
      const inspections = setup.inspections;
      advance(120001);
      await plan.step(id);
      expect(setup.inspections).toBe(inspections);
      expect(setup.attempts).toBe(1);
      advance(180001);
      await plan.step(id);
      expect(setup.attempts).toBe(2);
      expect((await status()).problem).toBe(null);
      await db`update api_tokens set revoked_at=now() where owner_account_id=${id}`;
      await plan.step(id);
      expect(await status()).toMatchObject({ direct: false, problem: 'expired_grant' });
      expect(setup.logouts).toBe(1);
    }));
  it('drops a late draft and removes a private home even if remote logout fails', () =>
    run(async ({ db, id, user, plan, setup, pair, configure, limits, directory }) => {
      const profile = await pair();
      await configure(true);
      await seedCase(db);
      const started = Promise.withResolvers<void>();
      const release = Promise.withResolvers<void>();
      setup.revocation = false;
      setup.draft = async () => {
        started.resolve();
        await release.promise;
        return success;
      };
      const pending = plan.step(id);
      await started.promise;
      const after = await plan.act(user, { action: 'signout', profile });
      release.resolve();
      await pending;
      expect(after).toMatchObject({ direct: false, problem: 'remote', profile: null });
      expect((await limits()).linked).toBe(false);
      expect(await db`select id from investigator_runs where outcome='draft'`).toHaveLength(0);
      expect((await readdir(directory)).filter((name) => name.startsWith('codex-'))).toHaveLength(
        0
      );
    }));
  it('rejects unsafe owners, permissions, symlinks and paths and reclaims abandoned profiles', () =>
    run(async ({ db, directory, id }) => {
      const files = new PlanFiles(directory, db);
      await chmod(directory, 0o755);
      await expect(files.initialize()).rejects.toThrow('private');
      await chmod(directory, 0o700);
      expect(() => files.directory('..', randomUUID())).toThrow();
      const home = await files.create(id);
      const dir = files.directory(id, home);
      await writeFile(join(dir, 'sample'), 'example');
      await utimes(dir, 100, 100);
      await files.prune();
      expect(await readdir(directory)).not.toContain('codex-' + id + '-' + home);
      const settings = join(directory, id + '.local');
      // A private runner umask would otherwise turn this fixture into a safe profile.
      await writeFile(settings, '{}', { mode: 0o600 });
      await chmod(settings, 0o644);
      await expect(files.use(id, () => Promise.resolve(true))).rejects.toThrow(
        'Check local storage'
      );
      await rm(settings);
      await symlink(directory, settings);
      await expect(files.use(id, () => Promise.resolve(true))).rejects.toThrow();
    }));
});
