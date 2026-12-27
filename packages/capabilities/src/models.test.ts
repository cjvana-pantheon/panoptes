import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_MODEL_PROFILES,
  MODEL_HOLD_ERRORS,
  MODEL_PROFILES,
  MODEL_RESERVATION_TTL_MS,
  type ModelOutcome,
  type ModelProfile,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelRequest,
  type ModelUsage,
  untrusted,
} from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV, fingerprintOpenRouterKey } from '@panoptes/models';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { redact } from './audit.js';
import { type Actor, exposedOverMcp } from './define.js';
import { registry } from './index.js';
import { invokeWith } from './invoke.js';
import {
  failModelCall,
  modelsCapabilities,
  modelsKeyClear,
  modelsKeySet,
  modelsSettingsGet,
  modelsStatusGet,
  modelsUsageList,
  modelsUsageSummary,
  reapModelCalls,
  recordModelKeyCheck,
  recordModelKeyPresence,
  releaseModelCall,
  reserveModelCall,
  resolveOpenRouterKey,
  runModelCall,
  runModelCallTracked,
  settleModelCall,
} from './models.js';
import {
  NOW,
  SYSTEM,
  adversarialCursors,
  auditRows,
  clientsOn,
  ctxFor,
  endClients,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const read = tokenActor(randomUUID(), ['read']);
const later = (ms: number, from: Date = NOW) => new Date(from.getTime() + ms);
const triage = DEFAULT_MODEL_PROFILES.triage;

async function enable(db: Sql, monthly = 100_000_000, daily = 10_000_000) {
  await db`update model_settings set enabled=true,monthly_cap_micros=${monthly},
    daily_cap_micros=${daily}`;
}

function reservation(boundMicros: number, now: Date = NOW, profile: ModelProfile = 'triage') {
  return {
    profile,
    purpose: 'job:fixture',
    router: 'auto' as const,
    requestedModels: triage.models,
    boundMicros,
    actor: SYSTEM,
    now,
  };
}

async function reserved(db: Sql, boundMicros: number, now: Date = NOW, profile?: ModelProfile) {
  const result = await reserveModelCall(db, reservation(boundMicros, now, profile));
  if (!result.ok) throw new Error('Expected a reservation, got ' + result.refusal.kind);
  return result.id;
}

const calls = (db: Sql) =>
  db<
    {
      state: string;
      reserved_micros: number;
      cost_micros: number | null;
      cost_source: string | null;
      error_class: string | null;
    }[]
  >`select state,reserved_micros,cost_micros,cost_source,error_class from model_calls
    order by xmin::text::bigint`; // The order of the last write to each row.

const usage = (over: Partial<ModelUsage> = {}): ModelUsage => ({
  modelUsed: triage.models[0] ?? null,
  tokensIn: 100,
  tokensOut: 20,
  tokensCached: 0,
  costMicros: 120,
  providerRequestId: 'gen-fixture',
  ...over,
});

const result = (over: Partial<ModelUsage> = {}): ModelOutcome => ({
  ok: true,
  result: { ...usage(over), finishReason: 'stop', output: { kind: 'text', text: untrusted('ok') } },
});

/** A provider that answers from a script. It counts sends and never touches a network. */
function scripted(outcomes: (ModelOutcome | Error)[], boundMicros = 1000) {
  const state = { sent: 0, prepared: 0 };
  const provider: ModelProvider = {
    name: 'openrouter',
    keyPresent: () => Promise.resolve(true),
    keyStatus: () => Promise.resolve({ ok: false, error: 'unreachable' }),
    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings) {
      state.prepared += 1;
      if (boundMicros > profile.call_cap_micros)
        return {
          ok: false as const,
          refusal: {
            kind: 'per_call_cap' as const,
            boundMicros,
            capMicros: profile.call_cap_micros,
          },
        };
      return {
        ok: true as const,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: profile.models,
          boundMicros,
          redactions: 0,
          send: () => {
            state.sent += 1;
            const next = outcomes.shift();
            if (next === undefined) throw new Error('The script is exhausted');
            if (next instanceof Error) return Promise.reject(next);
            return Promise.resolve(next as ModelOutcome<T>);
          },
        },
      };
    },
  };
  return { provider, state };
}

const request: ModelRequest = {
  profile: 'triage',
  purpose: 'job:fixture',
  messages: [{ role: 'user', content: ['Say ok.'] }],
  maxOutputTokens: 100,
};

const run = (db: Sql, provider: ModelProvider, now: Date = NOW, over: Partial<ModelRequest> = {}) =>
  runModelCall({ db, provider, request: { ...request, ...over }, actor: SYSTEM, now: () => now });

describe('model spend ledger', () => {
  it('refuses while model use is off and writes nothing', () =>
    withRuntimeTestDb(async (db) => {
      expect(await reserveModelCall(db, reservation(1))).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'switched_off' },
      });
      const { provider, state } = scripted([result()]);
      expect(await run(db, provider)).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'switched_off' },
        charge: { sent: false },
      });
      expect(state).toEqual({ sent: 0, prepared: 0 });
      expect(await calls(db)).toEqual([]);
    }));

  it('reserves up to the day cap, records what it refused and never passes the cap', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 1000);
      await reserved(db, 600);
      expect(await reserveModelCall(db, reservation(401))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'day' },
      });
      await reserved(db, 400);
      expect(await reserveModelCall(db, reservation(1))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'day' },
      });
      expect(await calls(db)).toEqual([
        {
          state: 'reserved',
          reserved_micros: 600,
          cost_micros: null,
          cost_source: null,
          error_class: null,
        },
        {
          state: 'refused',
          reserved_micros: 401,
          cost_micros: null,
          cost_source: null,
          error_class: 'budget_exceeded',
        },
        {
          state: 'reserved',
          reserved_micros: 400,
          cost_micros: null,
          cost_source: null,
          error_class: null,
        },
        {
          state: 'refused',
          reserved_micros: 1,
          cost_micros: null,
          cost_source: null,
          error_class: 'budget_exceeded',
        },
      ]);
      const [row] = await db`select profile,purpose,router,requested_models,actor_kind,actor_id,
        reserved_at,finished_at from model_calls where state='reserved' limit 1`;
      expect(row).toEqual({
        profile: 'triage',
        purpose: 'job:fixture',
        router: 'auto',
        requested_models: triage.models,
        actor_kind: 'system',
        actor_id: null,
        reserved_at: NOW,
        finished_at: null,
      });
      for (const bad of [-1, 1.5, 2_000_000_001])
        await expect(reserveModelCall(db, reservation(bad))).rejects.toThrow(RangeError);
      await expect(
        reserveModelCall(db, { ...reservation(1), purpose: 'two words' })
      ).rejects.toThrow(RangeError);
    }));

  it('counts the month across days and starts both windows again at 00:00 UTC', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1000, 600);
      const lastInstant = new Date('2026-01-31T23:59:59.999Z');
      await reserved(db, 400, new Date('2026-01-30T10:00:00.000Z'));
      await reserved(db, 600, lastInstant);
      // The day is full and so is the month.
      expect(await reserveModelCall(db, reservation(1, lastInstant))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'month' },
      });
      const firstInstant = new Date('2026-02-01T00:00:00.000Z');
      await reserved(db, 600, firstInstant);
      expect(await reserveModelCall(db, reservation(1, firstInstant))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'day' },
      });
      // A new day inside the same month frees the day but not the month.
      const nextDay = new Date('2026-02-02T00:00:00.000Z');
      await reserved(db, 400, nextDay);
      expect(await reserveModelCall(db, reservation(1, nextDay))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'month' },
      });
    }));

  it('keeps counting a reservation left by a stopped process: the reaper settles it at its bound', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1500, 1000);
      const id = await reserved(db, 1000);
      const almost = later(MODEL_RESERVATION_TTL_MS);
      expect(await reapModelCalls(db, almost)).toBe(0);
      expect((await reserveModelCall(db, reservation(1, almost))).ok).toBe(false);
      const after = later(MODEL_RESERVATION_TTL_MS + 1);
      expect(await reapModelCalls(db, after)).toBe(1);
      expect(await reapModelCalls(db, after)).toBe(0);
      // The provider may have billed the call, so the bound stays in the day and the month.
      expect(
        await db`select state,cost_micros,cost_source,error_class,finished_at from model_calls
          where id=${id}`
      ).toEqual([
        {
          state: 'settled',
          cost_micros: 1000,
          cost_source: 'bound',
          error_class: 'abandoned',
          finished_at: after,
        },
      ]);
      expect(await reserveModelCall(db, reservation(1, after))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'day' },
      });
      const summary = modelsUsageSummary.output.parse(
        await invokeWith(modelsCapabilities, ctxFor(db, read, after), 'models.usage_summary', {})
      );
      expect(summary.day).toMatchObject({ spent_micros: 1000, open_micros: 0 });
      expect(summary.by_profile).toMatchObject([{ settled: 1, open: 0, failed: 0 }]);
      const nextDay = later(86_400_000);
      await reserved(db, 500, nextDay);
      expect(await reserveModelCall(db, reservation(1, nextDay))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'month' },
      });
    }));

  it('refuses at the reservation when model use is switched off after the settings were read', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      // The switch commits between the first read of the settings and the reservation.
      const switched = new Proxy(db, {
        get(target, property, receiver) {
          if (property !== 'begin') return Reflect.get(target, property, receiver) as unknown;
          return async (...args: unknown[]) => {
            await target`update model_settings set enabled=false`;
            return (target.begin as (...a: unknown[]) => unknown)(...args);
          };
        },
      });
      const { provider, state } = scripted([result()]);
      expect(
        await runModelCall({ db: switched, provider, request, actor: SYSTEM, now: () => NOW })
      ).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'switched_off' },
        charge: { sent: false },
      });
      expect(state).toEqual({ sent: 0, prepared: 1 });
      expect(await calls(db)).toEqual([]);
    }));

  it('reads the hold and the spend through partial indexes that refusals do not grow', () =>
    withRuntimeTestDb(async (db, owner) => {
      await enable(db);
      // A ledger with months of ordinary calls, and thousands of refusals left by a caller that
      // retried on a spent budget.
      const earlier = later(-70 * 86_400_000);
      await owner`insert into model_calls (profile,purpose,router,requested_models,state,
          reserved_micros,cost_micros,cost_source,actor_kind,reserved_at,finished_at)
        select 'triage','job:fixture','auto',array['vendor/model'],'settled',1,1,'reported',
          'system',${earlier}::timestamptz,${earlier}::timestamptz from generate_series(1,3000)`;
      await owner`insert into model_calls (profile,purpose,router,requested_models,state,
          reserved_micros,actor_kind,reserved_at,finished_at,error_class)
        select 'triage','job:fixture','auto',array['vendor/model'],'refused',1,'system',
          ${NOW}::timestamptz,${NOW}::timestamptz,'budget_exceeded' from generate_series(1,3000)`;
      await owner`analyze model_calls`;
      const scans = async (name: string) =>
        (
          await owner<{ scans: number }[]>`select idx_scan::int as scans
            from pg_stat_user_indexes where indexrelname=${name}`
        )[0]?.scans;
      expect([await scans('model_calls_held'), await scans('model_calls_spend')]).toEqual([0, 0]);
      // A new session, so its counters are reported when it ends.
      const clients = clientsOn(db, 1);
      try {
        const [client] = clients;
        if (!client) throw new Error('Expected a client');
        await reserved(client, 1);
      } finally {
        await endClients(clients);
      }
      const deadline = Date.now() + 15_000;
      for (;;) {
        const seen = [await scans('model_calls_held'), await scans('model_calls_spend')];
        if (seen.every((count) => (count ?? 0) > 0)) break;
        if (Date.now() > deadline)
          throw new Error('The reservation did not read both partial indexes: ' + seen.join(','));
        await new Promise((resolve) => setTimeout(resolve, 100));
      }
    }));

  it('holds a profile for every hold class and for no other error', () =>
    withRuntimeTestDb(async (db, owner) => {
      await enable(db);
      // One settled call per hold class, each on its own profile, and one ordinary error.
      const classes = [...MODEL_HOLD_ERRORS, 'invalid_output'];
      for (const [index, error] of classes.entries())
        await owner`insert into model_calls (profile,purpose,router,requested_models,state,
            reserved_micros,cost_micros,cost_source,actor_kind,reserved_at,finished_at,error_class)
          values (${MODEL_PROFILES[index] ?? 'triage'},'job:fixture','auto',array['vendor/model'],
            'settled',1,1,'reported','system',${NOW},${NOW},${error})`;
      const status = modelsStatusGet.output.parse(
        await invokeWith(modelsCapabilities, ctxFor(db, read), 'models.status_get', {})
      );
      expect(status.held).toEqual(MODEL_PROFILES.slice(0, MODEL_HOLD_ERRORS.length));
    }));

  it('lowers an abandoned call to the cost of an answer that arrives after the reaper', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      const id = await reserved(db, 1000);
      const after = later(MODEL_RESERVATION_TTL_MS + 1);
      expect(await reapModelCalls(db, after)).toBe(1);
      // A late answer without a cost changes nothing: the bound stays.
      expect(await settleModelCall(db, id, usage({ costMicros: null }), after)).toBe(false);
      expect(await failModelCall(db, id, 'timeout', after)).toBe(false);
      expect(await releaseModelCall(db, id, 'key_missing', after)).toBe(false);
      expect((await calls(db))[0]).toMatchObject({ cost_micros: 1000, error_class: 'abandoned' });
      expect(await settleModelCall(db, id, usage({ costMicros: 321 }), after)).toBe(true);
      expect(await calls(db)).toEqual([
        {
          state: 'settled',
          reserved_micros: 1000,
          cost_micros: 321,
          cost_source: 'reported',
          error_class: null,
        },
      ]);
      // An outcome is recorded once.
      expect(await settleModelCall(db, id, usage({ costMicros: 1 }), after)).toBe(false);
      expect(await failModelCall(db, id, 'timeout', after)).toBe(false);
      expect(await releaseModelCall(db, id, 'key_missing', after)).toBe(false);
      expect((await calls(db))[0]?.cost_micros).toBe(321);
    }));

  it('takes a late answer above the bound only as the anomaly that holds the profile', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      const id = await reserved(db, 1000);
      const after = later(MODEL_RESERVATION_TTL_MS + 1);
      expect(await reapModelCalls(db, after)).toBe(1);
      // Without the anomaly the higher cost is not written and the bound stays.
      expect(await settleModelCall(db, id, usage({ costMicros: 1001 }), after)).toBe(false);
      expect((await calls(db))[0]).toMatchObject({ cost_micros: 1000, error_class: 'abandoned' });
      expect(
        await settleModelCall(db, id, usage({ costMicros: 1001 }), after, 'cost_over_bound')
      ).toBe(true);
      expect((await calls(db))[0]).toMatchObject({
        state: 'settled',
        cost_micros: 1001,
        cost_source: 'reported',
        error_class: 'cost_over_bound',
      });
      expect(await reserveModelCall(db, reservation(1, after))).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'profile_held' },
      });
    }));

  it('records a late off-list model anomaly without a reported cost and holds the profile', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      const id = await reserved(db, 1000);
      const after = later(MODEL_RESERVATION_TTL_MS + 1);
      expect(await reapModelCalls(db, after)).toBe(1);
      // A late answer without a cost that names an off-list model still records the anomaly at
      // the existing bound so the profile is held and cannot keep calling the off-list model.
      expect(
        await settleModelCall(
          db,
          id,
          usage({ modelUsed: 'vendor/other', costMicros: null }),
          after,
          'unexpected_model'
        )
      ).toBe(true);
      expect((await calls(db))[0]).toEqual({
        state: 'settled',
        reserved_micros: 1000,
        cost_micros: 1000,
        cost_source: 'bound',
        error_class: 'unexpected_model',
      });
      // Once recorded, no further update succeeds and the profile is held.
      expect(await settleModelCall(db, id, usage({ costMicros: 100 }), after)).toBe(false);
      expect(await reserveModelCall(db, reservation(1, after))).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'profile_held' },
      });
    }));

  it('retries a failed outcome write once and still returns the answer', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 5000);
      // A database handle whose next statements fail, as during a short outage.
      const state = { failures: 0 };
      const flaky = new Proxy(db, {
        apply(target, self, args: unknown[]) {
          if (state.failures > 0) {
            state.failures -= 1;
            throw new Error('connection lost');
          }
          const statement: unknown = Reflect.apply(target as never, self, args);
          return statement;
        },
      });
      const outage = (failures: number, over: Partial<ModelUsage> = {}) => {
        const inner = scripted([result({ costMicros: 120, ...over })]).provider;
        // The database starts failing once the answer is back.
        const provider: ModelProvider = {
          ...inner,
          prepare<T>(input: ModelRequest<T>, profile: ModelProfileSettings) {
            const prepared = inner.prepare(input, profile);
            if (!prepared.ok) return prepared;
            const { call } = prepared;
            const send = async (signal?: AbortSignal) => {
              const outcome = await call.send(signal);
              state.failures = failures;
              return outcome;
            };
            return { ok: true as const, call: { ...call, send } };
          },
        };
        return runModelCall({ db: flaky, provider, request, actor: SYSTEM, now: () => NOW });
      };
      // One failed write: the second attempt records the reported cost.
      expect(await outage(1)).toMatchObject({ ok: true, result: { costMicros: 120 } });
      expect(state.failures).toBe(0);
      // The anomaly of an off-list model survives the retry.
      expect((await outage(1, { modelUsed: 'vendor/other' })).ok).toBe(true);
      expect((await calls(db)).map((row) => [row.state, row.cost_micros, row.error_class])).toEqual(
        [
          ['settled', 120, null],
          ['settled', 120, 'unexpected_model'],
        ]
      );
      await db`
        update model_settings
        set hold_releases = jsonb_build_object(
          'triage', to_char(clock_timestamp() at time zone 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"')
        )`;
      // Two failed writes: the caller still gets the answer it paid for, and the reservation
      // stays open at its bound until the reaper settles it there.
      expect(await outage(2)).toMatchObject({ ok: true, result: { costMicros: 120 } });
      expect(state.failures).toBe(0);
      expect((await calls(db)).at(-1)).toMatchObject({ state: 'reserved', cost_micros: null });
      expect(await reapModelCalls(db, later(MODEL_RESERVATION_TTL_MS + 1))).toBe(1);
      expect((await calls(db)).at(-1)).toMatchObject({
        state: 'settled',
        cost_micros: 1000,
        cost_source: 'bound',
        error_class: 'abandoned',
      });
    }));

  it('serializes reservations racing for the last of the budget on two connections', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 1000);
      const clients = clientsOn(db, 2);
      try {
        for (let round = 0; round < 3; round += 1) {
          const now = later(round * 86_400_000);
          let attempts: Promise<Awaited<ReturnType<typeof reserveModelCall>>>[] = [];
          await db.begin(async (tx) => {
            // Hold the spend lock, start both, and release them together once both wait on it.
            await tx`select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0))`;
            attempts = clients.map((client) => reserveModelCall(client, reservation(600, now)));
            const deadline = Date.now() + 10_000;
            for (;;) {
              const [row] = await db<{ waiting: number }[]>`select count(*)::int as waiting
                from pg_locks where locktype='advisory' and not granted
                  and database=(select oid from pg_database where datname=current_database())`;
              if ((row?.waiting ?? 0) >= 2) break;
              if (Date.now() > deadline)
                throw new Error('The reservations did not wait for the spend lock');
              await new Promise((resolve) => setTimeout(resolve, 20));
            }
          });
          const settled = await Promise.all(attempts);
          expect(settled.filter((attempt) => attempt.ok)).toHaveLength(1);
          expect(settled.filter((attempt) => !attempt.ok)).toEqual([
            { ok: false, refusal: { kind: 'budget_exceeded', window: 'day' } },
          ]);
        }
        expect(
          await db`select state,count(*)::int as n from model_calls group by state order by state`
        ).toEqual([
          { state: 'refused', n: 3 },
          { state: 'reserved', n: 3 },
        ]);
      } finally {
        await endClients(clients);
      }
    }));

  it('refuses new work after a cap is lowered below what is already spent', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 5000);
      const open = await reserved(db, 700);
      const done = await reserved(db, 900);
      expect(await settleModelCall(db, done, usage({ costMicros: 800 }), NOW)).toBe(true);
      await db`update model_settings set monthly_cap_micros=500,daily_cap_micros=500`;
      expect(await reserveModelCall(db, reservation(1))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'month' },
      });
      // Work already in flight still records what it cost.
      expect(await settleModelCall(db, open, usage({ costMicros: 650 }), NOW)).toBe(true);
      const summary = modelsUsageSummary.output.parse(
        await invokeWith(modelsCapabilities, ctxFor(db, read), 'models.usage_summary', {})
      );
      expect(summary.month).toMatchObject({
        spent_micros: 1450,
        cap_micros: 500,
        remaining_micros: 0,
      });
    }));

  it('refuses while the provider reports usage at or over the monthly cap', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1_000_000, 1_000_000);
      const status = (usageMonthMicros: number) =>
        recordModelKeyCheck(db, NOW, {
          ok: true,
          limitMicros: 2_000_000,
          limitReset: 'monthly',
          usageMonthMicros,
          usageDayMicros: 0,
        });
      await status(999_999);
      await reserved(db, 1);
      await status(1_000_000);
      expect(await reserveModelCall(db, reservation(1))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'provider' },
      });
      // A failed check keeps the last reading.
      await recordModelKeyCheck(db, later(60_000), { ok: false, error: 'unreachable' });
      expect((await reserveModelCall(db, reservation(1))).ok).toBe(false);
      await status(10);
      await reserved(db, 1);
    }));

  it('refuses while the provider reports usage at or over the daily cap', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1_000_000, 50_000);
      const status = (usageDayMicros: number) =>
        recordModelKeyCheck(db, NOW, {
          ok: true,
          limitMicros: null,
          limitReset: null,
          usageMonthMicros: 60_000,
          usageDayMicros,
        });
      await status(49_999);
      await reserved(db, 1);
      await status(50_000);
      expect(await reserveModelCall(db, reservation(1))).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'provider' },
      });
      const state = modelsStatusGet.output.parse(
        await invokeWith(modelsCapabilities, ctxFor(db, read), 'models.status_get', {})
      );
      expect(state.provider_over_cap).toBe(true);
      await status(0);
      await reserved(db, 1);
    }));
});

describe('a model call through the ledger', () => {
  it('settles a result at its reported cost and frees the rest of the bound', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 1000);
      const { provider, state } = scripted([result({ costMicros: 120 })]);
      const outcome = await run(db, provider);
      expect(outcome).toMatchObject({ ok: true, result: { costMicros: 120 } });
      expect(state).toEqual({ sent: 1, prepared: 1 });
      expect(await db`select * from model_calls`).toMatchObject([
        {
          state: 'settled',
          reserved_micros: 1000,
          cost_micros: 120,
          cost_source: 'reported',
          model_used: triage.models[0],
          tokens_in: 100,
          tokens_out: 20,
          tokens_cached: 0,
          provider_request_id: 'gen-fixture',
          error_class: null,
          finished_at: expect.any(Date) as unknown,
        },
      ]);
      // 880 of the day is free again.
      await reserved(db, 880);
      expect((await reserveModelCall(db, reservation(1))).ok).toBe(false);
    }));

  it('settles a result without a reported cost at the reserved bound and marks it', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      const { provider } = scripted([result({ costMicros: null })]);
      expect((await run(db, provider)).ok).toBe(true);
      expect(await calls(db)).toEqual([
        {
          state: 'settled',
          reserved_micros: 1000,
          cost_micros: 1000,
          cost_source: 'bound',
          error_class: null,
        },
      ]);
    }));

  it('fails a call the provider refused before processing and counts nothing for it', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1000, 1000);
      const refusal = {
        kind: 'provider_error',
        class: 'rate_limited',
        status: 429,
        retryAfterMs: 3000,
      } as const;
      const { provider } = scripted([
        { ok: false, refusal, charge: { sent: true, charge: 'none' } },
      ]);
      expect(await run(db, provider)).toEqual({
        ok: false,
        refusal,
        charge: { sent: true, charge: 'none' },
      });
      expect(await calls(db)).toEqual([
        {
          state: 'failed',
          reserved_micros: 1000,
          cost_micros: null,
          cost_source: null,
          error_class: 'rate_limited',
        },
      ]);
      await reserved(db, 1000);
    }));

  it('keeps counting the bound when a sent request ends without an answer', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 5000);
      const unknown = (kind: 'timeout' | 'disconnected' | 'malformed'): ModelOutcome => ({
        ok: false,
        refusal: { kind: 'provider_error', class: kind, status: null, retryAfterMs: null },
        charge: { sent: true, charge: 'unknown' },
      });
      const { provider } = scripted([
        unknown('timeout'),
        unknown('disconnected'),
        unknown('malformed'),
        new Error('unexpected provider failure'),
      ]);
      for (let index = 0; index < 3; index += 1) expect((await run(db, provider)).ok).toBe(false);
      // A provider that throws is treated like a lost answer.
      expect(await run(db, provider)).toEqual(unknown('malformed'));
      expect(await calls(db)).toEqual(
        ['timeout', 'disconnected', 'malformed', 'malformed'].map((error_class) => ({
          state: 'settled',
          reserved_micros: 1000,
          cost_micros: 1000,
          cost_source: 'bound',
          error_class,
        }))
      );
      await reserved(db, 1000);
      expect((await reserveModelCall(db, reservation(1))).ok).toBe(false);
    }));

  it('records the reported cost of an answer that could not be used', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      const { provider } = scripted([
        {
          ok: false,
          refusal: { kind: 'invalid_output', reason: 'schema' },
          charge: { sent: true, charge: 'reported', usage: usage({ costMicros: 77 }) },
        },
      ]);
      expect((await run(db, provider)).ok).toBe(false);
      expect(await calls(db)).toEqual([
        {
          state: 'settled',
          reserved_micros: 1000,
          cost_micros: 77,
          cost_source: 'reported',
          error_class: 'invalid_output',
        },
      ]);
    }));

  it('releases a reservation whose request never left', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 1000, 1000);
      const { provider } = scripted([
        { ok: false, refusal: { kind: 'key_missing' }, charge: { sent: false } },
      ]);
      expect(await run(db, provider)).toEqual({
        ok: false,
        refusal: { kind: 'key_missing' },
        charge: { sent: false },
      });
      expect(await calls(db)).toEqual([
        {
          state: 'released',
          reserved_micros: 1000,
          cost_micros: null,
          cost_source: null,
          error_class: 'key_missing',
        },
      ]);
      await reserved(db, 1000);
    }));

  it('records a call refused by its own cap or by the budget without sending it', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 1500);
      const capped = scripted([result()], triage.call_cap_micros + 1);
      expect(await run(db, capped.provider)).toEqual({
        ok: false,
        refusal: {
          kind: 'per_call_cap',
          boundMicros: triage.call_cap_micros + 1,
          capMicros: triage.call_cap_micros,
        },
        charge: { sent: false },
      });
      const { provider, state } = scripted([result(), result()]);
      expect((await run(db, provider)).ok).toBe(true);
      expect(await run(db, provider)).toMatchObject({ ok: true });
      await db`update model_settings set daily_cap_micros=200`;
      expect(await run(db, provider)).toEqual({
        ok: false,
        refusal: { kind: 'budget_exceeded', window: 'day' },
        charge: { sent: false },
      });
      expect(state.sent).toBe(2);
      expect(capped.state.sent).toBe(0);
      expect((await calls(db)).map((row) => [row.state, row.error_class])).toEqual([
        ['refused', 'per_call_cap'],
        ['settled', null],
        ['settled', null],
        ['refused', 'budget_exceeded'],
      ]);
    }));

  it('holds a profile after a model outside its list or a cost over the bound', () =>
    withRuntimeTestDb(async (db, owner) => {
      await enable(db);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const save = async (now: Date, change: Record<string, unknown>) => {
        const current = modelsSettingsGet.output.parse(
          await invokeWith(modelsCapabilities, ctxFor(db, read), 'models.settings_get', {})
        );
        return invokeWith(modelsCapabilities, ctxFor(db, admin, now), 'models.settings_set', {
          revision: current.revision,
          ...change,
        });
      };
      // An answer that could not be used still names the model that served it.
      const unusable = (over: Partial<ModelUsage>): ModelOutcome => ({
        ok: false,
        refusal: { kind: 'invalid_output', reason: 'schema' },
        charge: { sent: true, charge: 'reported', usage: usage(over) },
      });
      const failedPartWay = (over: Partial<ModelUsage>): ModelOutcome => ({
        ok: false,
        refusal: {
          kind: 'provider_error',
          class: 'generation_error',
          status: 200,
          retryAfterMs: null,
        },
        charge: { sent: true, charge: 'reported', usage: usage(over) },
      });
      const cases = [
        [result({ modelUsed: 'vendor/other' }), 'unexpected_model'],
        [result({ modelUsed: null }), 'unexpected_model'],
        [result({ costMicros: 1001 }), 'cost_over_bound'],
        [result({ costMicros: 1001, modelUsed: 'vendor/other' }), 'cost_over_bound'],
        [unusable({ modelUsed: 'vendor/other' }), 'unexpected_model'],
        [failedPartWay({ modelUsed: 'vendor/other' }), 'unexpected_model'],
        [unusable({ costMicros: 1001 }), 'cost_over_bound'],
      ] as const;
      for (const [index, [first, expected]] of cases.entries()) {
        const at = later(index * 60_000);
        const { provider, state } = scripted([first, result()]);
        // The outcome is still returned and its real cost recorded.
        expect(await run(db, provider, at)).toEqual(first);
        expect((await calls(db)).at(-1)).toMatchObject({ state: 'settled', error_class: expected });
        expect(await run(db, provider, at)).toEqual({
          ok: false,
          refusal: { kind: 'disabled', reason: 'profile_held' },
          charge: { sent: false },
        });
        expect(state.sent).toBe(1);
        // Other profiles keep working.
        const search = scripted([result()]);
        expect((await run(db, search.provider, at, { profile: 'search' })).ok).toBe(true);
        const status = modelsStatusGet.output.parse(
          await invokeWith(modelsCapabilities, ctxFor(db, read, at), 'models.status_get', {})
        );
        expect(status.held).toEqual(['triage']);
        // Saving a cap, or releasing another profile, leaves the hold in place.
        await save(later(1000, at), { daily_cap_micros: 10_000_000 });
        await save(later(1500, at), { release_holds: ['search'] });
        expect((await reserveModelCall(db, reservation(1, later(2000, at)))).ok).toBe(false);
        // Only naming the profile releases it.
        await save(later(3000, at), { release_holds: ['triage'] });
        expect((await run(db, provider, later(4000, at))).ok).toBe(true);
      }
      // An unusable answer from a listed model, or one that names no model, holds nothing.
      const quiet = scripted([unusable({}), unusable({ modelUsed: null }), result()]);
      const end = later(cases.length * 60_000);
      for (let index = 0; index < 3; index += 1) await run(db, quiet.provider, end);
      expect(quiet.state.sent).toBe(3);
      // Each release is audited with the profile it names.
      const releases = (await auditRows(db))
        .filter((row) => row.capability === 'models.settings_set' && row.outcome === 'ok')
        .map((row) => (row.args as { input: { release_holds?: string[] } }).input.release_holds);
      expect(releases.filter((names) => names?.includes('triage'))).toHaveLength(cases.length);
      for (const invalid of [{ release_holds: [] }, { release_holds: ['other'] }])
        await expectCode(save(end, invalid), 'invalid_input');
    }));
});

describe('model operations', () => {
  it('registers seven operations with read access except the account-only admin writes', () => {
    const names = modelsCapabilities.map((entry) => entry.name);
    expect(names).toEqual([
      'models.settings_get',
      'models.settings_set',
      'models.key_set',
      'models.key_clear',
      'models.usage_summary',
      'models.usage_list',
      'models.status_get',
    ]);
    for (const entry of modelsCapabilities) {
      expect(registry, entry.name).toContain(entry);
      const change =
        entry.name === 'models.settings_set' ||
        entry.name === 'models.key_set' ||
        entry.name === 'models.key_clear';
      expect([entry.scope, entry.write, entry.accountOnly === true], entry.name).toEqual(
        change ? ['admin', true, true] : ['read', false, false]
      );
      expect(exposedOverMcp(entry), entry.name).toBe(!change);
      // No operation exposes raw credentials, bearer headers or host file paths in its schemas.
      const inputContract = JSON.stringify(
        z.toJSONSchema(entry.input, { io: 'input' })
      ).toLowerCase();
      const outputContract = JSON.stringify(
        z.toJSONSchema(entry.output, { unrepresentable: 'any' })
      ).toLowerCase();
      for (const word of ['label', 'bearer', 'authorization', 'key_file']) {
        expect(inputContract, entry.name).not.toContain(word);
        expect(outputContract, entry.name).not.toContain(word);
      }
      expect(outputContract, entry.name).not.toContain('api_key');
    }
  });

  it('reads the settings with read access and validates strict input', () =>
    withRuntimeTestDb(async (db) => {
      const call = (name: string, input: unknown, actor: Actor = read) =>
        invokeWith(modelsCapabilities, ctxFor(db, actor), name, input);
      expect(await call('models.settings_get', {})).toEqual({
        revision: 1,
        enabled: false,
        monthly_cap_micros: 100_000_000,
        daily_cap_micros: 10_000_000,
        profiles: DEFAULT_MODEL_PROFILES,
        overridden: [],
        changed_by: null,
        changed_at: null,
      });
      for (const entry of modelsCapabilities.filter((c) => !c.write)) {
        await expectCode(call(entry.name, {}, tokenActor(randomUUID(), ['run'])), 'forbidden');
        await expectCode(call(entry.name, { extra: 1 }), 'invalid_input');
        expect(
          await call(entry.name, {}, tokenActor(randomUUID(), ['triage', 'read']))
        ).toBeTruthy();
      }
    }));

  it('lets only a signed-in administrator change the settings, with the caps stated to enable', () =>
    withRuntimeTestDb(async (db, owner) => {
      const adminId = await insertAccount(owner);
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
      const member: Actor = {
        kind: 'account',
        id: await insertAccount(owner, { role: 'member' }),
        scopes: ['read', 'triage', 'run'],
      };
      const set = (input: unknown, actor: Actor = admin, now: Date = NOW) =>
        invokeWith(modelsCapabilities, ctxFor(db, actor, now), 'models.settings_set', input);
      const caps = { monthly_cap_micros: 20_000_000, daily_cap_micros: 2_000_000 };
      await expectCode(set({ revision: 1, ...caps }, member), 'forbidden');
      await expectCode(
        set({ revision: 1, ...caps }, tokenActor(randomUUID(), ['admin'])),
        'forbidden'
      );
      await expectCode(set({ revision: 1, ...caps }, SYSTEM), 'forbidden');
      for (const invalid of [
        {},
        { revision: 1 },
        { ...caps },
        { revision: 1, enabled: true },
        { revision: 1, enabled: true, monthly_cap_micros: 5 },
        { revision: 1, enabled: true, monthly_cap_micros: 5, daily_cap_micros: 0 },
        { revision: 1, enabled: true, monthly_cap_micros: 0, daily_cap_micros: 0 },
        // One hundred dollars a month is the ceiling.
        { revision: 1, monthly_cap_micros: 100_000_001 },
        { revision: 1, enabled: true, monthly_cap_micros: 100_000_001, daily_cap_micros: 1 },
        { revision: 1, release_holds: [] },
        { revision: 1, release_holds: ['triage', 'triage'] },
        { revision: 1, daily_cap_micros: -1 },
        { revision: 1, daily_cap_micros: 100_000_001 },
        { revision: 1, monthly_cap_micros: 5, daily_cap_micros: 6 },
        { revision: 1, profiles: { triage: { router: 'auto' } } },
        { revision: 1, profiles: { other: DEFAULT_MODEL_PROFILES.triage } },
        { revision: 1, ...caps, key: 'value' },
      ])
        await expectCode(set(invalid), 'invalid_input');
      expect(await db`select revision,enabled from model_settings`).toEqual([
        { revision: 1, enabled: false },
      ]);
      const pinned = { ...DEFAULT_MODEL_PROFILES.triage, router: 'pinned' as const };
      const saved = modelsSettingsGet.output.parse(
        await set({ revision: 1, enabled: true, ...caps, profiles: { triage: pinned } })
      );
      expect(saved).toMatchObject({
        revision: 2,
        enabled: true,
        ...caps,
        overridden: ['triage'],
        changed_by: adminId,
        changed_at: NOW,
      });
      expect(saved.profiles.triage).toEqual(pinned);
      expect(saved.profiles.search).toEqual(DEFAULT_MODEL_PROFILES.search);
      await expectCode(set({ revision: 1, enabled: false }), 'conflict');
      // Lowering a cap and switching off need no restated caps. An empty override restores defaults.
      const off = modelsSettingsGet.output.parse(
        await set(
          { revision: 2, enabled: false, daily_cap_micros: 1, profiles: {} },
          admin,
          later(5)
        )
      );
      expect(off).toMatchObject({
        revision: 3,
        enabled: false,
        daily_cap_micros: 1,
        overridden: [],
      });
      expect(off.profiles).toEqual(DEFAULT_MODEL_PROFILES);
      const audit = (await auditRows(db)).filter((row) => row.capability === 'models.settings_set');
      expect(audit.filter((row) => row.outcome === 'ok')).toMatchObject([
        { actor_kind: 'account', actor_id: adminId, args: { input: { revision: 1, ...caps } } },
        { actor_kind: 'account', actor_id: adminId, args: { input: { revision: 2 } } },
      ]);
      expect(audit.filter((row) => row.outcome === 'denied')).toHaveLength(3);
      // The ceiling itself is accepted, for the month and for the day.
      expect(
        await set({ revision: 3, monthly_cap_micros: 100_000_000, daily_cap_micros: 100_000_000 })
      ).toMatchObject({ revision: 4, monthly_cap_micros: 100_000_000 });
      // A suspended or demoted administrator cannot use an older session.
      await owner`update accounts set disabled_at=now() where id=${adminId}`;
      await expectCode(set({ revision: 3, enabled: false }), 'forbidden');
      await owner`update accounts set disabled_at=null,role='member' where id=${adminId}`;
      await expectCode(set({ revision: 3, enabled: false }), 'forbidden');
    }));

  it('summarizes spend by window and profile and pages the ledger newest first', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 10_000, 4000);
      const call = (name: string, input: unknown = {}, now: Date = NOW) =>
        invokeWith(modelsCapabilities, ctxFor(db, read, now), name, input);
      const empty = modelsUsageSummary.output.parse(await call('models.usage_summary'));
      expect(empty).toMatchObject({
        as_of: NOW,
        enabled: true,
        day: {
          since: new Date('2026-12-05T00:00:00.000Z'),
          spent_micros: 0,
          remaining_micros: 4000,
        },
        month: {
          since: new Date('2026-12-01T00:00:00.000Z'),
          spent_micros: 0,
          cap_micros: 10_000,
          remaining_micros: 10_000,
        },
        by_profile: [],
        held: [],
      });
      expect(await call('models.usage_list')).toEqual({ items: [], next_cursor: null });
      const yesterday = later(-86_400_000);
      const settledYesterday = await reserved(db, 900, yesterday);
      await settleModelCall(db, settledYesterday, usage({ costMicros: 500 }), yesterday);
      const first = await reserved(db, 1000, later(-3000));
      await settleModelCall(db, first, usage({ costMicros: 200 }), later(-2000));
      await reserved(db, 700, later(-1000), 'search');
      const failed = await reserved(db, 300, NOW, 'search');
      await failModelCall(db, failed, 'unavailable', NOW);
      expect((await reserveModelCall(db, reservation(5000, later(1)))).ok).toBe(false);
      const summary = modelsUsageSummary.output.parse(await call('models.usage_summary'));
      expect(summary.day).toMatchObject({
        spent_micros: 900,
        open_micros: 700,
        remaining_micros: 3100,
      });
      expect(summary.month).toMatchObject({
        spent_micros: 1400,
        open_micros: 700,
        remaining_micros: 8600,
      });
      expect(summary.by_profile).toEqual([
        {
          profile: 'triage',
          calls: 3,
          settled: 2,
          open: 0,
          failed: 0,
          refused: 1,
          spent_micros: 700,
          tokens_in: 200,
          tokens_out: 40,
        },
        {
          profile: 'search',
          calls: 2,
          settled: 0,
          open: 1,
          failed: 1,
          refused: 0,
          spent_micros: 700,
          tokens_in: 0,
          tokens_out: 0,
        },
      ]);
      const page = modelsUsageList.output.parse(await call('models.usage_list', { limit: 2 }));
      expect(page.items.map((item) => [item.state, item.reserved_micros])).toEqual([
        ['refused', 5000],
        ['failed', 300],
      ]);
      const rest = modelsUsageList.output.parse(
        await call('models.usage_list', { limit: 200, cursor: page.next_cursor })
      );
      expect(rest.items.map((item) => item.reserved_micros)).toEqual([700, 1000, 900]);
      expect(rest.next_cursor).toBeNull();
      expect(rest.items[1]).toMatchObject({
        profile: 'triage',
        purpose: 'job:fixture',
        router: 'auto',
        requested_models: triage.models,
        model_used: triage.models[0],
        cost_micros: 200,
        cost_source: 'reported',
        tokens_in: 100,
        provider_request_id: 'gen-fixture',
        actor_kind: 'system',
      });
      const filtered = modelsUsageList.output.parse(
        await call('models.usage_list', { state: 'settled', profile: 'triage' })
      );
      expect(filtered.items).toHaveLength(2);
      for (const bad of [{ state: 'other' }, { profile: 'other' }, { limit: 0 }])
        await expectCode(call('models.usage_list', bad), 'invalid_input');
      for (const cursor of adversarialCursors()) {
        const outcome = await call('models.usage_list', { cursor }).then(
          () => 'page',
          (error: unknown) => (error as { code?: string }).code
        );
        expect(['page', 'invalid_input'], cursor).toContain(outcome);
      }
    }));

  it('sums a month of tokens past the range of one database integer', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db);
      for (let index = 0; index < 3; index += 1) {
        const id = await reserved(db, 10);
        const large = usage({ tokensIn: 2_000_000_000, tokensOut: 1_500_000_000, costMicros: 1 });
        expect(await settleModelCall(db, id, large, NOW)).toBe(true);
      }
      const summary = modelsUsageSummary.output.parse(
        await invokeWith(modelsCapabilities, ctxFor(db, read), 'models.usage_summary', {})
      );
      expect(summary.by_profile).toMatchObject([
        { profile: 'triage', tokens_in: 6_000_000_000, tokens_out: 4_500_000_000 },
      ]);
    }));

  it('reports whether the worker can read the key as a boolean and the last key check', () =>
    withRuntimeTestDb(async (db) => {
      const status = async (now: Date = NOW) =>
        modelsStatusGet.output.parse(
          await invokeWith(modelsCapabilities, ctxFor(db, read, now), 'models.status_get', {})
        );
      expect(await status()).toEqual({
        as_of: NOW,
        enabled: false,
        key_present: false,
        key_source: 'none',
        key_masked: null,
        key_updated_at: null,
        ui_key_available: false,
        key_seen_at: null,
        key_check: null,
        key_checked_at: null,
        key_limit_micros: null,
        key_limit_reset: null,
        key_usage_month_micros: null,
        key_usage_day_micros: null,
        provider_over_cap: false,
        held: [],
      });
      const version = async () =>
        (await db<{ version: string }[]>`select xmin::text as version from model_settings`)[0]
          ?.version;
      // The first reading is recorded even when it is "no key", so the status has a time.
      expect(await recordModelKeyPresence(db, later(-1000), false)).toMatchObject({
        key_present: false,
        key_seen_at: later(-1000),
      });
      expect((await recordModelKeyPresence(db, NOW, true)).key_present).toBe(true);
      expect(await status()).toMatchObject({ key_present: true, key_seen_at: NOW });
      // An unchanged reading writes nothing: the time is when the reading last changed.
      const written = await version();
      for (const minute of [1, 2, 3])
        expect(await recordModelKeyPresence(db, later(minute * 60_000), true)).toMatchObject({
          key_present: true,
          key_seen_at: NOW,
        });
      expect(await version()).toBe(written);
      const gone = later(3_600_000);
      expect(await status(gone)).toMatchObject({ key_present: true, key_seen_at: NOW });
      await recordModelKeyPresence(db, gone, false);
      expect(await status(gone)).toMatchObject({ key_present: false, key_seen_at: gone });
      expect(await version()).not.toBe(written);
      await recordModelKeyCheck(db, NOW, {
        ok: true,
        limitMicros: 100_000_000,
        limitReset: 'monthly',
        usageMonthMicros: 100_000_000,
        usageDayMicros: 250_000,
      });
      expect(await status()).toMatchObject({
        key_check: 'ok',
        key_checked_at: NOW,
        key_limit_micros: 100_000_000,
        key_limit_reset: 'monthly',
        key_usage_month_micros: 100_000_000,
        key_usage_day_micros: 250_000,
        provider_over_cap: true,
      });
      await recordModelKeyCheck(db, later(1000), { ok: false, error: 'unauthorized' });
      await recordModelKeyCheck(db, later(2000), { ok: false, error: 'unauthorized' });
      expect(await status()).toMatchObject({
        key_check: 'unauthorized',
        key_checked_at: later(2000),
        key_usage_month_micros: 100_000_000,
      });
      // The worker leaves one audit entry per change of outcome, with no key material.
      const audit = (await auditRows(db)).filter((row) => row.capability === 'models.key_check');
      expect(audit).toEqual([
        {
          actor_kind: 'system',
          actor_id: null,
          capability: 'models.key_check',
          args: { check: 'ok', over_cap: true, limited: true },
          outcome: 'ok',
          error_code: null,
        },
        {
          actor_kind: 'system',
          actor_id: null,
          capability: 'models.key_check',
          args: { check: 'unauthorized', over_cap: true, limited: true },
          outcome: 'error',
          error_code: null,
        },
      ]);
    }));

  it('runModelCallTracked unifies ledger callId and reserved status across success and refusals', () =>
    withRuntimeTestDb(async (db) => {
      const trackedRequest: ModelRequest = {
        profile: 'triage',
        purpose: 'audit:tracked',
        messages: [{ role: 'user', content: ['check'] }],
        maxOutputTokens: 100,
      };

      // Switched off: no row written, reserved=false, callId=null.
      const off = await runModelCallTracked({
        db,
        provider: scripted([result()], 500).provider,
        request: trackedRequest,
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(off.outcome.ok).toBe(false);
      expect(off.reserved).toBe(false);
      expect(off.callId).toBeNull();

      // Budget exceeded: refusal row recorded with non-null callId, reserved=false.
      await enable(db, 1000, 1000);
      const over = await runModelCallTracked({
        db,
        provider: scripted([result()], 5000).provider,
        request: trackedRequest,
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(over.outcome.ok).toBe(false);
      expect(over.reserved).toBe(false);
      expect(over.callId).not.toBeNull();
      expect(over.boundMicros).toBe(5000);

      // Reserved & settled: reserved=true, callId matches settled row.
      const ok = await runModelCallTracked({
        db,
        provider: scripted([result()], 500).provider,
        request: trackedRequest,
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(ok.outcome.ok).toBe(true);
      expect(ok.reserved).toBe(true);
      expect(ok.callId).not.toBeNull();
      expect(ok.boundMicros).toBe(500);

      const rows = await db<{ id: string; state: string; error_class: string | null }[]>`
        select id, state, error_class from model_calls order by reserved_at, id`;
      expect(rows.find((row) => row.id === over.callId)).toMatchObject({
        state: 'refused',
        error_class: 'budget_exceeded',
      });
      expect(rows.find((row) => row.id === ok.callId)).toMatchObject({
        state: 'settled',
        error_class: null,
      });
    }));

  it('encrypts, rotates, resolves and clears UI OpenRouter keys with strict admin gating and audit redaction', () =>
    withRuntimeTestDb(async (db) => {
      // Never exposed over MCP.
      expect(exposedOverMcp(modelsKeySet)).toBe(false);
      expect(exposedOverMcp(modelsKeyClear)).toBe(false);
      expect(modelsKeySet.mcp).toBe(false);
      expect(modelsKeyClear.mcp).toBe(false);
      expect(modelsKeySet.accountOnly).toBe(true);
      expect(modelsKeyClear.accountOnly).toBe(true);

      const adminId = await insertAccount(db, {
        email: 'models-admin@example.test',
        role: 'admin',
      });
      const disabledAdminId = await insertAccount(db, {
        email: 'models-disabled-admin@example.test',
        role: 'admin',
        disabled: true,
      });
      const memberId = await insertAccount(db, {
        email: 'models-member@example.test',
        role: 'member',
      });
      const adminAccount: Actor = {
        kind: 'account',
        id: adminId,
        scopes: ['read', 'triage', 'run', 'respond', 'investigate', 'admin'],
      };
      const disabledAdminAccount: Actor = {
        kind: 'account',
        id: disabledAdminId,
        scopes: ['read', 'triage', 'run', 'respond', 'investigate', 'admin'],
      };
      const memberAccount: Actor = {
        kind: 'account',
        id: memberId,
        scopes: ['read', 'triage', 'run', 'investigate'],
      };
      const adminToken = tokenActor(adminId, ['read', 'admin']);

      const firstKey = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');
      const rotatedKey = ['sk', 'or', 'v1', 'fedcba9876543210'.repeat(4)].join('-');
      const mountedKey = ['sk', 'or', 'v1', 'aaaaaaaaaaaaaaaa'.repeat(4)].join('-');

      const dir = await mkdtemp(join(tmpdir(), 'panoptes-models-key-cap-'));
      try {
        const encKeyFile = join(dir, 'master.key');
        const secretFile = join(dir, 'openrouter.key');
        await writeFile(encKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });

        const envWithEnc = { [MODEL_KEY_ENCRYPTION_KEY_ENV]: encKeyFile };
        const ctxWith = (actor: Actor, env: Record<string, string | undefined>, now = NOW) => ({
          ...ctxFor(db, actor, now),
          env,
        });

        // Non-admin, disabled admin, and admin API token are refused.
        await expectCode(
          invokeWith(modelsCapabilities, ctxWith(memberAccount, envWithEnc), 'models.key_set', {
            api_key: firstKey,
          }),
          'forbidden'
        );
        await expectCode(
          invokeWith(
            modelsCapabilities,
            ctxWith(disabledAdminAccount, envWithEnc),
            'models.key_set',
            { api_key: firstKey }
          ),
          'forbidden'
        );
        await expectCode(
          invokeWith(modelsCapabilities, ctxWith(adminToken, envWithEnc), 'models.key_set', {
            api_key: firstKey,
          }),
          'forbidden'
        );
        await expectCode(
          invokeWith(modelsCapabilities, ctxWith(adminToken, envWithEnc), 'models.key_clear', {}),
          'forbidden'
        );

        // Without encryption key file configured, models.key_set refuses cleanly with conflict.
        await expectCode(
          invokeWith(modelsCapabilities, ctxWith(adminAccount, {}), 'models.key_set', {
            api_key: firstKey,
          }),
          'conflict'
        );
        expect(
          modelsStatusGet.output.parse(
            await invokeWith(modelsCapabilities, ctxWith(read, {}), 'models.status_get', {})
          )
        ).toMatchObject({ ui_key_available: false, key_source: 'none', key_present: false });

        // Save key via UI capability.
        const saved = modelsKeySet.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithEnc),
            'models.key_set',
            {
              api_key: firstKey,
            }
          )
        );
        expect(saved).toEqual({
          provider: 'openrouter',
          key_source: 'ui_encrypted',
          key_present: true,
          key_masked: 'sk-or-v1-...cdef',
          key_fingerprint: fingerprintOpenRouterKey(firstKey),
          key_updated_at: NOW,
        });
        expect(JSON.stringify(saved)).not.toContain(firstKey);

        // Database holds only encrypted bytes, never plaintext.
        const [stored] = await db<
          {
            iv: Buffer;
            ciphertext: Buffer;
            auth_tag: Buffer;
            key_masked: string;
            key_fingerprint: string;
          }[]
        >`select iv, ciphertext, auth_tag, key_masked, key_fingerprint from model_provider_secrets`;
        expect(stored?.iv.byteLength).toBe(12);
        expect(stored?.auth_tag.byteLength).toBe(16);
        expect(stored?.ciphertext.toString('utf8')).not.toContain(firstKey);
        expect(stored?.key_masked).toBe('sk-or-v1-...cdef');

        // Status immediately reflects UI encrypted key metadata.
        expect(
          modelsStatusGet.output.parse(
            await invokeWith(modelsCapabilities, ctxWith(read, envWithEnc), 'models.status_get', {})
          )
        ).toMatchObject({
          key_present: true,
          key_source: 'ui_encrypted',
          key_masked: 'sk-or-v1-...cdef',
          key_updated_at: NOW,
          ui_key_available: true,
        });

        // Unified resolver decrypts the stored UI key.
        expect(await resolveOpenRouterKey(db, { encryptionKeyFilePath: encKeyFile })).toBe(
          firstKey
        );

        // Mounted secret file takes precedence over UI encrypted key when both exist.
        await writeFile(secretFile, mountedKey + '\n', { mode: 0o600 });
        expect(
          await resolveOpenRouterKey(db, {
            keyFilePath: secretFile,
            encryptionKeyFilePath: encKeyFile,
          })
        ).toBe(mountedKey);

        // Rotate key with fresh IV.
        const rotatedAt = later(5000);
        const rotated = modelsKeySet.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithEnc, rotatedAt),
            'models.key_set',
            { api_key: rotatedKey }
          )
        );
        expect(rotated.key_masked).toBe('sk-or-v1-...3210');
        expect(rotated.key_updated_at).toEqual(rotatedAt);
        const [afterRotate] = await db<{ iv: Buffer }[]>`select iv from model_provider_secrets`;
        expect(afterRotate?.iv.equals(stored!.iv)).toBe(false);
        expect(await resolveOpenRouterKey(db, { encryptionKeyFilePath: encKeyFile })).toBe(
          rotatedKey
        );

        // Audit redaction: every audit_log row stores '[redacted]' and never plaintext keys.
        const sampleAnthropic = ['sk', 'ant', 'api03', 'A1B2C3D4E5F6G7H8I9J0K1L2M3N4'].join('-');
        const sampleOpenAi = ['sk', 'proj', 'Z9Y8X7W6V5U4T3S2R1Q0P9O8N7M6'].join('-');
        const sampleGemini = 'AIza' + 'SyD1234567890abcdefghijklmnopqrstuvwx';
        const sampleSlack =
          'https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnop1234';
        expect(
          redact({
            api_key: firstKey,
            provider_key: rotatedKey,
            openrouter_key: mountedKey,
            note: `leaked ${firstKey} ${sampleAnthropic} ${sampleOpenAi} ${sampleGemini} ${sampleSlack}`,
          })
        ).toEqual({
          api_key: '[redacted]',
          provider_key: '[redacted]',
          openrouter_key: '[redacted]',
          note: 'leaked [redacted] [redacted] [redacted] [redacted] [redacted]',
        });
        const audit = await auditRows(db);
        const keyAudit = audit.filter((row) => row.capability === 'models.key_set');
        expect(keyAudit.length).toBeGreaterThanOrEqual(4);
        for (const row of keyAudit) {
          expect(row.args).toEqual({ input: { api_key: '[redacted]' } });
        }
        const serializedAudit = JSON.stringify(audit);
        expect(serializedAudit).not.toContain(firstKey);
        expect(serializedAudit).not.toContain(rotatedKey);
        expect(serializedAudit).not.toContain(mountedKey);

        // Clear key without secret file sets key_present = false.
        const cleared = modelsKeyClear.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithEnc, later(10_000)),
            'models.key_clear',
            {}
          )
        );
        expect(cleared).toEqual({
          provider: 'openrouter',
          cleared: true,
          key_source: 'none',
          key_present: false,
        });
        expect(await resolveOpenRouterKey(db, { encryptionKeyFilePath: encKeyFile })).toBeNull();
        expect(
          modelsStatusGet.output.parse(
            await invokeWith(modelsCapabilities, ctxWith(read, envWithEnc), 'models.status_get', {})
          )
        ).toMatchObject({
          key_present: false,
          key_source: 'none',
          key_masked: null,
          key_updated_at: null,
          ui_key_available: true,
        });

        // Clear key while secret file is mounted preserves key_present = true and secret_file source.
        const envWithFile = {
          PANOPTES_OPENROUTER_KEY_FILE: secretFile,
          [MODEL_KEY_ENCRYPTION_KEY_ENV]: encKeyFile,
        };
        const clearedWithFile = modelsKeyClear.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithFile, later(12_000)),
            'models.key_clear',
            {}
          )
        );
        expect(clearedWithFile).toEqual({
          provider: 'openrouter',
          cleared: false,
          key_source: 'secret_file',
          key_present: true,
        });

        // Split-brain check: worker sets file_key_present = true while API has NO secret file env.
        // models.status_get, models.key_set and models.key_clear must all reflect secret_file,
        // and clearing when no effective key remains must also clear stale usage/limit counters.
        await recordModelKeyPresence(db, later(13_000), true, true);
        expect(
          modelsStatusGet.output.parse(
            await invokeWith(modelsCapabilities, ctxWith(read, envWithEnc), 'models.status_get', {})
          )
        ).toMatchObject({
          key_present: true,
          key_source: 'secret_file',
        });
        const setWithWorkerFile = modelsKeySet.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithEnc, later(14_000)),
            'models.key_set',
            { api_key: firstKey }
          )
        );
        expect(setWithWorkerFile).toMatchObject({
          key_present: true,
          key_source: 'secret_file',
        });
        const clearedWithWorkerFile = modelsKeyClear.output.parse(
          await invokeWith(
            modelsCapabilities,
            ctxWith(adminAccount, envWithEnc, later(15_000)),
            'models.key_clear',
            {}
          )
        );
        expect(clearedWithWorkerFile).toEqual({
          provider: 'openrouter',
          cleared: true,
          key_source: 'secret_file',
          key_present: true,
        });
        // Now worker reports file key removed and stale provider usage was stored earlier.
        await recordModelKeyPresence(db, later(16_000), false, false);
        await recordModelKeyCheck(db, later(17_000), {
          ok: true,
          limitMicros: 50_000_000,
          limitReset: 'monthly',
          usageMonthMicros: 100_000_000,
          usageDayMicros: 10_000_000,
        });
        await invokeWith(
          modelsCapabilities,
          ctxWith(adminAccount, envWithEnc, later(18_000)),
          'models.key_set',
          { api_key: firstKey }
        );
        await invokeWith(
          modelsCapabilities,
          ctxWith(adminAccount, envWithEnc, later(19_000)),
          'models.key_clear',
          {}
        );
        expect(
          modelsStatusGet.output.parse(
            await invokeWith(modelsCapabilities, ctxWith(read, envWithEnc), 'models.status_get', {})
          )
        ).toMatchObject({
          key_present: false,
          key_source: 'none',
          key_limit_micros: null,
          key_limit_reset: null,
          key_usage_month_micros: null,
          key_usage_day_micros: null,
          provider_over_cap: false,
        });
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }));

  it('uses DB clock_timestamp for hold releases and settlements even when process clocks skew', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 10_000_000, 10_000_000);
      const admin = {
        kind: 'account' as const,
        id: await insertAccount(db),
        scopes: ['admin' as const],
      };
      const { provider: firstBad } = scripted([result({ modelUsed: 'vendor/other' })]);
      // API clock is 5 minutes ahead of worker clock.
      const workerClock = later(0);
      const apiClock = later(300_000);
      expect((await run(db, firstBad, workerClock)).ok).toBe(true);
      await invokeWith(modelsCapabilities, ctxFor(db, admin, apiClock), 'models.settings_set', {
        revision: 1,
        release_holds: ['triage'],
      });
      // Subsequent anomaly from a lagging worker clock must still hold the profile because
      // settlement stamps finished_at from DB clock_timestamp(), not workerClock.
      const { provider: secondBad } = scripted([result({ modelUsed: 'vendor/other' })]);
      expect((await run(db, secondBad, workerClock)).ok).toBe(true);
      expect(await reserveModelCall(db, reservation(10, apiClock))).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'profile_held' },
      });
    }));

  it('enforces zdr_enforced centrally, accepts dated snapshot model IDs, exempts $0 Ollama from cloud caps, and protects non-openrouter active_provider', () =>
    withRuntimeTestDb(async (db) => {
      await enable(db, 5000, 5000);
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };

      // 1. Dated vendor snapshot model ID does NOT hold the profile.
      const snapshotModel = `${triage.models[0]!}-20260101`;
      const snap = scripted([result({ modelUsed: snapshotModel }), result()]);
      expect((await run(db, snap.provider)).ok).toBe(true);
      expect((await calls(db)).at(-1)).toMatchObject({ state: 'settled', error_class: null });
      expect((await run(db, snap.provider)).ok).toBe(true);

      // 2. zdr_enforced = false blocks readModelAvailability, reserveModelCall, and runModelCallTracked.
      const iv = Buffer.alloc(12, 1);
      const ct = Buffer.alloc(32, 2);
      const tag = Buffer.alloc(16, 3);
      await db`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, zdr_enforced)
        values ('openrouter', 1, ${iv}, ${ct}, ${tag}, 'sk-or-v1-...1234', ${'a'.repeat(64)}, false)`;
      const zdrBlocked = scripted([result()]);
      expect(await run(db, zdrBlocked.provider)).toEqual({
        ok: false,
        refusal: { kind: 'disabled', reason: 'zdr_not_enforced' },
        charge: { sent: false },
      });
      expect(zdrBlocked.state.sent).toBe(0);
      await db`update model_provider_secrets set zdr_enforced = true where provider = 'openrouter'`;

      // 3. $0 local Ollama calls bypass cloud spend/provider caps in reserveModelCall.
      await db`
        update model_settings
        set active_provider = 'ollama', daily_cap_micros = 0, monthly_cap_micros = 0,
            key_usage_month_micros = 100_000_000, key_usage_day_micros = 10_000_000`;
      const ollamaRes = await reserveModelCall(db, {
        ...reservation(0),
        provider: 'ollama',
        requestedModels: ['ollama/llama3.2'],
      });
      expect(ollamaRes.ok).toBe(true);

      // 4. Legacy models.key_set / models.key_clear do NOT overwrite active_provider != 'openrouter' status.
      const dir = await mkdtemp(join(tmpdir(), 'panoptes-legacy-key-guard-'));
      try {
        const encKeyFile = join(dir, 'master.key');
        await writeFile(encKeyFile, randomBytes(32).toString('hex') + '\n', { mode: 0o600 });
        const env = { [MODEL_KEY_ENCRYPTION_KEY_ENV]: encKeyFile };
        await db`update model_settings set active_provider = 'anthropic', key_present = false`;
        const legacyKey = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');
        await invokeWith(modelsCapabilities, { ...ctxFor(db, admin), env }, 'models.key_set', {
          api_key: legacyKey,
        });
        const [afterSet] = await db<{ active_provider: string; key_present: boolean }[]>`
          select active_provider, key_present from model_settings`;
        expect(afterSet).toEqual({ active_provider: 'anthropic', key_present: false });
        await db`update model_settings set key_present = true`;
        await invokeWith(modelsCapabilities, { ...ctxFor(db, admin), env }, 'models.key_clear', {});
        const [afterClear] = await db<{ active_provider: string; key_present: boolean }[]>`
          select active_provider, key_present from model_settings`;
        expect(afterClear).toEqual({ active_provider: 'anthropic', key_present: true });
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }));
});
