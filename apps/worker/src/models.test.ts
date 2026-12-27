import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { invoke, modelsStatusGet, reserveModelCall, runModelCall } from '@panoptes/capabilities';
import {
  DEFAULT_MODEL_PROFILES,
  MODEL_KEY_CHECK_INTERVAL_MS,
  MODEL_RESERVATION_TTL_MS,
} from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import {
  MODEL_KEY_ENCRYPTION_KEY_ENV,
  openRouterProvider,
  sealModelProviderSecret,
} from '@panoptes/models';
import {
  doubleReplies,
  startOpenRouterDouble,
  type OpenRouterDouble,
} from '@panoptes/models/testing';
import { afterEach, beforeEach, expect, it } from 'vitest';
import { investigatorCycleWith } from './investigator.js';
import { modelsCycleWith } from './models.js';
import { operations } from './operations.js';

const SYSTEM = { kind: 'system' } as const;

const NOW = new Date('2026-12-05T12:00:00.000Z');
const later = (ms: number) => new Date(NOW.getTime() + ms);
// Assembled from parts. It has the documented shape and belongs to no account.
const FAKE_KEY = ['sk', 'or', 'v1', 'fedcba9876543210'.repeat(4)].join('-');

let folder: string;
let keyFile: string;
let double: OpenRouterDouble;

beforeEach(async () => {
  folder = await mkdtemp(join(tmpdir(), 'models-cycle-'));
  keyFile = join(folder, 'openrouter.key');
  double = await startOpenRouterDouble();
});
afterEach(async () => {
  await double.close();
  await rm(folder, { recursive: true, force: true });
});

const env = () => ({
  PANOPTES_OPENROUTER_KEY_FILE: keyFile,
  PANOPTES_OPENROUTER_BASE_URL: double.url,
});
const status = (db: Sql) =>
  db`select enabled,key_present,key_seen_at,key_check,key_checked_at,key_limit_micros,
    key_limit_reset,key_usage_month_micros,key_usage_day_micros from model_settings`;
/** Changes with every write to the single settings row. */
const rowVersion = async (db: Sql) =>
  (await db<{ version: string }[]>`select xmin::text as version from model_settings`)[0]?.version;
const reserve = (db: Sql, now: Date) =>
  reserveModelCall(db, {
    profile: 'triage',
    purpose: 'job:fixture',
    router: 'auto',
    requestedModels: DEFAULT_MODEL_PROFILES.triage.models,
    boundMicros: 500,
    actor: { kind: 'system' },
    now,
  });

it('runs as a worker cycle', () => {
  expect(Object.keys(operations)).toContain('models');
});

it('stays silent while model use is off or no key file is present', () =>
  withRuntimeTestDb(async (db) => {
    // Off, no key file: the worker reports that it cannot read a key and calls nobody.
    await modelsCycleWith(db, NOW, env());
    expect(await status(db)).toMatchObject([
      { enabled: false, key_present: false, key_seen_at: NOW, key_check: null },
    ]);
    // Off, key file present: still no call.
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    await modelsCycleWith(db, later(60_000), env());
    expect(await status(db)).toMatchObject([
      { key_present: true, key_seen_at: later(60_000), key_check: null, key_checked_at: null },
    ]);
    // On, key file gone: no call either.
    await rm(keyFile);
    await db`update model_settings set enabled=true`;
    await modelsCycleWith(db, later(120_000), env());
    expect(await status(db)).toMatchObject([
      { enabled: true, key_present: false, key_check: null },
    ]);
    // On, with a setting that names no file at all. The reading did not change, so its time and
    // the settings row stay as they were.
    const written = await rowVersion(db);
    await modelsCycleWith(db, later(180_000), { PANOPTES_OPENROUTER_BASE_URL: double.url });
    expect(await status(db)).toMatchObject([{ key_present: false, key_seen_at: later(120_000) }]);
    expect(await rowVersion(db)).toBe(written);
    expect(double.calls).toEqual([]);
  }));

it('checks the key every fifteen minutes and stops work at the provider figure', () =>
  withRuntimeTestDb(async (db) => {
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    await db`update model_settings set enabled=true,monthly_cap_micros=20000000,
      daily_cap_micros=2000000`;
    double.key = { ...double.key, limit: 100, usage_monthly: 12.5, usage_daily: 0.25 };
    await modelsCycleWith(db, NOW, env());
    expect(double.calls).toMatchObject([{ method: 'GET', path: '/api/v1/key', authorized: true }]);
    expect(await status(db)).toEqual([
      {
        enabled: true,
        key_present: true,
        key_seen_at: NOW,
        key_check: 'ok',
        key_checked_at: NOW,
        key_limit_micros: 100_000_000,
        key_limit_reset: 'monthly',
        key_usage_month_micros: 12_500_000,
        key_usage_day_micros: 250_000,
      },
    ]);
    expect((await reserve(db, NOW)).ok).toBe(true);
    // The next passes inside the interval ask nobody and write nothing: the key reading is the
    // same, so the settings row keeps its version.
    const written = await rowVersion(db);
    await modelsCycleWith(db, later(60_000), env());
    await modelsCycleWith(db, later(MODEL_KEY_CHECK_INTERVAL_MS - 1), env());
    expect(double.calls).toHaveLength(1);
    expect(await status(db)).toMatchObject([{ key_seen_at: NOW, key_checked_at: NOW }]);
    expect(await rowVersion(db)).toBe(written);
    // The provider now reports the whole monthly cap as used: no further call is reserved.
    double.key = { ...double.key, usage_monthly: 20 };
    const next = later(MODEL_KEY_CHECK_INTERVAL_MS);
    await modelsCycleWith(db, next, env());
    expect(double.calls).toHaveLength(2);
    expect(await status(db)).toMatchObject([
      { key_checked_at: next, key_usage_month_micros: 20_000_000 },
    ]);
    expect(await reserve(db, next)).toEqual({
      ok: false,
      refusal: { kind: 'budget_exceeded', window: 'provider' },
    });
    // A refused key is recorded and keeps the last usage reading.
    double.enqueueKey({ kind: 'status', status: 401 });
    const third = later(2 * MODEL_KEY_CHECK_INTERVAL_MS);
    await modelsCycleWith(db, third, env());
    expect(await status(db)).toMatchObject([
      { key_check: 'unauthorized', key_checked_at: third, key_usage_month_micros: 20_000_000 },
    ]);
    const audit = await db`select capability,outcome,args from audit_log
      where capability='models.key_check' order by id`;
    expect(audit).toEqual([
      {
        capability: 'models.key_check',
        outcome: 'ok',
        args: { check: 'ok', over_cap: false, limited: true },
      },
      {
        capability: 'models.key_check',
        outcome: 'ok',
        args: { check: 'ok', over_cap: true, limited: true },
      },
      {
        capability: 'models.key_check',
        outcome: 'error',
        args: { check: 'unauthorized', over_cap: true, limited: true },
      },
    ]);
    expect(JSON.stringify(await db`select * from audit_log`)).not.toContain(FAKE_KEY);
  }));

it('settles reservations left behind at their bound, whether model use is on or off', () =>
  withRuntimeTestDb(async (db) => {
    await db`update model_settings set enabled=true`;
    expect((await reserve(db, NOW)).ok).toBe(true);
    expect((await reserve(db, later(1000))).ok).toBe(true);
    await db`update model_settings set enabled=false`;
    await modelsCycleWith(db, later(MODEL_RESERVATION_TTL_MS + 1), env());
    // The request may have been billed, so the abandoned call keeps counting at its bound.
    expect(
      await db`select state,cost_micros,cost_source,error_class from model_calls
        order by reserved_at`
    ).toEqual([
      { state: 'settled', cost_micros: 500, cost_source: 'bound', error_class: 'abandoned' },
      { state: 'reserved', cost_micros: null, cost_source: null, error_class: null },
    ]);
    expect(double.calls).toEqual([]);
  }));

it('records every ending of a real client call in the ledger', () =>
  withRuntimeTestDb(async (db) => {
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    await db`update model_settings set enabled=true`;
    const provider = openRouterProvider({ env: env() });
    const request = {
      profile: 'triage' as const,
      purpose: 'job:fixture',
      messages: [{ role: 'user' as const, content: ['Say ok.'] }],
      maxOutputTokens: 200,
      timeoutMs: 300,
    };
    const prepared = provider.prepare(request, DEFAULT_MODEL_PROFILES.triage);
    const bound = prepared.ok ? prepared.call.boundMicros : -1;
    const run = () => runModelCall({ db, provider, request, actor: SYSTEM, now: () => NOW });
    double.enqueue(
      { kind: 'success', usage: { cost: 0.000232 } },
      { kind: 'success', usage: 'none' },
      { kind: 'disconnect' },
      { kind: 'hang' },
      { kind: 'status', status: 503 },
      doubleReplies.rateLimited(2),
      doubleReplies.keyLimit(403),
      { kind: 'success', content: '' }
    );
    const kinds = [];
    for (let index = 0; index < 8; index += 1) {
      const outcome = await run();
      kinds.push(outcome.ok ? 'ok' : outcome.refusal.kind);
    }
    await rm(keyFile);
    kinds.push((await run()).ok ? 'ok' : 'refused');
    expect(kinds).toEqual([
      'ok',
      'ok',
      'provider_error',
      'provider_error',
      'provider_error',
      'provider_error',
      'provider_error',
      'invalid_output',
      'refused',
    ]);
    expect(double.calls).toHaveLength(8);
    expect(
      await db`select state,cost_micros,cost_source,error_class,reserved_micros=${bound} as bounded,
        model_used is not null as served from model_calls order by xmin::text::bigint`
    ).toEqual(
      [
        { state: 'settled', cost_micros: 232, cost_source: 'reported', error_class: null },
        { state: 'settled', cost_micros: bound, cost_source: 'bound', error_class: null },
        { state: 'settled', cost_micros: bound, cost_source: 'bound', error_class: 'disconnected' },
        { state: 'settled', cost_micros: bound, cost_source: 'bound', error_class: 'timeout' },
        { state: 'settled', cost_micros: bound, cost_source: 'bound', error_class: 'unavailable' },
        { state: 'failed', cost_micros: null, cost_source: null, error_class: 'rate_limited' },
        { state: 'failed', cost_micros: null, cost_source: null, error_class: 'limit_reached' },
        {
          state: 'settled',
          cost_micros: 232,
          cost_source: 'reported',
          error_class: 'invalid_output',
        },
        { state: 'released', cost_micros: null, cost_source: null, error_class: 'key_missing' },
      ].map((entry, index) => ({ ...entry, bounded: true, served: [0, 1, 7].includes(index) }))
    );
    // Nothing the provider said is kept, and no ledger row or outcome holds the key.
    expect(JSON.stringify(await db`select * from model_calls`)).not.toContain(FAKE_KEY);
  }));

it('resolves UI-encrypted keys from model_provider_secrets when no mounted secret file exists', () =>
  withRuntimeTestDb(async (db) => {
    const masterKey = randomBytes(32);
    const encFile = join(folder, 'master.key');
    await writeFile(encFile, masterKey.toString('hex') + '\n', { mode: 0o600 });
    const sealed = sealModelProviderSecret('openrouter', FAKE_KEY, masterKey);
    await db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, updated_at)
      values
        ('openrouter', ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
         ${sealed.authTag}, ${sealed.keyMasked}, ${sealed.keyFingerprint}, ${NOW})`;
    await db`update model_settings set enabled=true`;
    double.key = { ...double.key, limit: 50, usage_monthly: 2.5, usage_daily: 0.5 };

    await modelsCycleWith(db, NOW, {
      PANOPTES_OPENROUTER_BASE_URL: double.url,
      [MODEL_KEY_ENCRYPTION_KEY_ENV]: encFile,
    });

    expect(double.calls).toHaveLength(1);
    expect(double.calls[0]).toMatchObject({ method: 'GET', path: '/api/v1/key', authorized: true });
    expect(
      await db`select key_present,key_check,key_limit_micros,key_usage_month_micros from model_settings`
    ).toEqual([
      {
        key_present: true,
        key_check: 'ok',
        key_limit_micros: 50_000_000,
        key_usage_month_micros: 2_500_000,
      },
    ]);
  }));

it('forwards AbortSignal to provider.keyStatus and avoids recording a false timeout on shutdown', () =>
  withRuntimeTestDb(async (db) => {
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    await db`update model_settings set enabled=true`;
    double.enqueueKey({ kind: 'hang' });
    const stop = new AbortController();
    setTimeout(() => stop.abort(), 50);
    await modelsCycleWith(db, NOW, env(), stop.signal);
    expect(await status(db)).toMatchObject([
      { enabled: true, key_present: true, key_check: null, key_checked_at: null },
    ]);
  }));

it('synchronizes model_settings.file_key_present between worker and API across file-key transitions', () =>
  withRuntimeTestDb(async (db) => {
    const masterKey = randomBytes(32);
    const encFile = join(folder, 'master.key');
    await writeFile(encFile, masterKey.toString('hex') + '\n', { mode: 0o600 });
    const sealed = sealModelProviderSecret('openrouter', FAKE_KEY, masterKey);
    await db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, updated_at)
      values
        ('openrouter', ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
         ${sealed.authTag}, ${sealed.keyMasked}, ${sealed.keyFingerprint}, ${NOW})`;
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });

    const workerEnv = {
      PANOPTES_OPENROUTER_KEY_FILE: keyFile,
      PANOPTES_OPENROUTER_BASE_URL: double.url,
      [MODEL_KEY_ENCRYPTION_KEY_ENV]: encFile,
    };
    const apiEnv = { [MODEL_KEY_ENCRYPTION_KEY_ENV]: encFile };
    const readApiStatus = async (at: Date) =>
      modelsStatusGet.output.parse(
        await invoke(
          { db, actor: { kind: 'system' }, now: () => at, env: apiEnv },
          'models.status_get',
          {}
        )
      );

    // Worker sees mounted file alongside stored UI key; API (without file env) reports secret_file.
    await modelsCycleWith(db, NOW, workerEnv);
    expect(await db`select key_present, file_key_present, key_seen_at from model_settings`).toEqual(
      [{ key_present: true, file_key_present: true, key_seen_at: NOW }]
    );
    expect(await readApiStatus(NOW)).toMatchObject({
      key_present: true,
      key_source: 'secret_file',
      key_masked: sealed.keyMasked,
    });

    // Mounted file removed while UI key remains: worker clears file_key_present so API reports ui_encrypted.
    await rm(keyFile);
    await modelsCycleWith(db, later(60_000), workerEnv);
    expect(await db`select key_present, file_key_present, key_seen_at from model_settings`).toEqual(
      [{ key_present: true, file_key_present: false, key_seen_at: later(60_000) }]
    );
    expect(await readApiStatus(later(60_000))).toMatchObject({
      key_present: true,
      key_source: 'ui_encrypted',
      key_masked: sealed.keyMasked,
    });

    // Unchanged reading writes nothing to model_settings.
    const written = await rowVersion(db);
    await modelsCycleWith(db, later(120_000), workerEnv);
    expect(await rowVersion(db)).toBe(written);

    // Mounted file restored: worker sets file_key_present=true and API switches back to secret_file.
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    await modelsCycleWith(db, later(180_000), workerEnv);
    expect(await db`select key_present, file_key_present, key_seen_at from model_settings`).toEqual(
      [{ key_present: true, file_key_present: true, key_seen_at: later(180_000) }]
    );
    expect(await readApiStatus(later(180_000))).toMatchObject({
      key_present: true,
      key_source: 'secret_file',
    });
  }));

it('routes modelsCycleWith and investigatorCycleWith through active Anthropic and Ollama providers', () =>
  withRuntimeTestDb(async (db) => {
    const masterKey = randomBytes(32);
    const encFile = join(folder, 'multi-master.key');
    await writeFile(encFile, masterKey.toString('hex') + '\n', { mode: 0o600 });

    const anthropicKey = ['sk', 'ant', 'api03', 'W1X2Y3Z4A5B6C7D8E9F0G1H2I3J4'].join('-');
    const sealed = sealModelProviderSecret('anthropic', anthropicKey, masterKey);
    await db`
      insert into model_provider_secrets
        (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint,
         zdr_enforced, default_model, updated_at)
      values
        ('anthropic', ${sealed.keyVersion}, ${sealed.iv}, ${sealed.ciphertext},
         ${sealed.authTag}, ${sealed.keyMasked}, ${sealed.keyFingerprint},
         true, 'anthropic/claude-sonnet-5.5', ${NOW})`;
    await db`update model_settings set enabled = true, active_provider = 'anthropic'`;

    let seenUrl = '';
    const anthropicFetcher: typeof fetch = (input) => {
      seenUrl =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      return Promise.resolve(Response.json({ data: [{ id: 'claude-sonnet-5.5' }] }));
    };

    await modelsCycleWith(
      db,
      NOW,
      { [MODEL_KEY_ENCRYPTION_KEY_ENV]: encFile },
      undefined,
      anthropicFetcher
    );
    expect(seenUrl).toBe('https://api.anthropic.com/v1/models?limit=1');
    const [afterCheck] = await db<
      { key_check: string | null; provider_status: Record<string, unknown> }[]
    >`
      select key_check, provider_status from model_settings`;
    expect(afterCheck?.key_check).toBe('ok');
    expect(afterCheck?.provider_status).toMatchObject({
      anthropic: { check: 'ok', checked_at: NOW.toISOString() },
    });

    // Switch active provider to Ollama and verify idle investigator cycle resolves Ollama cleanly.
    await db`update model_settings set active_provider = 'ollama'`;
    const invResult = await investigatorCycleWith(
      db,
      NOW,
      { PANOPTES_OLLAMA_BASE_URL: 'http://127.0.0.1:11434' },
      undefined,
      () => Promise.resolve(Response.json({ data: [] }))
    );
    expect(invResult).toEqual({ ran: false, reason: 'idle' });

    // Switch active provider to llama.cpp and verify modelsCycleWith probes /health + /v1/models
    // and investigatorCycleWith resolves llamaCppProvider cleanly.
    await db`update model_settings set active_provider = 'llamacpp', key_checked_at = null`;
    const llamaSeen: string[] = [];
    const llamaFetcher: typeof fetch = (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      llamaSeen.push(url);
      if (url.endsWith('/health')) return Promise.resolve(Response.json({ status: 'ok' }));
      return Promise.resolve(Response.json({ object: 'list', data: [{ id: 'default' }] }));
    };
    await modelsCycleWith(
      db,
      later(MODEL_KEY_CHECK_INTERVAL_MS),
      { PANOPTES_LLAMACPP_BASE_URL: 'http://127.0.0.1:8080' },
      undefined,
      llamaFetcher
    );
    expect(llamaSeen).toEqual(['http://127.0.0.1:8080/health', 'http://127.0.0.1:8080/v1/models']);
    const [afterLlama] = await db<
      { key_check: string | null; provider_status: Record<string, unknown> }[]
    >`
      select key_check, provider_status from model_settings`;
    expect(afterLlama?.key_check).toBe('ok');
    expect(afterLlama?.provider_status).toMatchObject({
      llamacpp: { check: 'ok', checked_at: later(MODEL_KEY_CHECK_INTERVAL_MS).toISOString() },
    });
    const llamaInvResult = await investigatorCycleWith(
      db,
      later(MODEL_KEY_CHECK_INTERVAL_MS),
      { PANOPTES_LLAMACPP_BASE_URL: 'http://127.0.0.1:8080' },
      undefined,
      llamaFetcher
    );
    expect(llamaInvResult).toEqual({ ran: false, reason: 'idle' });

    // Switch active provider to LiteLLM: probes /key/info and refuses unattested investigator runs.
    // gateway.test.ts covers the attested ones.
    const gwKeyFile = join(folder, 'litellm.key');
    await writeFile(gwKeyFile, 'sk-litellm-worker-test-12345678\n', { mode: 0o400 });
    await db`update model_settings set active_provider = 'litellm', key_checked_at = null`;
    const gwSeen: string[] = [];
    const gwFetcher: typeof fetch = (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      gwSeen.push(url);
      return Promise.resolve(
        Response.json({ info: { spend: 2.5, max_budget: 50, budget_duration: '30d' } })
      );
    };
    const gwEnv = {
      PANOPTES_LITELLM_BASE_URL: 'http://127.0.0.1:4000',
      PANOPTES_LITELLM_KEY_FILE: gwKeyFile,
    };
    await modelsCycleWith(db, later(MODEL_KEY_CHECK_INTERVAL_MS * 2), gwEnv, undefined, gwFetcher);
    expect(gwSeen).toEqual(['http://127.0.0.1:4000/key/info']);
    const [afterGw] = await db<
      {
        key_check: string | null;
        key_limit_micros: number | null;
        key_usage_month_micros: number | null;
        provider_status: Record<string, unknown>;
      }[]
    >`select key_check, key_limit_micros, key_usage_month_micros, provider_status from model_settings`;
    expect(afterGw?.key_check).toBe('ok');
    expect(afterGw?.key_limit_micros).toBe(50_000_000);
    expect(afterGw?.key_usage_month_micros).toBe(2_500_000);
    expect(afterGw?.provider_status).toMatchObject({
      litellm: { check: 'ok', checked_at: later(MODEL_KEY_CHECK_INTERVAL_MS * 2).toISOString() },
    });
    const gwBlockedInv = await investigatorCycleWith(
      db,
      later(MODEL_KEY_CHECK_INTERVAL_MS * 2),
      gwEnv,
      undefined,
      gwFetcher
    );
    expect(gwBlockedInv).toEqual({ ran: false, reason: 'zdr_not_enforced' });
  }));
