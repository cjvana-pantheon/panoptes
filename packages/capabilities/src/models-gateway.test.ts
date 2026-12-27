import { randomBytes } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { DEFAULT_MODEL_PROFILES } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV } from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { isProviderZdrEnforced, runModelCallTracked } from './models.js';
import {
  invokeLiteLlmModelsDiscovery,
  loadModelProvider,
  modelsMultiCapabilities,
  resolveModelProviderSecret,
} from './models-multi.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount } from './test-support.js';
import { type LlmMcpAuditScorecard, threatModelCapabilities } from './threat-model.js';

const KEY_A = 'sk-gateway-key-aaaaaaaa';
const KEY_B = 'sk-gateway-key-bbbbbbbb';
const HOME = 'https://gateway.example.com';
const OTHER = 'https://other.example.net';

let dir: string;
let env: Record<string, string>;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes-gateway-caps-'));
  const vault = join(dir, 'vault.key');
  await writeFile(vault, randomBytes(32).toString('hex'), { mode: 0o400 });
  env = {
    [MODEL_KEY_ENCRYPTION_KEY_ENV]: vault,
    PANOPTES_LITELLM_BASE_URL: HOME + '/v1',
    PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com,other.example.net',
  };
});
afterEach(() => rm(dir, { recursive: true, force: true }));

interface Row {
  provider: string;
  key_present: boolean;
  key_source: string;
  key_masked: string | null;
  endpoint_url: { text: string } | null;
  zdr_enforced: boolean;
  bound_endpoint_url: { text: string } | null;
  default_model: string | null;
  metadata: object | null;
  environment: { endpoint_url: { text: string } | null; wire_protocol: string | null } | null;
}

async function adminDesk(db: Sql) {
  const id = await insertAccount(db, { role: 'admin' });
  const actor: Actor = { kind: 'account', id, scopes: ['admin', 'read'] };
  const run = (name: string, input: object = {}, over: object = {}) =>
    invokeWith(
      modelsMultiCapabilities,
      { ...ctxFor(db, actor), env: { ...env, ...over } },
      name,
      input
    );
  const row = async (over: object = {}) =>
    ((await run('models.providers_list', {}, over)) as { providers: Row[] }).providers.find(
      (entry) => entry.provider === 'litellm'
    )!;
  const send = (input: object, over: object = {}) =>
    run('models.provider_key_set', { provider: 'litellm', ...input }, over);
  return {
    actor,
    run,
    row,
    send,
    /** Sends a save as the page does, with the address it shows beside a key or attestation. */
    async save(
      input: { endpoint_url?: string | null; [field: string]: unknown },
      over: object = {}
    ) {
      const named = typeof input.endpoint_url === 'string';
      if (named || (input.api_key === undefined && input.zdr_enforced === undefined)) {
        return send(input, over);
      }
      const shown = await row(over);
      const address = shown.endpoint_url ?? shown.environment?.endpoint_url;
      return send({ ...input, expected_endpoint_url: address?.text }, over);
    },
    storedKey: () => resolveModelProviderSecret(db, 'litellm', { env }),
  };
}

const answer = (
  headers: Record<string, string>,
  usage: object | null = { prompt_tokens: 1_000, completion_tokens: 200 }
) =>
  Response.json(
    {
      id: 'chatcmpl-1',
      model: 'review-standard',
      usage,
      choices: [{ finish_reason: 'stop', message: { content: '{"ok":true}' } }],
    },
    { headers: { 'x-litellm-model-group': 'review-standard', ...headers } }
  );
const request = {
  profile: 'investigation' as const,
  purpose: 'case:gateway',
  messages: [{ role: 'user' as const, content: ['Check the case'] }],
  output: { name: 'check', schema: z.strictObject({ ok: z.boolean() }) },
  maxOutputTokens: 200,
};

describe('gateway settings and the environment', () => {
  it('stores only what an administrator changed, and null goes back to the environment', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      const wire = { PANOPTES_LITELLM_WIRE_PROTOCOL: 'anthropic' };
      await admin.save({ api_key: KEY_A, zdr_enforced: true }, wire);
      expect(await admin.row(wire)).toMatchObject({
        endpoint_url: null,
        metadata: {},
        default_model: null,
        zdr_enforced: true,
        environment: { endpoint_url: { text: HOME }, wire_protocol: 'anthropic' },
      });
      const paths: string[] = [];
      const send = async () => {
        const loaded = await loadModelProvider(
          db,
          'litellm',
          { ...env, ...wire },
          {
            fetch: (input) => {
              paths.push(new URL(input instanceof Request ? input.url : input).pathname);
              return Promise.resolve(answer({}));
            },
          }
        );
        const prepared = loaded.provider.prepare(request, DEFAULT_MODEL_PROFILES.investigation);
        if (prepared.ok) await prepared.call.send();
      };
      await send();
      await admin.save({ metadata: { wire_protocol: 'openai', tags: ['team:a'] } }, wire);
      await send();
      await admin.save({ metadata: { wire_protocol: null } }, wire);
      expect((await admin.row(wire)).metadata).toEqual({ tags: ['team:a'] });
      await send();
      expect(paths).toEqual(['/v1/messages', '/v1/chat/completions', '/v1/messages']);
    }));

  it('reports the model that is sent when no default is set', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      expect((await admin.row()).default_model).toBeNull();
      const fromEnv = { PANOPTES_LITELLM_MODEL: 'claude-opus-5@default' };
      const model = 'litellm/claude-opus-5@default';
      expect(await admin.row(fromEnv)).toMatchObject({
        default_model: model,
        default_model_stored: false,
      });
      await admin.save({ default_model: model }, fromEnv);
      expect(await admin.row(fromEnv)).toMatchObject({
        default_model: model,
        default_model_stored: true,
      });
      await admin.save({ default_model: null }, fromEnv);
      expect(await admin.row({ PANOPTES_LITELLM_MODEL: 'review-standard' })).toMatchObject({
        default_model: 'litellm/review-standard',
        default_model_stored: false,
      });
      await admin.save({ default_model: 'vertex_ai/deepseek-ai/r1' }, fromEnv);
      expect((await admin.row(fromEnv)).default_model).toBe('vertex_ai/deepseek-ai/r1');
    }));

  it('accepts gateway names for the gateway and keeps the strict ids of other providers', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await expectCode(admin.save({ default_model: 'anthropic/*' }), 'invalid_input');
      for (const id of ['claude-opus-5@default', 'vertex_ai/deepseek-ai/r1', 'Anthropic/Claude']) {
        await expectCode(
          admin.run('models.provider_key_set', {
            provider: 'anthropic',
            api_key: 'sk-ant-api03-' + 'a'.repeat(24),
            default_model: id,
          }),
          'invalid_input'
        );
      }
    }));

  it('keeps fields a save leaves out, for every provider', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      const save = (extra: object) =>
        admin.run('models.provider_key_set', {
          provider: 'anthropic',
          api_key: 'sk-ant-api03-' + 'a'.repeat(24),
          ...extra,
        });
      await save({ zdr_enforced: false, default_model: 'anthropic/claude-sonnet-5.5' });
      expect(await save({})).toMatchObject({
        zdr_enforced: false,
        default_model: 'anthropic/claude-sonnet-5.5',
      });
      expect(await save({ default_model: null })).toMatchObject({ default_model: null });
    }));
});

describe('an attestation belongs to one gateway address', () => {
  it('refuses a new address unless the attestation and the stored key come with it', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      for (const incomplete of [
        { endpoint_url: OTHER },
        { endpoint_url: OTHER, zdr_enforced: true },
        { endpoint_url: OTHER, api_key: KEY_B },
        { endpoint_url: HOME + '/another-proxy', zdr_enforced: true },
      ]) {
        await expectCode(admin.save(incomplete), 'invalid_input');
      }
      expect(await admin.row()).toMatchObject({ endpoint_url: null, zdr_enforced: true });
      expect(await admin.storedKey()).toBe(KEY_A);

      await admin.save({ endpoint_url: OTHER, zdr_enforced: true, api_key: KEY_B });
      expect(await admin.row()).toMatchObject({
        endpoint_url: { text: OTHER },
        zdr_enforced: true,
        bound_endpoint_url: { text: OTHER },
      });
      // Going back to the environment is a move too.
      await expectCode(admin.save({ endpoint_url: null }), 'invalid_input');
      // The same address in another spelling is not.
      await admin.save({ endpoint_url: OTHER + '/v1/' });
    }));

  it('stops applying when the environment moves to another gateway', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      const moved = { PANOPTES_LITELLM_BASE_URL: OTHER };
      expect(await isProviderZdrEnforced(db, 'litellm', { env })).toBe(true);
      expect(await isProviderZdrEnforced(db, 'litellm', { env: { ...env, ...moved } })).toBe(false);
      expect(await admin.row(moved)).toMatchObject({
        zdr_enforced: false,
        bound_endpoint_url: { text: HOME },
      });

      await db`update model_settings set enabled = true, active_provider = 'litellm'`;
      let sent = 0;
      const { provider, zdrEnforced } = await loadModelProvider(
        db,
        'litellm',
        { ...env, ...moved },
        {
          fetch: () => {
            sent += 1;
            return Promise.resolve(answer({}));
          },
        }
      );
      expect(zdrEnforced).toBe(false);
      const run = await runModelCallTracked({
        db,
        provider,
        request,
        actor: SYSTEM,
        now: () => NOW,
      });
      expect(run.outcome).toMatchObject({
        ok: false,
        refusal: { kind: 'disabled', reason: 'zdr_not_enforced' },
      });
      expect(sent).toBe(0);
      await expectCode(admin.save({ metadata: { tags: [] } }, moved), 'invalid_input');
    }));

  it('refuses a key or attestation from a page that showed another address', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ zdr_enforced: true });
      const moved = { PANOPTES_LITELLM_BASE_URL: OTHER };
      const stale = { expected_endpoint_url: HOME };
      const wire = { metadata: { wire_protocol: 'anthropic' } };
      await expectCode(admin.send({ ...stale, ...wire, zdr_enforced: true }, moved), 'conflict');
      await expectCode(admin.send({ ...stale, api_key: KEY_A }, moved), 'conflict');
      await expectCode(admin.send({ ...wire, zdr_enforced: true }, moved), 'invalid_input');
      await expectCode(admin.send({ api_key: KEY_A }), 'invalid_input');
      expect(await admin.row(moved)).toMatchObject({
        zdr_enforced: false,
        bound_endpoint_url: { text: HOME },
      });

      // Another administrator moves on and does not attest the new gateway.
      await admin.save({ endpoint_url: OTHER, api_key: KEY_B, zdr_enforced: false });
      await expectCode(
        admin.send({ ...stale, default_model: 'review-standard', zdr_enforced: true }),
        'conflict'
      );
      await expectCode(admin.send({ ...stale, api_key: KEY_A }), 'conflict');
      expect(await admin.row()).toMatchObject({ zdr_enforced: false, default_model: null });
      expect(await admin.storedKey()).toBe(KEY_B);
      await admin.send({ expected_endpoint_url: OTHER + '/v1', zdr_enforced: true });
      expect(await admin.row()).toMatchObject({ zdr_enforced: true });
      await expectCode(
        admin.run('models.provider_key_set', {
          provider: 'anthropic',
          api_key: 'sk-ant-api03-' + 'a'.repeat(24),
          expected_endpoint_url: HOME,
        }),
        'invalid_input'
      );
    }));

  it('sends the stored key only to the address it was saved for', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      const seen: string[] = [];
      const fetcher: typeof fetch = (input, init) => {
        const { host } = new URL(input instanceof Request ? input.url : input);
        seen.push(`${host} ${new Headers(init?.headers).get('authorization')}`);
        return Promise.resolve(Response.json({ info: { spend: 1 }, data: [] }));
      };
      const beforeTheMove = await loadModelProvider(db, 'litellm', env, { fetch: fetcher });
      expect(await beforeTheMove.provider.keyStatus()).toMatchObject({ ok: true });
      expect(seen).toEqual([`gateway.example.com Bearer ${KEY_A}`]);

      const over = { PANOPTES_LITELLM_BASE_URL: OTHER };
      const movedEnv = { ...env, ...over };
      const moved = await loadModelProvider(db, 'litellm', movedEnv, { fetch: fetcher });
      expect(await moved.provider.keyStatus()).toEqual({
        ok: false,
        error: 'key_missing',
        detail: 'saved_key_elsewhere',
      });
      expect(
        await invokeLiteLlmModelsDiscovery(
          { db, actor: admin.actor, now: () => NOW, env: movedEnv, fetch: fetcher },
          {}
        )
      ).toMatchObject({ ok: false, detail: 'saved_key_elsewhere', ask_worker: false });
      expect(await admin.run('models.provider_test', { provider: 'litellm' }, over)).toMatchObject({
        ready: false,
        check: 'key_missing',
        detail: 'saved_key_elsewhere',
      });
      expect(await admin.row(over)).toMatchObject({
        key_present: false,
        key_source: 'none',
        key_masked: expect.any(String) as string,
      });

      // The adapter was built for the old address, and the key saved since is for the new one.
      await admin.save({ endpoint_url: OTHER, api_key: KEY_B, zdr_enforced: true });
      expect(await beforeTheMove.provider.keyStatus()).toMatchObject({
        detail: 'saved_key_elsewhere',
      });
      expect(seen).toHaveLength(1);
    }));

  it('fails the retention guardrail once calls go to a gateway nobody attested', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ zdr_enforced: true });
      const runner: Actor = { ...admin.actor, scopes: ['read', 'run'] };
      const audited = async (over: object = {}) => {
        const run = (name: string) =>
          invokeWith(
            threatModelCapabilities,
            { ...ctxFor(db, runner), env: { ...env, ...over } },
            name,
            {}
          );
        const { scorecard } = (await run('guardrails.llm_mcp_audit')) as {
          scorecard: LlmMcpAuditScorecard;
        };
        const { snapshot } = (await run('threatmodel.generate')) as {
          snapshot: { llm_mcp_audit: { text: string } };
        };
        const stored = JSON.parse(snapshot.llm_mcp_audit.text) as LlmMcpAuditScorecard;
        const [now, then] = [scorecard, stored].map(
          ({ checks }) =>
            checks.find((check) => check.check_id === 'owasp_llm:llm02_zdr_data_privacy')?.status
        );
        return [now, then, scorecard.inventory];
      };
      expect(await audited()).toMatchObject(['pass', 'pass', { zdr_enforced_providers: 1 }]);
      expect(await audited({ PANOPTES_LITELLM_BASE_URL: OTHER })).toMatchObject([
        'fail',
        'fail',
        { zdr_enforced_providers: 0 },
      ]);
    }));

  it('needs an allowlisted host before a key it cannot see goes there', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      const open = {
        PANOPTES_LITELLM_ALLOWED_HOSTS: '',
        PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS: 'true',
      };
      await admin.save({ zdr_enforced: true }, open);
      await expectCode(
        admin.save({ endpoint_url: OTHER, zdr_enforced: true }, open),
        'invalid_input'
      );
      await admin.save({ endpoint_url: OTHER, zdr_enforced: true });
      await admin.save({ endpoint_url: OTHER, zdr_enforced: true, api_key: KEY_A }, open);
    }));
});

describe('gateway keys', () => {
  it('is not ready while a key file may not go to the saved address', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      const keyFile = join(dir, 'gateway.key');
      await writeFile(keyFile, 'sk-mounted-key-0001\n', { mode: 0o400 });
      const over = {
        PANOPTES_LITELLM_ALLOWED_HOSTS: '',
        PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS: 'true',
        PANOPTES_LITELLM_KEY_FILE: keyFile,
      };
      const test = () => admin.run('models.provider_test', { provider: 'litellm' }, over);
      expect(await admin.save({ zdr_enforced: true }, over)).toMatchObject({
        key_present: true,
        key_source: 'secret_file',
      });
      expect(await test()).toMatchObject({ ready: true, check: 'ok', detail: null });

      const elsewhere = { endpoint_url: OTHER, api_key: KEY_B, zdr_enforced: true };
      expect(await admin.save(elsewhere, over)).toMatchObject({
        key_present: false,
        key_source: 'none',
      });
      expect(await test()).toMatchObject({
        ready: false,
        check: 'invalid_setting',
        detail: 'address_not_allowed',
      });
      expect(await admin.row(over)).toMatchObject({ key_present: false, key_source: 'none' });
      const { provider } = await loadModelProvider(db, 'litellm', { ...env, ...over });
      expect(await provider.keyStatus()).toMatchObject({ detail: 'address_not_allowed' });
    }));

  it('removes only the key and keeps the address, attestation and settings', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({
        api_key: KEY_A,
        endpoint_url: OTHER,
        zdr_enforced: true,
        default_model: 'review-standard',
        metadata: { wire_protocol: 'anthropic' },
      });
      const clear = () => admin.run('models.provider_key_clear', { provider: 'litellm' });
      expect(await clear()).toMatchObject({ cleared: true, key_present: false });
      expect(await clear()).toMatchObject({ cleared: false });
      expect(await admin.storedKey()).toBeNull();
      expect(await admin.row()).toMatchObject({
        key_masked: null,
        endpoint_url: { text: OTHER },
        zdr_enforced: true,
        default_model: 'litellm/review-standard',
        metadata: { wire_protocol: 'anthropic' },
      });
    }));

  it('says the key file still applies after the stored key is removed', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      await db`update model_settings
        set provider_status = '{"litellm":{"key_source":"secret_file"}}'::jsonb`;
      expect(await admin.run('models.provider_key_clear', { provider: 'litellm' })).toMatchObject({
        cleared: true,
        key_present: true,
        key_source: 'secret_file',
      });
    }));

  it('keeps a rotation that commits while a settings save waits for the lock', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      const [rotated] = await db<{ key_fingerprint: string }[]>`
        select key_fingerprint from model_provider_secrets where provider = 'litellm'`;
      await admin.save({ api_key: KEY_B });
      await db`update model_provider_secrets set key_fingerprint = ${'c'.repeat(64)}`;

      let settingsSave: Promise<unknown> = Promise.resolve();
      await db.begin(async (tx) => {
        await tx`select * from model_settings for update`;
        settingsSave = admin.save({ metadata: { tags: ['late'] } });
        for (;;) {
          const [waiting] = await db`
            select 1 from pg_stat_activity
            where datname = current_database() and wait_event_type = 'Lock'`;
          if (waiting) break;
          await new Promise((resolve) => setTimeout(resolve, 10));
        }
        await tx`update model_provider_secrets
          set key_fingerprint = ${rotated!.key_fingerprint}, zdr_enforced = false`;
      });
      await settingsSave;
      const [after] = await db`
        select key_fingerprint, zdr_enforced, metadata from model_provider_secrets`;
      expect(after).toEqual({
        key_fingerprint: rotated!.key_fingerprint,
        zdr_enforced: false,
        metadata: { tags: ['late'] },
      });
    }));
});

describe('the ledger and a gateway', () => {
  const attested = async (db: Sql, fetcher: typeof fetch, over: object = {}) => {
    const admin = await adminDesk(db);
    await admin.save({ api_key: KEY_A, zdr_enforced: true, default_model: 'review-standard' });
    const { provider } = await loadModelProvider(
      db,
      'litellm',
      { ...env, ...over },
      {
        fetch: fetcher,
      }
    );
    return () => runModelCallTracked({ db, provider, request, actor: SYSTEM, now: () => NOW });
  };

  it.each([
    ['with token counts', undefined],
    ['with zero token counts', { prompt_tokens: 0, completion_tokens: 0 }],
  ])('reaches the cap when the gateway prices every call at zero, %s', (_name, usage) =>
    withRuntimeTestDb(async (db) => {
      await db`update model_settings set enabled = true, active_provider = 'litellm',
        daily_cap_micros = 30000, monthly_cap_micros = 30000`;
      const run = await attested(db, () =>
        Promise.resolve(answer({ 'x-litellm-response-cost': '0.0' }, usage))
      );
      const outcomes = [];
      for (let i = 0; i < 10; i += 1) outcomes.push((await run()).outcome);
      expect(outcomes[0]?.ok).toBe(true);
      expect(outcomes.at(-1)).toMatchObject({ refusal: { kind: 'budget_exceeded' } });
      const [row] = await db`select cost_source, cost_micros = reserved_micros as at_bound
        from model_calls where state = 'settled' limit 1`;
      expect(row).toEqual({ cost_source: 'bound', at_bound: true });
    })
  );

  it('records a call for a profile that already names eight models', () =>
    withRuntimeTestDb(async (db) => {
      const models = Array.from({ length: 8 }, (_, i) => `anthropic/model-${i}`);
      const profiles = { investigation: { ...DEFAULT_MODEL_PROFILES.investigation, models } };
      await db`update model_settings set enabled = true, active_provider = 'litellm',
        profiles = ${db.json(profiles)}`;
      const run = await attested(db, () =>
        Promise.resolve(answer({ 'x-litellm-response-cost': '0.001' }))
      );
      expect((await run()).outcome.ok).toBe(true);
      const [row] = await db<{ requested_models: string[] }[]>`
        select requested_models from model_calls`;
      expect(row?.requested_models).toEqual(['litellm/review-standard', ...models.slice(0, 7)]);
    }));
});

describe('what the API can not do for a gateway', () => {
  it('says when the worker may read the list that it can not', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A, zdr_enforced: true });
      const discover = (fetcher: typeof fetch, over: object = {}) =>
        invokeLiteLlmModelsDiscovery(
          { db, actor: admin.actor, now: () => NOW, env: { ...env, ...over }, fetch: fetcher },
          {}
        );
      const refused = Object.assign(new TypeError('fetch failed'), {
        cause: Object.assign(new Error('refused'), { code: 'ECONNREFUSED' }),
      });
      expect(await discover(() => Promise.reject(refused))).toMatchObject({
        ok: false,
        error: 'unreachable',
        ask_worker: true,
      });
      expect(
        await discover(() => Promise.resolve(new Response('{}', { status: 401 })))
      ).toMatchObject({ ok: false, error: 'unauthorized', ask_worker: false });
      expect(
        await discover(() => Promise.reject(refused), { PANOPTES_LITELLM_BASE_URL: '' })
      ).toMatchObject({ ok: false, error: 'invalid_setting', ask_worker: false });
    }));

  it('says why a setting in the environment is not used', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      const secret = 'https://user:hunter2@gateway.example.com';
      for (const [over, problem] of [
        [{}, null],
        [{ PANOPTES_LITELLM_BASE_URL: '' }, null],
        [{ PANOPTES_LITELLM_ALLOWED_HOSTS: '' }, 'host_not_listed'],
        [{ PANOPTES_LITELLM_BASE_URL: secret }, 'not_an_address'],
      ] as const) {
        const { environment } = await admin.row(over);
        expect(environment).toMatchObject({ endpoint_problem: problem });
        expect(JSON.stringify(environment)).not.toContain('hunter2');
      }
      const named = async (model: string) =>
        (await admin.row({ PANOPTES_LITELLM_MODEL: model })).environment;
      expect(await named('review standard')).toMatchObject({
        default_model: null,
        default_model_invalid: true,
      });
      expect(await named('')).toMatchObject({ default_model: null, default_model_invalid: false });
    }));
});

describe('model discovery for several administrators', () => {
  it('gives the others their answer when the first one disconnects', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await adminDesk(db);
      await admin.save({ api_key: KEY_A });
      let release: () => void = () => undefined;
      const gate = new Promise<void>((resolve) => (release = resolve));
      let asked = 0;
      const fetcher: typeof fetch = async (_input, init) => {
        asked += 1;
        await new Promise<void>((resolve, reject) => {
          const stop = () => reject(new DOMException('stopped', 'AbortError'));
          init?.signal?.addEventListener('abort', stop, { once: true });
          void gate.then(resolve);
        });
        return Response.json({ data: [{ model_name: 'review-standard' }] });
      };
      const leaving = new AbortController();
      const discover = (signal?: AbortSignal) =>
        invokeLiteLlmModelsDiscovery(
          {
            db,
            actor: admin.actor,
            now: () => NOW,
            env,
            fetch: fetcher,
            ...(signal && { signal }),
          },
          {}
        );
      const first = discover(leaving.signal);
      const gone = expect(first).rejects.toThrow('went away');
      while (asked === 0) await new Promise((resolve) => setTimeout(resolve, 5));
      // A caller starts to listen for its own disconnect once it waits for the shared probe.
      const { signal: staying } = new AbortController();
      let second: ReturnType<typeof discover> | undefined;
      await new Promise<void>((joined) => {
        const listen = staying.addEventListener.bind(staying);
        staying.addEventListener = (...args: Parameters<typeof listen>) => {
          listen(...args);
          joined();
        };
        second = discover(staying);
      });
      leaving.abort();
      await gone;
      release();
      expect(await second).toMatchObject({ ok: true, checked_by: 'api' });
      expect(asked).toBe(1);
    }));
});
