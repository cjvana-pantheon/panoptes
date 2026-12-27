// The four ways to give a gateway its key, from a clean installation to a finished draft. The API
// and the worker get separate environments, as they do in a container deployment: only the worker
// has the key file or the identity token.
import { randomBytes, randomUUID } from 'node:crypto';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { createServer, type Server } from 'node:http';
import type { AddressInfo } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { type Actor, invoke, invokeLiteLlmModelsDiscovery } from '@panoptes/capabilities';
import { MODEL_KEY_CHECK_INTERVAL_MS } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { MODEL_KEY_ENCRYPTION_KEY_ENV } from '@panoptes/models';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { investigatorCycleWith } from './investigator.js';
import { modelsCycleWith } from './models.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const later = (ms: number) => new Date(NOW.getTime() + ms);
type Env = Record<string, string>;

interface Gateway {
  url: string;
  /** The keys the gateway accepts. An exchange replaces the minted one. */
  keys: Set<string>;
  minted: string | null;
  exchanges: number;
  brokerStatus: number;
  calls: { path: string; key: string; model?: unknown }[];
  budget: { spend: number; max_budget: number | null; budget_duration: string | null };
  server: Server;
}

async function startGateway(): Promise<Gateway> {
  const gateway: Gateway = {
    url: '',
    keys: new Set(),
    minted: null,
    exchanges: 0,
    brokerStatus: 200,
    calls: [],
    budget: { spend: 37.5, max_budget: null, budget_duration: null },
    server: createServer((req, res) => {
      let body = '';
      req.on('data', (chunk) => (body += String(chunk)));
      req.on('end', () => {
        const reply = (status: number, value: object, headers: Record<string, string> = {}) => {
          res.writeHead(status, { 'content-type': 'application/json', ...headers });
          res.end(JSON.stringify(value));
        };
        const path = req.url ?? '';
        if (path === '/broker/token') {
          if (gateway.brokerStatus !== 200) return reply(gateway.brokerStatus, {});
          gateway.exchanges += 1;
          gateway.minted = `sk-minted-${gateway.exchanges}-abcdef`;
          return reply(200, {
            litellm_api_key: gateway.minted,
            litellm_expires_at: new Date(Date.now() + 86_400_000).toISOString(),
          });
        }
        const key = req.headers.authorization?.replace('Bearer ', '') ?? '';
        const parsed = body ? (JSON.parse(body) as { model?: unknown }) : {};
        gateway.calls.push({ path, key, ...parsed });
        if (!gateway.keys.has(key) && key !== gateway.minted) {
          return reply(401, { error: { type: 'auth_error', message: 'Authentication Error' } });
        }
        if (path === '/key/info') return reply(200, { info: gateway.budget });
        if (path === '/model/info') {
          return reply(200, {
            data: [
              { model_name: 'Review-Standard', model_info: { mode: 'chat' } },
              { model_name: 'anthropic/*', model_info: { mode: 'chat' } },
            ],
          });
        }
        reply(
          200,
          {
            id: 'chatcmpl-1',
            model: 'claude-sonnet-5-5',
            usage: { prompt_tokens: 600, completion_tokens: 90, prompt_tokens_details: null },
            choices: [
              {
                finish_reason: 'stop',
                message: {
                  content: JSON.stringify({
                    summary: 'Single export alert detected for one user account.',
                    rationale: 'Verify with the account owner whether the export was expected.',
                    verdict: 'needs_more_data',
                    next_step: 'ask_owner',
                    evidence: [1],
                  }),
                },
              },
            ],
          },
          { 'x-litellm-model-group': 'Review-Standard', 'x-litellm-response-cost': '0.0054' }
        );
      });
    }),
  };
  await new Promise<void>((resolve) => gateway.server.listen(0, '127.0.0.1', resolve));
  gateway.url = `http://127.0.0.1:${(gateway.server.address() as AddressInfo).port}`;
  return gateway;
}

let dir: string;
let gateway: Gateway;
let vaultKeyFile: string;
beforeEach(async () => {
  dir = await mkdtemp(join(tmpdir(), 'panoptes-worker-gateway-'));
  vaultKeyFile = join(dir, 'vault.key');
  await writeFile(vaultKeyFile, randomBytes(32).toString('hex'), { mode: 0o400 });
  gateway = await startGateway();
});
afterEach(async () => {
  gateway.server.closeAllConnections();
  await new Promise((resolve) => gateway.server.close(resolve));
  await rm(dir, { recursive: true, force: true });
});

async function seedCase(db: Sql): Promise<void> {
  const [detection] = await db<{ id: string }[]>`
    insert into detections (key,title,severity,enabled,definition,created_by,kind)
    values ('export_spike','Export spike','high',true,'{}','system','code') returning id`;
  const [event] = await db<{ id: string }[]>`
    insert into events (at,source,actor_kind,actor_id,action,outcome,ingest_key,attrs)
    values (${NOW},'app','user','user-42','export','success','gateway-evt-1','{}')
    returning id::text as id`;
  const [opened] = await db<{ id: string }[]>`
    insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
    values ('Large export','open','undetermined','high','system',${NOW},${NOW},${NOW}) returning id`;
  await db`insert into alerts (detection_id,at,state,actor_kind,actor_id,event_ids,case_id,
      summary,severity,first_event_at,last_event_at,event_count,evidence,updated_at)
    values (${detection!.id},${NOW},'new','user','user-42',array[${event!.id}]::bigint[],
      ${opened!.id},'Large export detected','high',${NOW},${NOW},1,'{}',${NOW})`;
  await db`insert into analysis_items (kind,subject_id,priority,created_at)
    values ('case',${opened!.id},3,${NOW})`;
}

interface ProviderRow {
  provider: string;
  key_masked: string | null;
  check_requested_at: string | null;
  key_present: boolean;
  key_source: string;
  zdr_enforced: boolean;
  external_key: boolean;
  last_check: string | null;
  last_check_detail: string | null;
}

/** An administrator's session against an API process with its own environment. */
async function desk(db: Sql, apiEnv: Env) {
  const id = randomUUID();
  await db`insert into accounts (id,email,display_name,role)
    values (${id},${id + '@example.com'},'Desk admin','admin')`;
  const actor: Actor = { kind: 'account', id, scopes: ['admin', 'read', 'triage'] };
  const ctx = { db, actor, now: () => NOW, env: apiEnv };
  const call = async <T>(name: string, input: object = {}) => (await invoke(ctx, name, input)) as T;
  return {
    call,
    async gatewayRow() {
      const { providers } = await call<{ providers: ProviderRow[] }>('models.providers_list');
      return providers.find((row) => row.provider === 'litellm')!;
    },
    discover: () => invokeLiteLlmModelsDiscovery(ctx, {}),
    /** Saves as the page does, naming the address it shows. */
    saveGateway: (input: object, address = gateway.url) =>
      call('models.provider_key_set', {
        provider: 'litellm',
        expected_endpoint_url: address,
        ...input,
      }),
    async selectAndEnable() {
      const { revision } = await call<{ revision: number }>('models.settings_get');
      await call('models.provider_select', { revision, provider: 'litellm' });
      await call('models.settings_set', {
        revision: revision + 1,
        enabled: true,
        monthly_cap_micros: 10_000_000,
        daily_cap_micros: 5_000_000,
      });
    },
  };
}

const investigatorBlocker = async (admin: Awaited<ReturnType<typeof desk>>) =>
  (await admin.call<{ blocker: string | null }>('investigator.status')).blocker;

describe('a gateway from a clean installation', () => {
  it('works with a key pasted in the UI', () =>
    withRuntimeTestDb(async (db) => {
      gateway.keys.add('sk-pasted-key-12345678');
      const env = {
        PANOPTES_LITELLM_BASE_URL: gateway.url,
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: vaultKeyFile,
      };
      const admin = await desk(db, env);
      await seedCase(db);
      await admin.selectAndEnable();
      expect(await investigatorBlocker(admin)).toBe('zdr_not_enforced');
      expect(await investigatorCycleWith(db, NOW, env)).toEqual({
        ran: false,
        reason: 'zdr_not_enforced',
      });

      await admin.saveGateway({ api_key: 'sk-pasted-key-12345678', zdr_enforced: true });
      const found = await admin.discover();
      expect(found).toMatchObject({ ok: true, checked_by: 'api', skipped: 1 });
      await admin.saveGateway({ default_model: found.models[0]!.canonical_id });
      await modelsCycleWith(db, NOW, env);
      expect(await admin.gatewayRow()).toMatchObject({
        key_present: true,
        key_source: 'ui_encrypted',
        zdr_enforced: true,
        last_check: 'ok',
      });
      expect(await investigatorBlocker(admin)).toBeNull();
      expect(await investigatorCycleWith(db, NOW, env)).toMatchObject({
        ran: true,
        outcome: 'draft',
      });
      expect(gateway.calls.at(-1)).toMatchObject({
        path: '/v1/chat/completions',
        key: 'sk-pasted-key-12345678',
        model: 'Review-Standard',
      });
      const [spent] = await db`select state, cost_micros, model_used from model_calls`;
      expect(spent).toEqual({
        state: 'settled',
        cost_micros: 5_400,
        model_used: 'litellm/Review-Standard',
      });
    }));

  it('works with a key file that only the worker has', () =>
    withRuntimeTestDb(async (db) => {
      gateway.keys.add('sk-mounted-key-1234567');
      const keyFile = join(dir, 'gateway.key');
      await writeFile(keyFile, 'sk-mounted-key-1234567\n', { mode: 0o400 });
      const apiEnv = { PANOPTES_LITELLM_BASE_URL: gateway.url };
      const workerEnv = { ...apiEnv, PANOPTES_LITELLM_KEY_FILE: keyFile };
      const admin = await desk(db, apiEnv);
      await seedCase(db);

      await admin.saveGateway({ zdr_enforced: true });
      expect(await admin.gatewayRow()).toMatchObject({ key_present: false, external_key: true });
      expect(await admin.discover()).toMatchObject({ ok: false, error: 'key_missing' });
      expect(await admin.call('models.provider_test', { provider: 'litellm' })).toMatchObject({
        ready: false,
        check: 'not_tested',
      });

      // The request is answered although the gateway is not selected and model use is off.
      await modelsCycleWith(db, NOW, workerEnv);
      expect(await admin.gatewayRow()).toMatchObject({
        key_present: true,
        key_source: 'secret_file',
        last_check: 'ok',
      });
      const found = await admin.discover();
      expect(found).toMatchObject({ ok: true, checked_by: 'worker', checked_at: NOW });
      // The list belongs to the gateway it was read from.
      const elsewhere = { ...apiEnv, PANOPTES_LITELLM_BASE_URL: 'http://127.0.0.1:9' };
      expect(await (await desk(db, elsewhere)).discover()).toMatchObject({ ok: false });
      await admin.saveGateway({ default_model: found.models[0]!.canonical_id });

      await admin.selectAndEnable();
      expect(await investigatorBlocker(admin)).toBeNull();
      expect(await investigatorCycleWith(db, NOW, workerEnv)).toMatchObject({
        ran: true,
        outcome: 'draft',
      });
      expect(gateway.calls.at(-1)).toMatchObject({
        key: 'sk-mounted-key-1234567',
        model: 'Review-Standard',
      });
      await admin.saveGateway(
        { endpoint_url: elsewhere.PANOPTES_LITELLM_BASE_URL, zdr_enforced: false },
        elsewhere.PANOPTES_LITELLM_BASE_URL
      );
      await admin.saveGateway({ endpoint_url: null, zdr_enforced: true });
      // Returning to the previous URL needs a fresh list even during the API cooldown.
      expect(await admin.discover()).toMatchObject({ ok: false, ask_worker: true, models: [] });
    }));

  it('works with a broker, and the API never exchanges the shared identity', () =>
    withRuntimeTestDb(async (db) => {
      const tokenFile = join(dir, 'identity-token');
      const claims = { aud: ['panoptes-gateway'], sub: 'worker' };
      const token = ['{}', JSON.stringify(claims), 'signature-0123456789']
        .map((part) => Buffer.from(part).toString('base64url'))
        .join('.');
      await writeFile(tokenFile, token, { mode: 0o400 });
      const env = {
        PANOPTES_LITELLM_BASE_URL: gateway.url,
        PANOPTES_LITELLM_MODEL: 'Review-Standard',
        PANOPTES_LITELLM_OIDC_BROKER_URL: gateway.url + '/broker/token',
        PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
        PANOPTES_LITELLM_OIDC_AUDIENCE: 'panoptes-gateway',
        PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
      };
      const admin = await desk(db, env);
      await seedCase(db);
      await admin.saveGateway({ zdr_enforced: true });
      await admin.call('models.provider_test', { provider: 'litellm' });
      expect(await admin.discover()).toMatchObject({ ok: false, error: 'key_missing' });
      expect(gateway.exchanges).toBe(0);

      await admin.selectAndEnable();
      await modelsCycleWith(db, NOW, env);
      expect(await admin.gatewayRow()).toMatchObject({
        key_present: true,
        key_source: 'oidc_broker',
        last_check: 'ok',
      });
      expect(await admin.discover()).toMatchObject({ ok: true, checked_by: 'worker' });
      expect(await investigatorCycleWith(db, NOW, env)).toMatchObject({ ran: true });
      await modelsCycleWith(db, later(MODEL_KEY_CHECK_INTERVAL_MS), env);
      expect(gateway.exchanges).toBe(1);
      expect(await admin.call('models.status_get')).toMatchObject({
        key_present: true,
        key_source: 'oidc_broker',
        key_masked: null,
      });
    }));
});

describe('what the worker reports about a gateway', () => {
  const vaultEnv = () => ({
    PANOPTES_LITELLM_BASE_URL: gateway.url,
    [MODEL_KEY_ENCRYPTION_KEY_ENV]: vaultKeyFile,
  });
  const brokerEnv = async () => {
    const tokenFile = join(dir, 'identity-token');
    await writeFile(tokenFile, `opaque-identity-token-${randomUUID()}`, { mode: 0o400 });
    return {
      PANOPTES_LITELLM_BASE_URL: gateway.url,
      PANOPTES_LITELLM_OIDC_BROKER_URL: gateway.url + '/broker/token',
      PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
      PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
    };
  };

  it('drops the result of a check when the key was replaced meanwhile', () =>
    withRuntimeTestDb(async (db) => {
      gateway.keys.add('sk-good-key-12345678');
      const env = vaultEnv();
      const admin = await desk(db, env);
      const ask = () => admin.call('models.provider_test', { provider: 'litellm' });
      await admin.saveGateway({ api_key: 'sk-good-key-12345678', zdr_enforced: true });
      await admin.selectAndEnable();
      await ask();
      let first = true;
      const duringTheCheck: typeof fetch = async (input, init) => {
        const response = await fetch(input, init);
        if (first) {
          first = false;
          await admin.saveGateway({ api_key: 'sk-mistyped-key-99999' });
          await ask();
        }
        return response;
      };
      await modelsCycleWith(db, NOW, env, undefined, duringTheCheck);
      expect(await admin.gatewayRow()).toMatchObject({
        last_check: null,
        check_requested_at: NOW.toISOString(),
      });
      await modelsCycleWith(db, later(60_000), env);
      expect(await admin.gatewayRow()).toMatchObject({
        last_check: 'unauthorized',
        check_requested_at: null,
      });
    }));

  it('forgets both API and worker lists when the key is replaced or removed', () =>
    withRuntimeTestDb(async (db) => {
      const env = vaultEnv();
      const admin = await desk(db, env);
      gateway.keys.add('sk-good-key-12345678');
      await admin.saveGateway({ api_key: 'sk-good-key-12345678' });
      await admin.call('models.provider_test', { provider: 'litellm' });
      await modelsCycleWith(db, NOW, env);
      expect(await admin.discover()).toMatchObject({ ok: true, checked_by: 'api' });
      // The URL and clock do not change. A different key may see a different list.
      await admin.saveGateway({ api_key: 'sk-mistyped-key-99999' });
      expect(await admin.discover()).toMatchObject({ ok: false, models: [] });
      await admin.saveGateway({ api_key: 'sk-good-key-12345678' });
      await admin.call('models.provider_test', { provider: 'litellm' });
      await modelsCycleWith(db, NOW, env);
      await admin.call('models.provider_key_clear', { provider: 'litellm' });
      expect(await admin.discover()).toMatchObject({ ok: false, ask_worker: true, models: [] });
    }));

  it('drops a late model list when the key is replaced during discovery', () =>
    withRuntimeTestDb(async (db) => {
      const env = vaultEnv();
      const admin = await desk(db, env);
      gateway.keys.add('sk-good-key-12345678');
      await admin.saveGateway({ api_key: 'sk-good-key-12345678' });
      await admin.call('models.provider_test', { provider: 'litellm' });
      let changed = false;
      await modelsCycleWith(db, NOW, env, undefined, async (input, init) => {
        const response = await fetch(input, init);
        if (gateway.calls.at(-1)?.path === '/model/info') {
          await admin.saveGateway({ api_key: 'sk-another-key-12345678' });
          changed = true;
        }
        return response;
      });
      expect(changed).toBe(true);
      const [row] =
        await db`select provider_status -> 'litellm' -> 'discovery' as list from model_settings`;
      expect(row?.list).toBeNull();
    }));

  it('keeps a request that arrives while a check is running', () =>
    withRuntimeTestDb(async (db) => {
      gateway.keys.add('sk-good-key-12345678');
      const env = vaultEnv();
      const admin = await desk(db, env);
      await admin.saveGateway({ api_key: 'sk-good-key-12345678', zdr_enforced: true });
      await admin.selectAndEnable();
      const asked = later(5_000).toISOString();
      const duringTheCheck: typeof fetch = async (input, init) => {
        await db`update model_settings set provider_status =
          jsonb_set(provider_status, '{litellm,requested_at}', to_jsonb(${asked}::text))`;
        return fetch(input, init);
      };
      await modelsCycleWith(db, NOW, env, undefined, duringTheCheck);
      expect(await admin.gatewayRow()).toMatchObject({
        last_check: 'ok',
        check_requested_at: asked,
      });
      expect(await admin.discover()).toMatchObject({ checked_by: 'api' });
      await modelsCycleWith(db, later(60_000), env);
      expect(await admin.gatewayRow()).toMatchObject({ check_requested_at: null });
      expect(gateway.calls.filter(({ path }) => path === '/key/info')).toHaveLength(2);
    }));

  it('sends nothing to a gateway the saved key does not belong to', () =>
    withRuntimeTestDb(async (db) => {
      const env = vaultEnv();
      const admin = await desk(db, env);
      await admin.saveGateway({ api_key: 'sk-pasted-key-12345678', zdr_enforced: true });
      await admin.selectAndEnable();
      const other = await startGateway();
      try {
        const moved = { ...env, PANOPTES_LITELLM_BASE_URL: other.url };
        await modelsCycleWith(db, NOW, moved);
        expect(other.calls).toEqual([]);
        expect(await (await desk(db, moved)).gatewayRow()).toMatchObject({
          key_present: false,
          key_source: 'none',
          last_check: 'key_missing',
          last_check_detail: 'saved_key_elsewhere',
        });
      } finally {
        other.server.closeAllConnections();
        other.server.close();
      }
    }));

  it('asks the broker for nothing until model use is on or somebody asks for a check', () =>
    withRuntimeTestDb(async (db) => {
      const env = await brokerEnv();
      const admin = await desk(db, env);
      const { revision } = await admin.call<{ revision: number }>('models.settings_get');
      await admin.call('models.provider_select', { revision, provider: 'litellm' });
      await admin.saveGateway({ zdr_enforced: true });
      await seedCase(db);
      await modelsCycleWith(db, NOW, env);
      expect(await investigatorCycleWith(db, NOW, env)).toMatchObject({ ran: false });
      expect(gateway.exchanges).toBe(0);
      expect(await admin.gatewayRow()).toMatchObject({ key_source: 'none' });

      await admin.call('models.provider_test', { provider: 'litellm' });
      await modelsCycleWith(db, later(60_000), env);
      expect(gateway.exchanges).toBe(1);
      expect(await admin.gatewayRow()).toMatchObject({
        key_source: 'oidc_broker',
        last_check: 'ok',
      });
      await modelsCycleWith(db, later(120_000), env);
      expect(await admin.gatewayRow()).toMatchObject({ key_source: 'oidc_broker' });
      expect(gateway.exchanges).toBe(1);
    }));

  it('stores the model list whatever text the gateway puts in it', () =>
    withRuntimeTestDb(async (db) => {
      const env = vaultEnv();
      const admin = await desk(db, env);
      await admin.saveGateway({ api_key: 'sk-pasted-key-12345678', zdr_enforced: true });
      await admin.call('models.provider_test', { provider: 'litellm' });
      const providers = ['open\u0000ai', 'x'.repeat(63) + '\u{1F600}'];
      await modelsCycleWith(db, NOW, env, undefined, (input) =>
        Promise.resolve(
          Response.json(
            String(input instanceof Request ? input.url : input).endsWith('/key/info')
              ? { info: {} }
              : {
                  data: providers.map((custom_llm_provider, i) => ({
                    model_name: `model-${i}`,
                    litellm_params: { custom_llm_provider },
                  })),
                }
          )
        )
      );
      const [stored] = await db<{ models: { provider: string }[] }[]>`
        select provider_status -> 'litellm' -> 'discovery' -> 'models' as models from model_settings`;
      expect(stored?.models.map(({ provider }) => provider)).toEqual([
        'openai',
        'x'.repeat(63) + '\uFFFD',
      ]);
    }));

  it('replaces an old ok when the broker stops answering', () =>
    withRuntimeTestDb(async (db) => {
      const tokenFile = join(dir, 'identity-token');
      await writeFile(tokenFile, 'opaque-identity-token-0123456789', { mode: 0o400 });
      const env = {
        PANOPTES_LITELLM_BASE_URL: gateway.url,
        PANOPTES_LITELLM_OIDC_BROKER_URL: gateway.url + '/broker/token',
        PANOPTES_LITELLM_OIDC_SOURCE: 'k8s_sa_token_file',
        PANOPTES_LITELLM_OIDC_TOKEN_FILE: tokenFile,
      };
      const admin = await desk(db, env);
      await admin.selectAndEnable();
      gateway.brokerStatus = 500;
      await db`update model_settings
        set provider_status = '{"litellm":{"check":"ok","key_source":"oidc_broker"}}'::jsonb`;
      await modelsCycleWith(db, NOW, env);
      expect(await admin.gatewayRow()).toMatchObject({
        key_present: false,
        key_source: 'none',
        last_check: 'key_missing',
        last_check_detail: 'broker_refused',
      });
    }));

  it('pauses calls on a spent key budget without inventing usage', () =>
    withRuntimeTestDb(async (db) => {
      gateway.keys.add('sk-pasted-key-12345678');
      const env = {
        PANOPTES_LITELLM_BASE_URL: gateway.url,
        [MODEL_KEY_ENCRYPTION_KEY_ENV]: vaultKeyFile,
      };
      const admin = await desk(db, env);
      await admin.saveGateway({ api_key: 'sk-pasted-key-12345678', zdr_enforced: true });
      await admin.selectAndEnable();
      const read = () =>
        admin.call<Record<string, unknown>>('models.status_get').then((status) => ({
          month: status.key_usage_month_micros,
          day: status.key_usage_day_micros,
          limit: status.key_limit_micros,
          over: status.provider_over_cap,
        }));
      await modelsCycleWith(db, NOW, env);
      expect(await read()).toEqual({ month: null, day: null, limit: null, over: false });
      gateway.budget = { spend: 51, max_budget: 50, budget_duration: '7d' };
      await modelsCycleWith(db, later(MODEL_KEY_CHECK_INTERVAL_MS), env);
      expect(await read()).toEqual({ month: null, day: null, limit: 50_000_000, over: true });
      expect(await investigatorBlocker(admin)).toBe('budget_exceeded');
      await admin.saveGateway({ api_key: 'sk-another-key-12345678' });
      expect(await read()).toMatchObject({ over: false });
    }));
});
