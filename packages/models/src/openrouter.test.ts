import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  DEFAULT_MODEL_PROFILES,
  type ModelOutcome,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelRequest,
  modelCallBoundMicros,
  untrusted,
} from '@panoptes/core';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { z } from 'zod';
import { OPENROUTER_API, openRouterBaseUrl, openRouterProvider } from './openrouter.js';
import {
  doubleReplies,
  startOpenRouterDouble,
  type OpenRouterDouble,
} from './testing/openrouter-double.js';

// Assembled from parts. It has the documented shape and belongs to no account.
const FAKE_KEY = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');
const triage = DEFAULT_MODEL_PROFILES.triage;

let folder: string;
let keyFile: string;
let double: OpenRouterDouble;
let provider: ModelProvider;

beforeEach(async () => {
  folder = await mkdtemp(join(tmpdir(), 'models-client-'));
  keyFile = join(folder, 'openrouter.key');
  await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
  double = await startOpenRouterDouble();
  provider = openRouterProvider({
    env: { PANOPTES_OPENROUTER_KEY_FILE: keyFile, PANOPTES_OPENROUTER_BASE_URL: double.url },
  });
});
afterEach(async () => {
  await double.close();
  await rm(folder, { recursive: true, force: true });
});

function request<T = unknown>(over: Partial<ModelRequest<T>> = {}): ModelRequest<T> {
  return {
    profile: 'triage',
    purpose: 'job:fixture',
    messages: [{ role: 'user', content: ['Say ok.'] }],
    maxOutputTokens: 200,
    ...over,
  };
}

function prepared<T>(input: ModelRequest<T>, profile: ModelProfileSettings = triage) {
  const preparation = provider.prepare(input, profile);
  if (!preparation.ok) throw new Error('Refused before sending: ' + preparation.refusal.kind);
  return preparation.call;
}

const send = <T>(input: ModelRequest<T> = request<T>(), profile = triage, signal?: AbortSignal) =>
  prepared(input, profile).send(signal);

function refused(outcome: ModelOutcome) {
  if (outcome.ok) throw new Error('Expected a refusal');
  // No outcome may carry the credential, whatever went wrong.
  expect(JSON.stringify(outcome)).not.toContain(FAKE_KEY);
  return outcome;
}

const chatBody = (index = 0) => double.calls[index]?.body as Record<string, unknown>;

describe('the OpenRouter endpoint', () => {
  it('is fixed unless the override is plain loopback HTTP', () => {
    expect(OPENROUTER_API).toBe('https://openrouter.ai/api/v1');
    expect(openRouterBaseUrl({})).toBe(OPENROUTER_API);
    expect(openRouterBaseUrl({ PANOPTES_OPENROUTER_BASE_URL: '' })).toBe(OPENROUTER_API);
    for (const [value, expected] of [
      ['http://127.0.0.1:4010', 'http://127.0.0.1:4010/api/v1'],
      ['http://127.0.0.1:4010/', 'http://127.0.0.1:4010/api/v1'],
      ['http://127.0.0.1:4010/api/v1', 'http://127.0.0.1:4010/api/v1'],
      ['http://[::1]:4010', 'http://[::1]:4010/api/v1'],
    ] as const)
      expect(openRouterBaseUrl({ PANOPTES_OPENROUTER_BASE_URL: value }), value).toBe(expected);
    for (const value of [
      'https://127.0.0.1:4010',
      'http://localhost:4010',
      'http://127.0.0.2:4010',
      'http://0.0.0.0:4010',
      'http://127.0.0.1.example.test:4010',
      'http://user@127.0.0.1:4010',
      'http://user:word@127.0.0.1:4010',
      'http://127.0.0.1:4010/other',
      'http://127.0.0.1:4010/?next=1',
      'http://127.0.0.1:4010/#part',
      'http://openrouter.ai',
      'https://openrouter.ai.example.test/api/v1',
      'https://example.test',
      'ftp://127.0.0.1',
      'not a url',
      ' http://127.0.0.1:4010',
    ])
      expect(openRouterBaseUrl({ PANOPTES_OPENROUTER_BASE_URL: value }), value).toBeNull();
  });

  it('never yields an origin outside loopback, whatever form the override takes', () => {
    const backslash = String.fromCharCode(92);
    const lineBreak = String.fromCharCode(10);
    for (const value of [
      'http://127.1',
      'http://2130706433',
      'http://0x7f.1',
      'http://[::ffff:127.0.0.1]',
      'http://[::ffff:7f00:1]:4010',
      'http://127.0.0.1' + backslash + '@example.test',
      'http://127.0.0.1:4010' + lineBreak + '.example.test',
      'http://127.0.0.1%2eexample.test',
      'http://example.test#@127.0.0.1',
    ]) {
      const result = openRouterBaseUrl({ PANOPTES_OPENROUTER_BASE_URL: value });
      const loopback =
        result !== null &&
        /^http:[/][/](127[.]0[.]0[.]1|\[::1\])(:[0-9]+)?[/]api[/]v1$/.test(result);
      expect(result === null || loopback, JSON.stringify(value)).toBe(true);
    }
  });

  it('refuses every call under an override that is not loopback, without a request', async () => {
    const fetcher = vi.fn<typeof fetch>();
    const remote = openRouterProvider({
      env: {
        PANOPTES_OPENROUTER_KEY_FILE: keyFile,
        PANOPTES_OPENROUTER_BASE_URL: 'https://example.test',
      },
      fetch: fetcher,
    });
    const preparation = remote.prepare(request(), triage);
    if (!preparation.ok) throw new Error('Expected a prepared call');
    expect(refused(await preparation.call.send())).toEqual({
      ok: false,
      refusal: {
        kind: 'provider_error',
        class: 'invalid_setting',
        status: null,
        retryAfterMs: null,
      },
      charge: { sent: false },
    });
    expect(await remote.keyStatus()).toEqual({ ok: false, error: 'invalid_setting' });
    expect(fetcher).not.toHaveBeenCalled();
  });
});

describe('the key file', () => {
  it('is read at call time and refused when absent, empty, malformed or not a small file', async () => {
    expect(await provider.keyPresent()).toBe(true);
    expect((await send()).ok).toBe(true);
    const invalid = [
      '',
      '\n',
      FAKE_KEY.slice(0, -1),
      FAKE_KEY + '0',
      FAKE_KEY.slice(0, 9) + FAKE_KEY.slice(9).toUpperCase(),
      FAKE_KEY.replace('sk-or-v1-', 'sk-or-v2-'),
      ' ' + FAKE_KEY,
      FAKE_KEY + '\n' + FAKE_KEY + '\n',
      FAKE_KEY + ' '.repeat(600),
    ];
    for (const content of invalid) {
      await writeFile(keyFile, content);
      expect(await provider.keyPresent(), JSON.stringify(content.length)).toBe(false);
      expect(refused(await send())).toEqual({
        ok: false,
        refusal: { kind: 'key_missing' },
        charge: { sent: false },
      });
      expect(await provider.keyStatus()).toEqual({ ok: false, error: 'key_missing' });
    }
    await rm(keyFile);
    expect(await provider.keyPresent()).toBe(false);
    expect(refused(await send()).refusal).toEqual({ kind: 'key_missing' });
    await mkdir(keyFile);
    expect(await provider.keyPresent()).toBe(false);
    expect(refused(await send()).refusal).toEqual({ kind: 'key_missing' });
    // Only the first call reached the double.
    expect(double.calls).toHaveLength(1);
    await rm(keyFile, { recursive: true });
    await writeFile(keyFile, FAKE_KEY, { mode: 0o600 });
    expect((await send()).ok).toBe(true);
  });

  it('is never taken from an environment value', async () => {
    const unset = openRouterProvider({
      env: {
        PANOPTES_OPENROUTER_BASE_URL: double.url,
        OPENROUTER_API_KEY: FAKE_KEY,
        PANOPTES_OPENROUTER_KEY: FAKE_KEY,
      },
    });
    expect(await unset.keyPresent()).toBe(false);
    const preparation = unset.prepare(request(), triage);
    if (!preparation.ok) throw new Error('Expected a prepared call');
    expect(refused(await preparation.call.send()).refusal).toEqual({ kind: 'key_missing' });
    const literal = openRouterProvider({
      env: { PANOPTES_OPENROUTER_BASE_URL: double.url, PANOPTES_OPENROUTER_KEY_FILE: FAKE_KEY },
    });
    expect(await literal.keyPresent()).toBe(false);
    expect(double.calls).toHaveLength(0);
  });

  it('returns an unsent unavailable refusal instead of throwing when resolveKey fails', async () => {
    const fetcher = vi.fn<typeof fetch>();
    const broken = openRouterProvider({
      env: { PANOPTES_OPENROUTER_BASE_URL: double.url },
      fetch: fetcher,
      resolveKey: () => Promise.reject(new Error('transient db outage')),
    });
    const preparation = broken.prepare(request(), triage);
    if (!preparation.ok) throw new Error('Expected a prepared call');
    expect(refused(await preparation.call.send())).toEqual({
      ok: false,
      refusal: {
        kind: 'provider_error',
        class: 'unavailable',
        status: null,
        retryAfterMs: null,
      },
      charge: { sent: false },
    });
    expect(await broken.keyStatus()).toEqual({ ok: false, error: 'unavailable' });
    expect(fetcher).not.toHaveBeenCalled();
  });
});

describe('the request', () => {
  it('uses the Auto router with the allow-list, cost tier and privacy limits of the profile', async () => {
    const call = prepared(request({ maxOutputTokens: 1500 }));
    expect(call.router).toBe('auto');
    expect(call.requestedModels).toEqual(triage.models);
    expect((await call.send()).ok).toBe(true);
    const recorded = double.calls[0];
    expect(recorded).toMatchObject({
      method: 'POST',
      path: '/api/v1/chat/completions',
      authorized: true,
    });
    expect(chatBody()).toEqual({
      model: 'openrouter/auto',
      messages: [{ role: 'user', content: 'Say ok.' }],
      plugins: [{ id: 'auto-router', allowed_models: triage.models, cost_tier: 'low' }],
      // Every request asks for endpoints that support each parameter it sends, so the output
      // limit the bound rests on is honoured or the endpoint is not chosen.
      provider: {
        data_collection: 'deny',
        zdr: true,
        require_parameters: true,
        max_price: { prompt: '2', completion: '8' },
      },
      max_tokens: 1500,
      stream: false,
    });
    // No attribution, session or end-user fields leave the installation.
    const headers = Object.keys(recorded?.headers ?? {});
    for (const name of [
      'http-referer',
      'referer',
      'x-title',
      'x-openrouter-title',
      'x-openrouter-categories',
    ])
      expect(headers, name).not.toContain(name);
    expect(recorded?.headers['content-type']).toBe('application/json');
  });

  it('uses the coding router for audit review when that profile is switched to Auto', async () => {
    const profile = { ...DEFAULT_MODEL_PROFILES.audit_review, router: 'auto' as const };
    expect((await send(request({ profile: 'audit_review' }), profile)).ok).toBe(true);
    expect(chatBody()).toMatchObject({
      model: 'openrouter/auto-code',
      plugins: [{ id: 'auto-router', allowed_models: profile.models, cost_tier: 'high' }],
    });
    expect(chatBody()).not.toHaveProperty('models');
  });

  it('pins the first model and lists the rest as fallbacks', async () => {
    const profile = DEFAULT_MODEL_PROFILES.investigation;
    const call = prepared(request({ profile: 'investigation' }), profile);
    expect(call.router).toBe('pinned');
    expect(call.requestedModels).toEqual(profile.models);
    expect((await call.send()).ok).toBe(true);
    expect(chatBody()).toMatchObject({
      model: profile.models[0],
      models: profile.models.slice(1),
      provider: {
        data_collection: 'deny',
        zdr: true,
        require_parameters: true,
        max_price: { prompt: '5', completion: '25' },
      },
    });
    expect(chatBody()).not.toHaveProperty('plugins');
    const single = { ...profile, models: ['vendor/only'] };
    expect((await send(request({ profile: 'investigation' }), single)).ok).toBe(true);
    expect(chatBody(1)).toMatchObject({ model: 'vendor/only' });
    expect(chatBody(1)).not.toHaveProperty('models');
  });

  it('asks for a strict schema, requires parameter support and returns the parsed object', async () => {
    const schema = z.strictObject({ priority: z.enum(['urgent', 'normal']), reason: z.string() });
    double.enqueue({ kind: 'success', content: '{"priority":"normal","reason":"Routine"}' });
    const outcome = await send(request({ output: { name: 'triage_verdict', schema } }));
    if (!outcome.ok) throw new Error('Expected a result');
    // The object is checked against the schema and stays marked: a model wrote its strings.
    expect(outcome.result.output).toEqual({
      kind: 'object',
      value: { untrusted: true, data: { priority: 'normal', reason: 'Routine' } },
    });
    expect(chatBody()).toMatchObject({
      provider: { require_parameters: true, zdr: true, data_collection: 'deny' },
      response_format: {
        type: 'json_schema',
        json_schema: {
          name: 'triage_verdict',
          strict: true,
          schema: {
            type: 'object',
            additionalProperties: false,
            required: ['priority', 'reason'],
          },
        },
      },
    });
  });

  it('redacts every message before it is sized or sent', async () => {
    const desk = ['panoptes', 'Ab3dE6gH', 'c'.repeat(32)].join('_');
    const call = prepared(
      request({
        messages: [
          { role: 'system', content: ['Summarize the note.'] },
          { role: 'user', content: [untrusted('Reviewed. password hunter2'), 'Ref ' + desk] },
        ],
      })
    );
    expect(call.redactions).toBe(2);
    expect((await call.send()).ok).toBe(true);
    const sent = JSON.stringify(chatBody());
    expect(sent).not.toContain('hunter2');
    expect(sent).not.toContain(desk);
    expect(sent).toContain('[redacted]');
  });

  it('refuses a request it cannot describe', () => {
    for (const over of [
      { maxOutputTokens: 0 },
      { maxOutputTokens: 1.5 },
      { maxOutputTokens: 100_001 },
      { purpose: 'two words' },
      { purpose: '' },
      { messages: [] },
      { timeoutMs: 0 },
      { timeoutMs: 600_001 },
      { output: { name: 'not a name', schema: z.strictObject({}) } },
    ])
      expect(() => provider.prepare(request(over), triage), JSON.stringify(over)).toThrow(
        RangeError
      );
  });
});

describe('the per-call bound', () => {
  it('covers the whole serialized request and refuses over the cap without sending', async () => {
    const call = prepared(request({ maxOutputTokens: 1500 }));
    const sentBytes = async () => {
      await call.send();
      return Buffer.byteLength(JSON.stringify(chatBody()));
    };
    expect(call.boundMicros).toBe(modelCallBoundMicros(triage, await sentBytes(), 1500));
    const tight = { ...triage, call_cap_micros: call.boundMicros - 1 };
    expect(provider.prepare(request({ maxOutputTokens: 1500 }), tight)).toEqual({
      ok: false,
      refusal: {
        kind: 'per_call_cap',
        boundMicros: call.boundMicros,
        capMicros: call.boundMicros - 1,
      },
    });
    const exact = { ...triage, call_cap_micros: call.boundMicros };
    expect(provider.prepare(request({ maxOutputTokens: 1500 }), exact).ok).toBe(true);
    expect(double.calls).toHaveLength(1);
  });

  it('refuses a request over two mebibytes as too large', () => {
    const roomy = { ...triage, call_cap_micros: 100_000_000 };
    const large = request({ messages: [{ role: 'user', content: ['word '.repeat(450_000)] }] });
    expect(provider.prepare(large, roomy)).toEqual({
      ok: false,
      refusal: { kind: 'provider_error', class: 'too_large', status: null, retryAfterMs: null },
    });
  });

  it('refuses oversized text before any pattern reads it', () => {
    const roomy = { ...triage, call_cap_micros: 100_000_000 };
    const tooLarge = {
      kind: 'provider_error',
      class: 'too_large',
      status: null,
      retryAfterMs: null,
    };
    // Every pattern of the key scrub is applied through this method, so it shows what was read.
    const replace = vi.spyOn(String.prototype, 'replace');
    try {
      // Text built to make a careless pattern slow. Its size alone refuses it, at once.
      for (const content of [
        ['a/'.repeat(1_500_000)],
        [untrusted('a/'.repeat(1_500_000))],
        // No single part is over the limit. Together they are.
        Array.from({ length: 30 }, () => 'eyJaaaa-'.repeat(10_000)),
        Array.from({ length: 30 }, () => untrusted('+a'.repeat(40_000))),
      ]) {
        const started = performance.now();
        const result = provider.prepare(request({ messages: [{ role: 'user', content }] }), roomy);
        expect(result).toEqual({ ok: false, refusal: tooLarge });
        expect(performance.now() - started).toBeLessThan(1000);
      }
      // No pattern was applied to any of those parts. The smallest of them is 80,000 characters.
      const read = replace.mock.contexts.map((text) => String(text).length);
      expect(read.filter((length) => length >= 10_000)).toEqual([]);
    } finally {
      replace.mockRestore();
    }
  });
});

describe('the response', () => {
  it('reports the serving model, tokens, request id and cost in whole micro-dollars', async () => {
    double.enqueue({
      kind: 'success',
      model: 'anthropic/claude-haiku-5.5',
      content: 'Hello there',
      id: 'gen-fixture-1',
      usage: {
        prompt_tokens: 1840,
        completion_tokens: 96,
        prompt_tokens_details: { cached_tokens: 400 },
        cost: 0.0002321,
      },
    });
    expect(await send()).toEqual({
      ok: true,
      result: {
        // An answer is text from outside the platform and keeps that marker.
        output: { kind: 'text', text: { untrusted: true, text: 'Hello there' } },
        finishReason: 'stop',
        modelUsed: 'anthropic/claude-haiku-5.5',
        tokensIn: 1840,
        tokensOut: 96,
        tokensCached: 400,
        costMicros: 233,
        providerRequestId: 'gen-fixture-1',
      },
    });
  });

  it('keeps a result without usage and reports no cost', async () => {
    double.enqueue({ kind: 'success', usage: 'none', model: 'Not A Model Id' });
    const outcome = await send();
    if (!outcome.ok) throw new Error('Expected a result');
    expect(outcome.result).toMatchObject({
      modelUsed: null,
      tokensIn: null,
      tokensOut: null,
      tokensCached: null,
      costMicros: null,
    });
  });

  it('types an answer that does not fit the request and still reports what it cost', async () => {
    const schema = z.strictObject({ priority: z.enum(['urgent', 'normal']) });
    const output = { name: 'verdict', schema };
    double.enqueue(
      { kind: 'success', content: 'not json' },
      { kind: 'success', content: '{"priority":"later"}' },
      { kind: 'success', content: '', finish_reason: 'length' },
      { kind: 'success', content: null, finish_reason: 'content_filter' },
      { kind: 'success', content: '' }
    );
    const reasons = [];
    for (const input of [
      request({ output }),
      request({ output }),
      request(),
      request(),
      request(),
    ]) {
      const outcome = refused(await send(input));
      expect(outcome.charge).toMatchObject({
        sent: true,
        charge: 'reported',
        usage: { costMicros: 232 },
      });
      reasons.push(outcome.refusal);
    }
    expect(reasons).toEqual(
      ['not_json', 'schema', 'truncated', 'filtered', 'empty'].map((reason) => ({
        kind: 'invalid_output',
        reason,
      }))
    );
  });

  it('unwraps outer JSON code fences for structured output only while still refusing invalid JSON', async () => {
    const schema = z.strictObject({ priority: z.enum(['urgent', 'normal']) });
    const output = { name: 'verdict', schema };
    double.enqueue(
      { kind: 'success', content: '```json\n{"priority":"urgent"}\n```' },
      { kind: 'success', content: '  ```JSON\r\n{\r\n  "priority": "normal"\r\n}\r\n```  ' },
      { kind: 'success', content: '```\n{"priority":"urgent"}\n```' },
      // Text mode must keep raw fenced markdown untouched.
      { kind: 'success', content: '```json\n{"priority":"urgent"}\n```' }
    );

    const fenced = await send(request({ output }));
    if (!fenced.ok) throw new Error('Expected fenced json to parse');
    expect(fenced.result.output).toEqual({
      kind: 'object',
      value: { untrusted: true, data: { priority: 'urgent' } },
    });

    const uppercase = await send(request({ output }));
    if (!uppercase.ok) throw new Error('Expected uppercase JSON fence to parse');
    expect(uppercase.result.output).toEqual({
      kind: 'object',
      value: { untrusted: true, data: { priority: 'normal' } },
    });

    const bare = await send(request({ output }));
    if (!bare.ok) throw new Error('Expected bare fence to parse');
    expect(bare.result.output).toEqual({
      kind: 'object',
      value: { untrusted: true, data: { priority: 'urgent' } },
    });

    const textMode = await send(request());
    if (!textMode.ok) throw new Error('Expected text mode result');
    expect(textMode.result.output).toEqual({
      kind: 'text',
      text: { untrusted: true, text: '```json\n{"priority":"urgent"}\n```' },
    });

    // Invalid JSON, unclosed fences, wrong language tags, leading prose, trailing garbage and
    // multiple blocks must still fail closed as not_json.
    for (const bad of [
      'not json',
      '```json\n{"priority":"urgent"}',
      '```json\n{"priority":"urgent"}\n``` trailing',
      'Here is the result:\n```json\n{"priority":"urgent"}\n```',
      '```yaml\n{"priority":"urgent"}\n```',
      '```json\n{"priority":"urgent"}\n```\n```json\n{"priority":"normal"}\n```',
      '```json\n```',
    ]) {
      double.enqueue({ kind: 'success', content: bad });
      const outcome = refused(await send(request({ output })));
      expect(outcome.refusal, bad).toEqual({ kind: 'invalid_output', reason: 'not_json' });
    }
  });

  it('classifies documented refusals by limit source and status without spending', async () => {
    double.enqueue(
      doubleReplies.creditsExhausted(),
      doubleReplies.keyLimit(402),
      doubleReplies.keyLimit(403),
      doubleReplies.inFlightBudget(7),
      doubleReplies.rateLimited(3),
      doubleReplies.noAllowedModel(),
      { kind: 'status', status: 401 },
      { kind: 'status', status: 403, message: 'Blocked by a guardrail' },
      { kind: 'status', status: 400 },
      // The redirect points back at the stand-in, so a followed redirect would be counted below.
      { kind: 'status', status: 302, headers: { location: double.url + '/api/v1/key' } }
    );
    const seen = [];
    for (let index = 0; index < 10; index += 1) {
      const outcome = refused(await send());
      expect(outcome.charge).toEqual({ sent: true, charge: 'none' });
      if (outcome.refusal.kind !== 'provider_error') throw new Error('Expected a provider error');
      seen.push([outcome.refusal.class, outcome.refusal.status, outcome.refusal.retryAfterMs]);
    }
    expect(seen).toEqual([
      ['payment_required', 402, null],
      ['limit_reached', 402, null],
      ['limit_reached', 403, null],
      ['in_flight_budget', 402, 7000],
      ['rate_limited', 429, 3000],
      ['no_allowed_model', 404, null],
      ['unauthorized', 401, null],
      ['forbidden', 403, null],
      ['bad_request', 400, null],
      ['malformed', 302, null],
    ]);
    // A redirect is never followed.
    expect(double.calls).toHaveLength(10);
  });

  it('keeps the charge unknown when a provider may have started work before it failed', async () => {
    // OpenRouter documents that prompt processing can be charged without an answer.
    double.enqueue(
      { kind: 'status', status: 503, headers: { 'retry-after': '120' } },
      { kind: 'body', status: 500, body: 'unexpected' },
      { kind: 'status', status: 502, metadata: { error_type: 'provider_unavailable' } },
      { kind: 'status', status: 408 },
      { kind: 'status', status: 504 }
    );
    const seen = [];
    for (let index = 0; index < 5; index += 1) {
      const outcome = refused(await send());
      expect(outcome.charge).toEqual({ sent: true, charge: 'unknown' });
      if (outcome.refusal.kind !== 'provider_error') throw new Error('Expected a provider error');
      seen.push([outcome.refusal.class, outcome.refusal.status, outcome.refusal.retryAfterMs]);
    }
    expect(seen).toEqual([
      ['unavailable', 503, 120_000],
      ['unavailable', 500, null],
      ['unavailable', 502, null],
      ['unavailable', 408, null],
      ['unavailable', 504, null],
    ]);
  });

  it('keeps the charge unknown when a sent request ends without a usable answer', async () => {
    const unknown = { sent: true, charge: 'unknown' };
    const error = (kind: string) => ({
      kind: 'provider_error',
      class: kind,
      status: null,
      retryAfterMs: null,
    });
    double.enqueue({ kind: 'malformed' });
    expect(refused(await send())).toEqual({
      ok: false,
      refusal: { ...error('malformed'), status: 200 },
      charge: unknown,
    });
    double.enqueue({ kind: 'disconnect' });
    expect(refused(await send())).toEqual({
      ok: false,
      refusal: { ...error('disconnected'), status: 200 },
      charge: unknown,
    });
    double.enqueue({ kind: 'hang' });
    expect(refused(await send(request({ timeoutMs: 150 })))).toEqual({
      ok: false,
      refusal: error('timeout'),
      charge: unknown,
    });
    double.enqueue({ kind: 'hang' });
    const stop = new AbortController();
    setTimeout(() => stop.abort(), 50);
    expect(refused(await send(request(), triage, stop.signal))).toEqual({
      ok: false,
      refusal: error('aborted'),
      charge: unknown,
    });
    double.enqueue({
      kind: 'body',
      body: { id: 'gen-fixture', error: { code: 502, message: 'Provider failed' } },
    });
    expect(refused(await send())).toEqual({
      ok: false,
      refusal: { ...error('generation_error'), status: 200 },
      charge: unknown,
    });
    double.enqueue({ kind: 'body', body: { id: 'gen-fixture', choices: [] } });
    expect(refused(await send()).refusal).toEqual({ ...error('malformed'), status: 200 });
    double.enqueue({ kind: 'success', content: 'x'.repeat(5 * 1024 * 1024) });
    expect(refused(await send())).toEqual({
      ok: false,
      refusal: { ...error('too_large'), status: 200 },
      charge: unknown,
    });
  });

  it('reports the usage of a generation that failed part way', async () => {
    double.enqueue({
      kind: 'body',
      body: {
        id: 'gen-fixture-2',
        model: 'openai/gpt-6-luna',
        choices: [
          {
            finish_reason: 'error',
            message: { role: 'assistant', content: 'partial' },
            error: {
              code: 502,
              message: 'Provider disconnected',
              metadata: { error_type: 'provider_unavailable' },
            },
          },
        ],
        usage: { prompt_tokens: 20, completion_tokens: 3, total_tokens: 23, cost: 0.00001 },
      },
    });
    expect(refused(await send())).toEqual({
      ok: false,
      refusal: {
        kind: 'provider_error',
        class: 'generation_error',
        status: 200,
        retryAfterMs: null,
      },
      charge: {
        sent: true,
        charge: 'reported',
        usage: {
          modelUsed: 'openai/gpt-6-luna',
          tokensIn: 20,
          tokensOut: 3,
          tokensCached: null,
          costMicros: 10,
          providerRequestId: 'gen-fixture-2',
        },
      },
    });
  });

  it('reports a request that never left as unsent', async () => {
    const port = double.port;
    await double.close();
    const closed = openRouterProvider({
      env: {
        PANOPTES_OPENROUTER_KEY_FILE: keyFile,
        PANOPTES_OPENROUTER_BASE_URL: 'http://127.0.0.1:' + String(port),
      },
    });
    const preparation = closed.prepare(request(), triage);
    if (!preparation.ok) throw new Error('Expected a prepared call');
    expect(refused(await preparation.call.send())).toEqual({
      ok: false,
      refusal: { kind: 'provider_error', class: 'unreachable', status: null, retryAfterMs: null },
      charge: { sent: false },
    });
    expect(await closed.keyStatus()).toEqual({ ok: false, error: 'unreachable' });
    double = await startOpenRouterDouble();
  });
});

describe('the key check', () => {
  it('reads the limit and usage of the key in whole micro-dollars and nothing else', async () => {
    double.key = {
      ...double.key,
      limit: 100,
      limit_reset: 'monthly',
      usage_monthly: 12.3456789,
      usage_daily: 0.25,
    };
    const status = await provider.keyStatus();
    expect(status).toEqual({
      ok: true,
      limitMicros: 100_000_000,
      limitReset: 'monthly',
      usageMonthMicros: 12_345_679,
      usageDayMicros: 250_000,
    });
    expect(double.calls[0]).toMatchObject({ method: 'GET', path: '/api/v1/key', authorized: true });
    double.key = { ...double.key, limit: null, limit_reset: null, limit_remaining: null };
    expect(await provider.keyStatus()).toMatchObject({
      ok: true,
      limitMicros: null,
      limitReset: null,
    });
    double.key = { ...double.key, limit_reset: 'yearly' };
    expect(await provider.keyStatus()).toMatchObject({ ok: true, limitReset: null });
  });

  it('does not follow a redirect with the key', async () => {
    double.enqueueKey({
      kind: 'status',
      status: 302,
      headers: { location: double.url + '/api/v1/key' },
    });
    expect(await provider.keyStatus()).toEqual({ ok: false, error: 'malformed' });
    expect(double.calls).toHaveLength(1);
  });

  it('types a failed check', async () => {
    double.enqueueKey(
      { kind: 'status', status: 401 },
      { kind: 'status', status: 403 },
      doubleReplies.rateLimited(5),
      { kind: 'status', status: 503 },
      { kind: 'malformed' },
      { kind: 'body', body: { data: { usage_monthly: 'much' } } },
      { kind: 'body', body: { data: { usage_monthly: -1, usage_daily: 0 } } },
      { kind: 'disconnect' }
    );
    const errors = [];
    for (let index = 0; index < 8; index += 1) {
      const status = await provider.keyStatus();
      expect(JSON.stringify(status)).not.toContain(FAKE_KEY);
      errors.push(status.ok ? 'ok' : status.error);
    }
    expect(errors).toEqual([
      'unauthorized',
      'forbidden',
      'rate_limited',
      'unavailable',
      'malformed',
      'malformed',
      'malformed',
      'unreachable',
    ]);
    double.enqueueKey({ kind: 'hang' });
    expect(await provider.keyStatus(AbortSignal.timeout(100))).toEqual({
      ok: false,
      error: 'timeout',
    });
  });
});

describe('the stand-in', () => {
  it('listens on a chosen loopback port and refuses a port in use', async () => {
    const port = double.port;
    await expect(startOpenRouterDouble({ port })).rejects.toMatchObject({ code: 'EADDRINUSE' });
    await double.close();
    double = await startOpenRouterDouble({ port });
    expect(double.url).toBe('http://127.0.0.1:' + String(port));
    expect(await provider.keyStatus()).toMatchObject({ ok: true });
  });
});
