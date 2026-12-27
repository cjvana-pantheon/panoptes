import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { afterEach, expect, it, vi } from 'vitest';
import { emptyPlan, planStatus, type PlanStatus } from '@panoptes/core/chatgpt';
import { createApi } from '../api.js';
import { captureComputer, forgetComputer, pendingComputer } from '../connection.js';
import {
  PERSONAL_DRAFT_PROVIDERS,
  buildInvestigatorCommand,
  isValidDraftModelInput,
} from './personal-usage.js';
import { PlanPanel } from './plan.js';

const attempt = '8cbd1051-a62b-4c3b-9ddc-c6db4a5d0c31';
const prompt = { attempt, expires: '2099-01-01T12:00:00.000Z' };
const local = { ...emptyPlan, available: true };
const connected: PlanStatus = {
  ...local,
  direct: true,
  profile: attempt,
  remaining: 81,
  model: 'example-small',
  models: [{ slug: 'example-small', name: 'Example small' }],
};
const device: PlanStatus = {
  ...local,
  mode: 'device',
  login: {
    ...prompt,
    mode: 'device',
    code: 'ABCD-1234',
    authorize: 'https://auth.openai.com/codex/device',
  },
};
function markup(
  value: PlanStatus | null,
  enabled = false,
  pendingEdit = false,
  reserve: number | null = 25
) {
  return renderToStaticMarkup(
    createElement(PlanPanel, {
      plan: { value, busy: false, working: null, failure: '', send: vi.fn(), check: vi.fn() },
      revision: reserve === null ? null : 2,
      enabled,
      reserve,
      paired: false,
      pendingEdit,
    })
  );
}

afterEach(() => {
  forgetComputer();
  vi.unstubAllGlobals();
});

it('renders no direct action on an installation without Codex and one optional sign-in on an available one', () => {
  expect(markup(emptyPlan)).toBe('');
  expect(markup(null)).toContain('Checking personal draft connection');
  expect(markup(local)).toContain('ChatGPT Codex (optional)');
  expect(markup(local)).toContain('Sign in with ChatGPT');
  expect(markup(local)).toContain('data-variant="secondary"');
  expect(markup(local)).not.toContain('data-variant="primary"');
  expect(markup(local, false, true)).toContain('Save or discard');
  expect(markup(connected)).not.toContain('Sign in with ChatGPT');
  expect(markup(connected)).toContain('Sign out of ChatGPT');
  expect(markup(connected)).toContain('81% remaining');
  expect(markup(connected)).toContain('Reserve 25%');
  expect(markup(connected, true)).toContain('Pause drafts before changing the model');
});

it('keeps a missing reserve distinct from an explicit zero', () => {
  const unknown = markup(connected, false, false, null);
  expect(unknown).toContain('81% remaining');
  expect(unknown).toContain('Reserve unavailable');
  expect(unknown).not.toContain('Reserve 0%');
  expect(unknown).not.toContain('role="meter"');
  expect(unknown).not.toContain('data-held=');
  const zero = markup(connected, false, false, 0);
  expect(zero).toContain('aria-valuetext="81% remaining. Reserve 0%."');
  expect(zero).toContain('data-held="false"');
  expect(markup({ ...connected, remaining: 0 }, false, false, 0)).toContain('data-held="true"');
});

it('requires an intentional choice even if a previously missing model returns', () => {
  const state = { ...connected, problem: 'model' } as const;
  const held = markup(state, true);
  expect(held).toContain('Drafts are on hold');
  expect(held).toContain('Pause drafts, then choose a model');
  expect(held).not.toContain('Using ChatGPT plan');
  expect(markup(state)).toContain('Choose a model before you enable drafts');
  const missing = { ...state, models: [] };
  expect(markup(missing)).toContain('Your draft model is unavailable.');
  expect(markup(missing, true)).toContain('Pause drafts, then choose Retry connection');
  expect(markup(missing)).not.toContain('No eligible model');
  expect(markup({ ...missing, model: null })).toContain('No eligible model');
});

it('only gives a sign-out warning for a disconnected profile after an unconfirmed logout', () => {
  const active = { ...connected, problem: 'remote' } as const;
  expect(markup(active, true)).toContain('Pause drafts, then choose Retry connection');
  expect(markup(active)).toContain('Codex did not say why the request failed');
  expect(markup(active)).not.toContain('remote sign-out');
  expect(markup({ ...local, notice: 'remote' })).not.toContain('remote sign-out');
  expect(markup({ ...local, problem: 'remote' })).toContain('could not confirm remote sign-out');
});

it('does not expose the attempt in markup and removes expired code and link', () => {
  const ready = markup(device);
  expect(ready).toContain('One-time code');
  expect(ready).toContain('Open device sign-in');
  expect(ready).not.toContain(attempt);
  const expired = markup({
    ...device,
    login: {
      ...prompt,
      mode: 'device',
      code: 'ABCD-1234',
      authorize: 'https://auth.openai.com/codex/device',
      expires: '2000-01-01T00:00:00.000Z',
    },
  });
  expect(expired).toContain('This sign-in has expired');
  expect(expired).not.toContain('ABCD-1234');
  expect(expired).not.toContain('Open device sign-in');
});

it('rejects untrusted or malformed sign-in destinations at the client contract', () => {
  for (const authorize of [
    'http://auth.openai.com/',
    'https://example.test/',
    'https://auth.openai.com.example.test/',
    'https://auth.openai.com/#fragment',
  ]) {
    expect(
      planStatus.safeParse({ ...local, login: { ...prompt, mode: 'browser', authorize } }).success
    ).toBe(false);
  }
  expect(
    planStatus.safeParse({
      ...device,
      login: { ...device.login, authorize: 'https://auth.openai.com/other' },
    }).success
  ).toBe(false);
  expect(
    planStatus.safeParse({ ...device, login: { ...device.login, code: 'malformed code' } }).success
  ).toBe(false);
});

it('keeps all login actions outside capability analytics and sends only plan commands to the local desk', async () => {
  const onTaskStart = vi.fn();
  const request = vi.fn<typeof fetch>(() => Promise.resolve(Response.json(device)));
  vi.stubGlobal('fetch', request);
  const api = createApi({ onTaskStart, onUnauthenticated: vi.fn() });
  for (const action of [
    { action: 'status' },
    { action: 'start', revision: 2 },
    { action: 'complete', attempt },
    { action: 'cancel', attempt },
  ] as const) {
    await api.chatgpt(action);
    expect(request.mock.calls.at(-1)?.[0]).toBe('/api/v1/chatgpt');
    expect(request.mock.calls.at(-1)?.[1]?.body).toBe(JSON.stringify(action));
  }
  expect(onTaskStart).not.toHaveBeenCalled();
});

it('accepts only an explicit local CLI pairing and clears it on cancellation or navigation', () => {
  const fingerprint = 'a'.repeat(64);
  const fragment = '#connect=' + fingerprint + '.Local123.41412';
  captureComputer('/investigations', fragment);
  expect(pendingComputer()).toEqual({ fingerprint, prefix: 'Local123', port: 41412 });
  forgetComputer();
  expect(pendingComputer()).toBeNull();
  captureComputer('/investigations', fragment);
  captureComputer('/other', fragment);
  expect(pendingComputer()).toBeNull();
  for (const value of [
    '#return=invalid',
    fragment + '.trailing',
    fragment.replace('41412', '0042'),
    fragment.replace('41412', '99999'),
  ]) {
    captureComputer('/investigations', value);
    expect(pendingComputer()).toBeNull();
  }
});

it('builds provider-agnostic local investigator commands across all 8 providers and rejects unsafe model characters', () => {
  expect(PERSONAL_DRAFT_PROVIDERS.map((p) => p.id)).toEqual([
    'openrouter',
    'anthropic',
    'openai',
    'gemini',
    'ollama',
    'llamacpp',
    'litellm',
    'codex',
  ]);
  const env = 'PANOPTES_INVESTIGATOR_ORIGIN=http://127.0.0.1:58080';
  expect(buildInvestigatorCommand(env, '--connect', 'openrouter')).toBe(
    env + ' pnpm investigator --connect --provider openrouter'
  );
  expect(
    buildInvestigatorCommand(env, '--connect', 'anthropic', 'anthropic/claude-sonnet-5.5')
  ).toBe(
    env + ' pnpm investigator --connect --provider anthropic --model anthropic/claude-sonnet-5.5'
  );
  expect(buildInvestigatorCommand(env, '--watch', 'ollama', 'llama3.2')).toBe(
    env + ' pnpm investigator --watch --provider ollama --model llama3.2'
  );
  expect(buildInvestigatorCommand(env, '--connect', 'llamacpp', 'llamacpp/default')).toBe(
    env + ' pnpm investigator --connect --provider llamacpp --model llamacpp/default'
  );
  expect(buildInvestigatorCommand(env, '--connect', 'litellm', 'litellm/review-standard')).toBe(
    env +
      ' PANOPTES_LITELLM_ALLOWED_HOSTS=gateway.example.com pnpm investigator --connect --provider litellm --litellm-url https://gateway.example.com --model litellm/review-standard'
  );
  expect(isValidDraftModelInput('claude-opus-5@default', 'litellm')).toBe(true);
  expect(isValidDraftModelInput('claude-opus-5@default', 'anthropic')).toBe(false);
  expect(isValidDraftModelInput('review; whoami', 'litellm')).toBe(false);
  expect(buildInvestigatorCommand(env, '--connect', 'codex', 'ignored-model')).toBe(
    env + ' pnpm investigator --connect --provider codex'
  );
  // Shell metacharacters are rejected and never interpolated into the copyable command.
  expect(isValidDraftModelInput('anthropic/claude-sonnet-5.5')).toBe(true);
  expect(isValidDraftModelInput('model; rm -rf /')).toBe(false);
  expect(buildInvestigatorCommand(env, '--connect', 'openai', 'gpt-6; whoami')).toBe(
    env + ' pnpm investigator --connect --provider openai'
  );
});
