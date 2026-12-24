// The operator guide states the shipped defaults. Keep its table and figures equal to the code.
import { readFileSync } from 'node:fs';
import {
  DEFAULT_MODEL_PROFILES,
  MODEL_CAP_MAX_MICROS,
  MODEL_DAILY_CAP_DEFAULT_MICROS,
  MODEL_MONTHLY_CAP_DEFAULT_MICROS,
  MODEL_PROFILES,
  microsToDollarText,
} from '@panoptes/core';
import { expect, it } from 'vitest';
import { OPENROUTER_API } from '../packages/models/src/index.js';

const read = (path: string) => readFileSync(new URL('../' + path, import.meta.url), 'utf8');
const guide = read('docs/models.md');
const dollars = (micros: number) => {
  const text = microsToDollarText(micros);
  const padded = /^\d+[.]\d$/.test(text) ? text + '0' : text;
  return padded + (padded === '1' ? ' dollar' : ' dollars');
};

it('documents every default profile as shipped', () => {
  for (const name of MODEL_PROFILES) {
    const profile = DEFAULT_MODEL_PROFILES[name];
    const row = guide.split('\n').find((line) => line.startsWith('| `' + name + '`'));
    const cells = (row ?? '').split('|').map((cell) => cell.trim());
    expect(cells.slice(1, 8), name).toEqual([
      '`' + name + '`',
      profile.router === 'auto' ? 'Auto' : 'Pinned',
      profile.models.map((model) => '`' + model + '`').join(', '),
      profile.cost_tier,
      dollars(profile.input_price_micros),
      dollars(profile.output_price_micros),
      dollars(profile.call_cap_micros),
    ]);
  }
});

it('documents the default caps, the fixed endpoint and the Auto caveat with its source', () => {
  expect(guide).toContain('`' + String(MODEL_MONTHLY_CAP_DEFAULT_MICROS) + '` (100 dollars)');
  expect(guide).toContain('`' + String(MODEL_DAILY_CAP_DEFAULT_MICROS) + '` (10 dollars)');
  // The ceiling the validator and the database enforce, and the one way a hold ends.
  expect(guide).toContain('It cannot be set above `' + String(MODEL_CAP_MAX_MICROS) + '`.');
  expect(guide).toContain('`models.settings_set` with `"release_holds": ["triage"]`');
  expect(guide).toContain('`' + OPENROUTER_API + '/chat/completions`');
  expect(guide).toContain('`GET ' + OPENROUTER_API + '/key`');
  expect(guide).toContain(
    '> "Your guardrails and provider settings narrow the pool, not the decision model: the ' +
      'default decision model runs on OpenRouter\'s own key, outside those settings."'
  );
  expect(guide).toContain('(https://openrouter.ai/docs/guides/routing/routers/auto-router)');
});

it('keeps workstation runner and installation model credentials separate', () => {
  for (const [path, kept, added] of [
    [
      'AGENTS.md',
      "Keep personal workstation runner credentials (API keys, local Ollama, local llama.cpp, LiteLLM gateway keys/helpers, or optional ChatGPT Codex sign-in) on the operator's workstation.",
      'is an installation credential held in a server-side secret file and is off by default',
    ],
    [
      'docs/investigations.md',
      'No ChatGPT Codex account is required.',
      'Server-side model keys are separate installation credentials, off by default, and personal workstation runners never use them.',
    ],
    [
      'docs/shared-access.md',
      'Personal runner credentials stay on the paired computer.',
      'credentials live in `0400` secret files or the AES-256-GCM encrypted vault, start off by default, and belong to no person',
    ],
    [
      'docs/configuration.md',
      'keep their credentials on the operator',
      'Panoptes supports all 7 providers (**OpenRouter**, **Anthropic**, **OpenAI**, **Google Gemini**, **local Ollama**, **local llama.cpp**, and **LiteLLM AI Gateway**).',
    ],
  ] as const) {
    const text = read(path);
    expect(text, path).toContain(kept);
    expect(text, path).toContain(added);
  }
  expect(read('AGENTS.md')).toContain('Do not add paid fallbacks');
});
