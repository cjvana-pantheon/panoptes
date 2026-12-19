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

it('keeps the personal plan rule and adds the installation key beside it', () => {
  for (const [path, kept, added] of [
    [
      'AGENTS.md',
      'Keep personal plan credentials with the local Codex client.',
      'is an installation credential held in a server-side secret file and is off by default',
    ],
    [
      'docs/investigations.md',
      'Neither path needs an OpenAI API key.',
      'is a separate installation credential, off by default, and personal Codex drafts never use it',
    ],
    [
      'docs/shared-access.md',
      'Personal plan access stays on the paired computer.',
      'is an installation credential held in a server-side secret file, off by default',
    ],
    [
      'docs/configuration.md',
      'There is no API key setting for account-based [case drafts](./investigations.md).',
      'The only model credential the installation accepts is the optional OpenRouter key file',
    ],
  ] as const) {
    const text = read(path);
    expect(text, path).toContain(kept);
    expect(text, path).toContain(added);
  }
  expect(read('AGENTS.md')).toContain('Do not add paid fallbacks');
});
