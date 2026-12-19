import { describe, expect, it } from 'vitest';
import {
  DEFAULT_MODEL_PROFILES,
  MODEL_CALL_TIMEOUT_MAX_MS,
  MODEL_CAP_MAX_MICROS,
  MODEL_MONTHLY_CAP_DEFAULT_MICROS,
  MODEL_PROFILES,
  MODEL_RESERVATION_TTL_MS,
  dollarsToMicros,
  effectiveModelProfiles,
  microsToDollarText,
  modelCallBoundMicros,
  modelHoldReleasesSchema,
  modelProfileOverridesSchema,
  modelProfileSettingsSchema,
  untrustedModelJson,
  untrustedModelObject,
} from './models.js';
import { untrustedTextSchema } from './untrusted.js';

const triage = DEFAULT_MODEL_PROFILES.triage;

describe('model provider contracts', () => {
  it('bounds a call from its body size and output limit, rounding up to a whole micro-dollar', () => {
    const profile = { ...triage, input_price_micros: 2_000_000, output_price_micros: 8_000_000 };
    // 1000 bytes at $2 per million with the 1.25 cache write factor, plus 1500 tokens at $8.
    expect(modelCallBoundMicros(profile, 1000, 1500)).toBe(2500 + 12_000);
    expect(modelCallBoundMicros(profile, 1, 1)).toBe(11);
    expect(modelCallBoundMicros(profile, 0, 1)).toBe(8);
    const large = { ...profile, input_price_micros: 1_000_000_000 };
    expect(modelCallBoundMicros(large, 4 * 1024 * 1024, 1)).toBe(5_242_880_008);
    for (const [bytes, tokens] of [
      [-1, 1],
      [1.5, 1],
      [1, 0],
      [1, 1.5],
      [Number.NaN, 1],
      [1, Number.POSITIVE_INFINITY],
    ] as const)
      expect(() => modelCallBoundMicros(profile, bytes, tokens)).toThrow(RangeError);
  });

  it('ships a valid default for every profile and pins the profiles that carry code or evidence', () => {
    expect(Object.keys(DEFAULT_MODEL_PROFILES).sort()).toEqual([...MODEL_PROFILES].sort());
    for (const name of MODEL_PROFILES) {
      const profile = DEFAULT_MODEL_PROFILES[name];
      expect(modelProfileSettingsSchema.parse(profile), name).toEqual(profile);
      expect(new Set(profile.models).size, name).toBe(profile.models.length);
    }
    expect(DEFAULT_MODEL_PROFILES.triage).toMatchObject({ router: 'auto', cost_tier: 'low' });
    expect(DEFAULT_MODEL_PROFILES.search).toMatchObject({ router: 'auto', cost_tier: 'low' });
    for (const name of ['unit_rank', 'investigation', 'audit_review'] as const)
      expect(DEFAULT_MODEL_PROFILES[name].router, name).toBe('pinned');
    expect(DEFAULT_MODEL_PROFILES.investigation.models.length).toBeGreaterThan(1);
    expect(DEFAULT_MODEL_PROFILES.audit_review.models.length).toBeGreaterThan(1);
  });

  it('accepts only exact model ids, bounded prices and a positive call cap', () => {
    const valid = modelProfileSettingsSchema.safeParse(triage);
    expect(valid.success).toBe(true);
    for (const change of [
      { models: [] },
      { models: ['openrouter/auto'] },
      { models: ['anthropic/*'] },
      { models: ['~anthropic/claude-sonnet-latest'] },
      { models: ['no-slash'] },
      { models: [triage.models[0], triage.models[0]] },
      { models: Array.from({ length: 9 }, (_, index) => 'vendor/model-' + String(index)) },
      { router: 'manual' },
      { cost_tier: 'max' },
      { input_price_micros: 0 },
      { output_price_micros: 1_000_000_001 },
      { call_cap_micros: 0 },
      { call_cap_micros: 1.5 },
      { extra: true },
    ])
      expect(
        modelProfileSettingsSchema.safeParse({ ...triage, ...change }).success,
        JSON.stringify(change)
      ).toBe(false);
  });

  it('replaces a whole profile with its override and keeps the other defaults', () => {
    const override = { ...triage, router: 'pinned' as const, call_cap_micros: 7 };
    const profiles = effectiveModelProfiles({ triage: override });
    expect(profiles.triage).toEqual(override);
    expect(profiles.search).toEqual(DEFAULT_MODEL_PROFILES.search);
    expect(effectiveModelProfiles({})).toEqual(DEFAULT_MODEL_PROFILES);
    expect(modelProfileOverridesSchema.safeParse({ unknown_profile: triage }).success).toBe(false);
    expect(modelProfileOverridesSchema.safeParse({ triage: { router: 'auto' } }).success).toBe(
      false
    );
  });

  it('converts provider dollars to whole micro-dollars upward and writes prices as decimal text', () => {
    expect(dollarsToMicros(0.000232)).toBe(232);
    expect(dollarsToMicros(0.1 + 0.2)).toBe(300_000);
    expect(dollarsToMicros(0.0000001)).toBe(1);
    expect(dollarsToMicros(0)).toBe(0);
    expect(dollarsToMicros(5000)).toBe(2_000_000_000);
    for (const bad of [-1, Number.NaN, Number.POSITIVE_INFINITY, '1', null, undefined])
      expect(dollarsToMicros(bad)).toBeNull();
    expect(microsToDollarText(2_000_000)).toBe('2');
    expect(microsToDollarText(500_000)).toBe('0.5');
    expect(microsToDollarText(1)).toBe('0.000001');
    expect(microsToDollarText(12_345_600)).toBe('12.3456');
    expect(() => microsToDollarText(-1)).toThrow(RangeError);
  });

  it('keeps a reservation alive for longer than the longest call', () => {
    expect(MODEL_RESERVATION_TTL_MS).toBeGreaterThan(MODEL_CALL_TIMEOUT_MAX_MS);
  });

  it('makes one hundred dollars a month the highest cap', () => {
    expect(MODEL_CAP_MAX_MICROS).toBe(100_000_000);
    expect(MODEL_MONTHLY_CAP_DEFAULT_MICROS).toBe(MODEL_CAP_MAX_MICROS);
    expect(
      modelProfileSettingsSchema.safeParse({ ...triage, call_cap_micros: 100_000_001 }).success
    ).toBe(false);
  });

  it('reads hold releases as a time per known profile', () => {
    const at = '2026-12-05T12:00:00.000Z';
    expect(modelHoldReleasesSchema.parse({ triage: at })).toEqual({ triage: at });
    expect(modelHoldReleasesSchema.parse({})).toEqual({});
    for (const bad of [{ other: at }, { triage: 'yesterday' }, { triage: 5 }])
      expect(modelHoldReleasesSchema.safeParse(bad).success, JSON.stringify(bad)).toBe(false);
  });

  it('bridges an untrusted model object into marked untrusted JSON text', () => {
    const answer = untrustedModelObject({ summary: 'Observed export burst', count: 2 });
    const bridged = untrustedModelJson(answer);
    expect(untrustedTextSchema.parse(bridged)).toEqual({
      untrusted: true,
      text: JSON.stringify(answer.data),
    });
  });
});
