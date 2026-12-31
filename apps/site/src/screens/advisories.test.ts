import { describe, expect, it } from 'vitest';
import { supplyFlags } from './advisories.js';

const facts = {
  outcome: 'ok' as const,
  not_run_class: null,
  yanked: false,
  removed: null,
  deprecated: null,
  install_script: false,
};
const outside = (text: string) => ({ untrusted: true as const, text });
const names = (item: Parameters<typeof supplyFlags>[0]) =>
  supplyFlags(item).flags.map((flag) => flag.text);

describe('supply chain registry flags', () => {
  // The six classes registry_versions accepts (0059_scanner_intel_supply_images.sql).
  it.each([
    ['unreachable', 'Registry unreachable'],
    ['http_error', 'Registry returned an error'],
    ['too_large', 'Registry answer too large'],
    ['malformed', 'Registry answer not readable'],
    ['not_found', 'Not found in the registry'],
    ['rate_limited', 'Rate limited'],
  ])('shows a failed read (%s) as Not run with its reason, never Clean', (cls, reason) => {
    // storeNotRun writes no facts for a package it never managed to read.
    const item = {
      ...facts,
      outcome: 'not_run' as const,
      not_run_class: cls,
      install_script: null,
    };
    expect(supplyFlags(item)).toEqual({ flags: [{ text: 'Not run', tone: 'warn' }], reason });
  });

  it('keeps the older facts of a package whose latest read failed', () => {
    const stale = { ...facts, outcome: 'not_run' as const, not_run_class: 'unreachable' };
    expect(names({ ...stale, yanked: true })).toEqual(['Not run', 'Yanked']);
    expect(
      names({
        ...stale,
        removed: 'security_placeholder',
        deprecated: outside('Use another package'),
        install_script: true,
      })
    ).toEqual(['Not run', 'Security placeholder', 'Deprecated', 'Install script']);
  });

  it('is neutral when no reason was recorded and readable when the class is new', () => {
    const item = { ...facts, outcome: 'not_run' as const };
    expect(supplyFlags(item)).toEqual({
      flags: [{ text: 'Not run', tone: 'neutral' }],
      reason: null,
    });
    expect(supplyFlags({ ...item, not_run_class: 'new_class' }).reason).toBe('New class');
  });

  it('says Clean only for a completed read with no flags', () => {
    expect(supplyFlags(facts)).toEqual({ flags: [{ text: 'Clean', tone: 'go' }], reason: null });
    expect(names({ ...facts, yanked: true })).toEqual(['Yanked']);
    expect(names({ ...facts, install_script: true })).toEqual(['Install script']);
  });
});
