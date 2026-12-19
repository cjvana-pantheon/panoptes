import { describe, expect, it } from 'vitest';
import { DEPENDABOT_STATES } from '@panoptes/core/providers';
import { untrusted } from '@panoptes/core/untrusted';
import { alertHistory, alertSelection, alertsSchema } from './dependabot-schema.js';

const source = 'provider-dependabot-0123456789abcdef';
const saved = {
  number: 17,
  state: 'fixed',
  package_name: untrusted('sample-ui'),
  ecosystem: untrusted('npm'),
  manifest_path: untrusted('apps/demo/package.json'),
  severity: 'medium',
  created_at: '2026-01-01T00:00:00.000Z',
  updated_at: '2026-02-01T00:00:00.000Z',
  last_seen_at: '2026-02-02T00:00:00.000Z',
  missing: false,
  finding_id: null,
};
const counts = { total: 8, open: 1, fixed: 2, dismissed: 1, auto_dismissed: 4, missing: 1 };
const response = { items: [saved], counts, next_cursor: 'YWJj', last_ok_at: saved.last_seen_at };

describe('saved GitHub alerts', () => {
  it('requires the import time from the alert read and allows a pending feed only without data', () => {
    const empty = {
      counts: { total: 0, open: 0, fixed: 0, dismissed: 0, auto_dismissed: 0, missing: 0 },
      items: [],
      next_cursor: null,
    };
    expect(alertsSchema.safeParse(empty).success).toBe(false);
    expect(alertsSchema.parse({ ...empty, last_ok_at: null }).last_ok_at).toBeNull();
    expect(alertsSchema.parse({ ...empty, last_ok_at: saved.last_seen_at }).last_ok_at).toBe(
      saved.last_seen_at
    );
    for (const last_ok_at of [null, 'tomorrow', 42]) {
      expect(alertsSchema.safeParse({ ...response, last_ok_at }).success).toBe(false);
    }
  });

  it('keeps the total and missing subset independent of the page', () => {
    expect(alertsSchema.parse(response)).toEqual(response);
    expect(alertsSchema.parse({ ...response, items: [], next_cursor: null }).counts).toEqual(
      counts
    );
    for (const invalid of [{ missing: 9 }, { fixed: -1 }, { total: 9 }, { open: '1' }]) {
      expect(
        alertsSchema.safeParse({ ...response, counts: { ...counts, ...invalid } }).success
      ).toBe(false);
    }
  });

  it('accepts projected external text and rejects unmarked fields, unsafe destinations and invalid records', () => {
    const alert = alertsSchema.shape.items.element;
    expect(
      alert.parse({ ...saved, package_name: untrusted('<b>Example</b>') }).package_name.text
    ).toBe('<b>Example</b>');
    for (const invalid of [
      { number: 0 },
      { state: 'unknown' },
      { severity: 'info' },
      { package_name: 'sample' },
      { ecosystem: { text: 'npm', untrusted: false } },
      { manifest_path: untrusted('../example') },
      { updated_at: 'soon' },
      { last_seen_at: null },
      { missing: 1 },
      { finding_id: 'https://example.test/' },
    ]) {
      expect(alert.safeParse({ ...saved, ...invalid }).success).toBe(false);
    }
    for (const next_cursor of ['', 'invalid?', 'x'.repeat(513)]) {
      expect(alertsSchema.safeParse({ ...response, next_cursor }).success).toBe(false);
    }
  });

  it('keeps each feed, filter and page in browser history and rejects unrelated or malformed state', () => {
    for (const state of ['all', ...DEPENDABOT_STATES] as const) {
      const selection = { source, state, pages: ['abc-123', 'YWJj'] };
      expect(alertSelection(alertHistory(selection))).toEqual(selection);
    }
    const route = alertHistory({ source, state: 'open', pages: [] });
    for (const invalid of [
      { origin: 'work' },
      { alertSource: 'provider-dependabot' },
      { alertSource: source.replace('dependabot', 'netlify') },
      { alertSource: source + '0' },
      { alertState: 'active' },
      { alertPages: '[1]' },
      { alertPages: 'not JSON' },
      { alertPages: '[""]' },
      { alertPages: '["invalid!"]' },
      { alertPages: JSON.stringify(['x'.repeat(513)]) },
      { extra: 'ignored' },
    ]) {
      expect(alertSelection({ ...route, ...invalid })).toBeNull();
    }
    expect(alertSelection(null)).toBeNull();
  });
});
