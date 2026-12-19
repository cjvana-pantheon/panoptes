import { it, expect } from 'vitest';
import { localInputValue } from '../format.js';
import {
  describeDraft,
  editableView,
  unpackView,
  windowInstants,
  type ViewDraft,
} from './views-model.js';

const now = new Date('2026-01-23T16:54:32Z');
const fixed = { since: '2026-01-10T10:01', until: '2026-01-12T10:01' };
const search: ViewDraft = {
  kind: 'search',
  draft: {
    ...fixed,
    actorKind: 'user',
    actorId: 'Operator',
    source: 'demo',
    action: 'export',
    address: '192.0.2.1',
  },
};
const hunt: ViewDraft = {
  kind: 'hunt',
  draft: {
    ...fixed,
    actorKind: 'admin',
    outcome: 'failure',
    source: 'demo',
    action: 'sign_in_failed',
    bucket: 'hour',
    groups: ['country', 'source'],
    limit: '23',
  },
};
function valid(input: ViewDraft, period: string) {
  const r = describeDraft(input, period);
  if (!r.ok) throw new Error(r.message);
  return r.definition;
}

it('preserves search and aggregation settings across JSON while keeping fixed dates unchanged', () => {
  for (const selection of [search, hunt]) {
    const definition = valid(selection, 'fixed');
    const parsed = unpackView(selection.kind, JSON.stringify(definition));
    expect(editableView(parsed, now)).toEqual(selection);
    expect(editableView(parsed, new Date('2026-07-01T10:00:00Z'))).toEqual(selection);
  }
});
it('previews rolling windows and resolves them again at load with exact elapsed time', () => {
  const definition = valid(search, '1440');
  expect(definition.window).toEqual({ type: 'relative', minutes: 1440 });
  expect(windowInstants(definition.window, now)).toEqual({
    since: '2026-01-22T16:55:00.000Z',
    until: '2026-01-23T16:55:00.000Z',
  });
  const later = new Date(now.getTime() + 3600000);
  const opened = editableView(definition, later);
  expect(opened?.draft.until).toEqual(localInputValue(new Date('2026-01-23T17:55:00Z')));
  expect(opened?.draft.until).not.toEqual(editableView(definition, now)?.draft.until);
  const limit = valid(hunt, '132480');
  const range = windowInstants(limit.window, now);
  expect(Date.parse(range.until) - Date.parse(range.since)).toEqual(92 * 86400000);
  expect(describeDraft(hunt, '132481').ok).toBe(false);
});
it('keeps incomplete forms and unsupported dates out of saved views', () => {
  for (const change of [
    { since: '' },
    { until: fixed.since },
    { since: '2026-02-30T05:00' },
    { actorId: 'x'.repeat(301) },
    { address: 'bad address' },
    { source: 'Not a source' },
  ])
    expect(
      describeDraft({ kind: 'search', draft: { ...search.draft, ...change } }, 'fixed').ok
    ).toBe(false);
  for (const change of [
    { limit: '0' },
    { limit: '501' },
    { limit: '10.5' },
    { until: '2026-07-01T00:00' },
  ])
    expect(describeDraft({ kind: 'hunt', draft: { ...hunt.draft, ...change } }, 'fixed').ok).toBe(
      false
    );
});
it('checks the kind and the complete definition before reusing any untrusted JSON', () => {
  const validSearch = valid(search, '60');
  expect(() => unpackView('hunt', JSON.stringify(validSearch))).toThrow();
  expect(() =>
    unpackView('search', JSON.stringify({ ...validSearch, query: 'outside' }))
  ).toThrow();
  expect(() => unpackView('search', '[invalid]')).toThrow();
});
