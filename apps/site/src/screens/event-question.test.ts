import { expect, it } from 'vitest';
import { localInputValue } from '../format.js';
import { draftFromQuestion } from './event-question.js';

const now = new Date('2026-01-01T00:01:19.000Z');
function filters(text: string) {
  const result = draftFromQuestion(text, now);
  if (!result.ok) throw new Error(result.message);
  return result.fields;
}
function windowMinutes(text: string) {
  const { since, until } = filters('Show events by action in the last ' + text);
  return (Date.parse(until) - Date.parse(since)) / 60000;
}

it('drafts exactly a day of failed sign-ins grouped by country, including the current minute', () => {
  const fields = filters(' Show  failed sign-ins by COUNTRY in the last 24 hours? ');
  expect(fields).toEqual({
    since: localInputValue(new Date('2025-12-31T00:02:00Z')),
    until: localInputValue(new Date('2026-01-01T00:02:00Z')),
    action: 'sign_in_failed',
    outcome: 'failure',
    groups: ['country'],
    bucket: '',
  });
  expect(filters('Count failed sign ins by country over the past 24 hours')).toEqual(fields);
});
it('selects actor IDs for a week of exports, separate from actor kind', () => {
  const exports = filters('Count exports by actor in the last 7 days');
  expect(exports).toMatchObject({
    groups: ['actor_id'],
    outcome: '',
    action: 'export',
    bucket: '',
  });
  expect(Date.parse(exports.until) - Date.parse(exports.since)).toBe(7 * 86400000);
  expect(filters('SHOW EXPORTS BY ACTOR KIND IN THE LAST 1 DAY').groups).toEqual(['actor_kind']);
});
it('uses closed actions, outcomes and dimensions, or a single time bucket', () => {
  for (const [noun, action] of [
    ['events', ''],
    ['sign-ins', 'sign_in'],
    ['sign-outs', 'sign_out'],
    ['exports', 'export'],
    ['reads', 'read'],
    ['bulk reads', 'bulk_read'],
    ['deletions', 'delete'],
    ['role changes', 'role_change'],
    ['account creations', 'account_created'],
    ['provider changes', 'provider_change'],
  ])
    expect(filters(`Show ${noun} by day in the last 2 days`)).toMatchObject({
      action,
      bucket: 'day',
      groups: [],
    });
  for (const [word, outcome] of [
    ['successful', 'success'],
    ['failed', 'failure'],
    ['denied', 'denied'],
  ]) {
    expect(filters(`Count ${word} exports by source in the last 2 days`).outcome).toBe(outcome);
  }
  for (const [noun, group] of [
    ['actor', 'actor_id'],
    ['actor id', 'actor_id'],
    ['actor kind', 'actor_kind'],
    ['action', 'action'],
    ['source', 'source'],
    ['country', 'country'],
    ['outcome', 'outcome'],
    ['project', 'project_id'],
    ['organization', 'org_id'],
    ['target kind', 'target_kind'],
  ])
    expect(filters(`Count events by ${noun} in the last 15 minutes`)).toMatchObject({
      groups: [group],
      bucket: '',
    });
  for (const bucket of ['minute', 'hour', 'day'])
    expect(filters(`Count events by ${bucket} over the past 2 hours`)).toMatchObject({
      groups: [],
      bucket,
    });
});
it('enforces a positive whole number of elapsed minutes through 92 days', () => {
  expect(windowMinutes('1 minute')).toBe(1);
  for (const span of ['92 days', '2208 hours', '132480 minutes'])
    expect(windowMinutes(span)).toBe(92 * 1440);
  for (const span of [
    '0 hours',
    '-1 day',
    '93 days',
    '2209 hours',
    '132481 minutes',
    '0.5 days',
    '1 month',
    'huge',
    '9'.repeat(75) + ' days',
  ]) {
    expect(draftFromQuestion('Count exports by actor in the last ' + span, now).ok).toBe(false);
  }
  const sample = 'Show events by source in the last 1 hour';
  expect(draftFromQuestion(sample, new Date(NaN)).ok).toBe(false);
  // At a clock rollback the second occurrence of a wall time cannot be
  // represented by datetime-local. Exercise this branch in a Mountain time run.
  const rollback = new Date('2026-11-01T08:14:00Z');
  if (
    rollback.getTimezoneOffset() === 420 &&
    new Date('2026-11-01T07:14:00Z').getTimezoneOffset() === 360
  )
    expect(draftFromQuestion(sample, rollback)).toMatchObject({ ok: false });
});
it('refuses unsupported, ambiguous, oversized and incomplete questions without partial fields', () => {
  for (const question of [
    '',
    '   ',
    'Count exports',
    'Count exports in the last 7 days',
    'Count events by actor',
    'Count failed denied exports by actor in the last 1 day',
    'Show sign-ins and exports by actor in the last 2 hours',
    'Count events by actor and country in the last 1 day',
    'Show events by country by actor in the last 1 day',
    'Count exports by actor in the last 2 days or 3 hours',
    'Count events by operator in the last 4 days',
    'Show news by day in the last 1 day',
    'Show constructor by day in the last 1 day',
    'Show events by constructor in the last 1 day',
    'Count exports by actor in the last 7 days where status = success',
    'Show events by country in the last 7 days' + ' '.repeat(300),
    'select count(*) from events',
  ]) {
    const result = draftFromQuestion(question, now);
    expect(result.ok).toBe(false);
    expect(result).not.toHaveProperty('fields');
  }
});
