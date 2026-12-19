import { it, expect } from 'vitest';
import { formatTime, formatWindow } from './format.js';

it('formats a single instant, a range across dates and same-day activity', () => {
  const from = '2026-03-04T21:18:00Z';
  const near = '2026-03-04T21:28:00Z';
  const until = '2026-03-06T01:15:00Z';
  const local = new Intl.DateTimeFormat(undefined, { dateStyle: 'medium', timeStyle: 'short' });
  for (const to of [from, near, until])
    expect(formatWindow(from, to)).toBe(
      local.formatRange(new Date(from), new Date(to)).replace(/\s*[\u2013\u2014]\s*/gu, ' to ')
    );
  expect(formatWindow(until, from)).toBe(formatTime(until) + ' to ' + formatTime(from));
  expect(formatWindow('unknown', from)).toBe('unknown to ' + formatTime(from));
});
