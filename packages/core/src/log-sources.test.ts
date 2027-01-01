import { describe, expect, it } from 'vitest';
import { judgeLogSource } from './log-sources.js';

const HOUR = 3_600_000;
// A Monday.
const start = new Date('2026-01-05T00:00:00Z').getTime();
const at = (hour: number, minute = 0) => new Date(start + hour * HOUR + minute * 60_000);
const hours = (from: number, to: number, step = 1) =>
  Array.from({ length: Math.floor((to - from) / step) + 1 }, (_, i) => at(from + i * step, 20));
/** Every hour from 09:00 to 17:00, Monday to Friday. */
const officeHours = (weeks: number) =>
  Array.from({ length: weeks * 5 }, (_, day) => Math.floor(day / 5) * 7 + (day % 5)).flatMap(
    (day) => hours(day * 24 + 9, day * 24 + 17)
  );
const status = (arrivals: Date[], now: Date) => judgeLogSource(arrivals, now)?.status ?? null;

describe('judgeLogSource', () => {
  it('counts whole quiet hours for a steady source', () => {
    const steady = hours(0, 200);
    expect(judgeLogSource(steady, at(201, 59))).toEqual({
      status: 'receiving',
      silentHours: 0,
      usualLongestGapHours: 0,
    });
    expect(status(steady, at(202, 5))).toBe('receiving');
    expect(status(steady, at(203, 5))).toBe('late');
    expect(status(steady, at(206, 59))).toBe('late');
    expect(status(steady, at(207))).toBe('stopped');
  });

  it('notices a steady source that dies in its first week', () => {
    expect(status(hours(0, 72), at(80))).toBe('stopped');
  });

  it('leaves a daily source alone overnight', () => {
    const daily = hours(9, 9 + 8 * 24, 24);
    const last = 9 + 8 * 24;
    expect(status(daily, at(last + 23, 59))).toBe('receiving');
    expect(status(daily, at(last + 35))).toBe('late');
    expect(status(daily, at(last + 36))).toBe('stopped');
  });

  it('does not alarm at the weekend, not even the first one', () => {
    const sunday = 6 * 24 + 14;
    expect(status(officeHours(1), at(sunday))).toBe('new');
    expect(status(officeHours(2), at(7 * 24 + sunday))).toBe('receiving');
    expect(status(officeHours(2), at(7 * 24 + sunday + 72))).toBe('stopped');
  });

  it('has nothing to compare a brand-new source with', () => {
    expect(judgeLogSource(hours(0, 5), at(20))).toEqual({
      status: 'new',
      silentHours: 14,
      usualLongestGapHours: null,
    });
  });

  it('still notices the next stop after a long outage', () => {
    const outage = [...hours(0, 200), at(200 + 121)];
    expect(status(outage, at(200 + 121 + 120))).toBe('receiving');
    expect(status(outage, at(200 + 121 + 121))).toBe('stopped');
  });

  it('starts over after a pause of more than 7 days', () => {
    const restarted = [at(0), ...hours(240, 400)];
    expect(status(restarted, at(407))).toBe('stopped');
    expect(status([...hours(0, 100), ...hours(400, 410)], at(420))).toBe('new');
  });

  it('drops a source after 7 quiet days', () => {
    expect(status(hours(0, 200), at(200 + 168))).toBe('stopped');
    expect(status(hours(0, 200), at(200 + 169))).toBeNull();
    expect(status([], at(0))).toBeNull();
  });

  it('ignores arrivals dated later than now', () => {
    expect(status([...hours(0, 200), at(500)], at(210))).toBe('stopped');
  });
});
