import { describe, expect, it } from 'vitest';
import { judgeIocActivity, overallIocVerdict } from './ioc-activity.js';

const now = new Date('2026-01-05T12:00:00Z');
const ago = (seconds: number) => new Date(now.getTime() - seconds * 1000);
const HOUR = 3600;

const steady = {
  hits: 500,
  hitsAhead: 0,
  firstSeen: ago(30 * HOUR),
  longestGapSeconds: 70,
  hostNamed: true,
  hostThrough: now,
  hostReceived: now,
  now,
};

describe('judgeIocActivity', () => {
  it.each([
    ['last hit inside the normal pause', 60, 'active'],
    ['quiet for longer than any pause, but not long enough', 600, 'watching'],
    ['one second short of the required silence', 899, 'watching'],
    ['exactly the required silence', 900, 'stopped'],
    ['quiet for an hour', HOUR, 'stopped'],
  ])('%s', (_name, lastSeen, status) => {
    expect(judgeIocActivity({ ...steady, lastSeen: ago(lastSeen) }).status).toBe(status);
  });

  it('counts silence only while the host itself keeps logging', () => {
    const dead = { ...steady, hostThrough: ago(1799), hostReceived: ago(1799) };
    expect(judgeIocActivity({ ...dead, lastSeen: ago(1800) })).toMatchObject({
      status: 'active',
      quietSeconds: 1,
    });
    const longDead = { ...steady, hostThrough: ago(2 * HOUR), hostReceived: ago(2 * HOUR) };
    for (const lastSeen of [2 * HOUR + 1, 5 * HOUR])
      expect(judgeIocActivity({ ...longDead, lastSeen: ago(lastSeen) })).toMatchObject({
        status: 'unclear',
        reason: 'log_behind',
      });
  });

  it('does not trust fresh timestamps that arrived long ago', () => {
    expect(
      judgeIocActivity({ ...steady, lastSeen: ago(5 * HOUR), hostReceived: ago(2 * HOUR) })
    ).toMatchObject({ status: 'unclear', reason: 'log_behind' });
  });

  it('says a clock is wrong when hits are stamped later than now', () => {
    const ahead = { ...steady, hitsAhead: 5 };
    expect(judgeIocActivity({ ...ahead, lastSeen: ago(5 * HOUR) })).toMatchObject({
      status: 'unclear',
      reason: 'clock_ahead',
    });
    expect(judgeIocActivity({ ...ahead, lastSeen: ago(10) }).status).toBe('active');
    const onlyAhead = { ...steady, hitsAhead: 500, lastSeen: ago(-4 * HOUR) };
    expect(judgeIocActivity(onlyAhead)).toMatchObject({
      status: 'unclear',
      reason: 'clock_ahead',
    });
  });

  it('waits three of the longest pauses when hits are far apart', () => {
    const slow = { ...steady, hits: 12, longestGapSeconds: 4 * HOUR, firstSeen: ago(50 * HOUR) };
    expect(judgeIocActivity({ ...slow, lastSeen: ago(11 * HOUR) }).status).toBe('watching');
    expect(judgeIocActivity({ ...slow, lastSeen: ago(12 * HOUR) }).status).toBe('stopped');
  });

  it.each([
    ['two hits', { hits: 2 }],
    ['a burst of retries', { hits: 40, longestGapSeconds: 1, burst: 5 }],
    ['a log without host names', { hostNamed: false }],
  ])('waits a whole day after %s', (_name, { burst, ...over }: Record<string, unknown>) => {
    const at = (seconds: number) =>
      judgeIocActivity({
        ...steady,
        ...over,
        ...(burst ? { firstSeen: ago(seconds + Number(burst)) } : {}),
        lastSeen: ago(seconds),
      }).status;
    expect(at(60)).toBe('active');
    expect(at(HOUR)).toBe('watching');
    expect(at(24 * HOUR - 1)).toBe('watching');
    expect(at(24 * HOUR)).toBe('stopped');
  });
});

describe('overallIocVerdict', () => {
  const all = { complete: true, logsSearched: 4, logsBehind: 0 };

  it('reports the least reassuring result', () => {
    expect(overallIocVerdict(['stopped', 'active', 'watching'], all)).toBe('active');
    expect(overallIocVerdict(['stopped', 'watching', 'unclear'], all)).toBe('unclear');
    expect(overallIocVerdict(['stopped', 'watching'], all)).toBe('watching');
    expect(overallIocVerdict(['stopped', 'stopped'], all)).toBe('stopped');
  });

  it('never calls it stopped when results were left out', () => {
    expect(overallIocVerdict(['stopped'], { ...all, complete: false })).toBe('unclear');
  });

  it('separates no hits from no logs and from logs that are all behind', () => {
    expect(overallIocVerdict([], { ...all, logsBehind: 3 })).toBe('not_seen');
    expect(overallIocVerdict([], { ...all, logsBehind: 4 })).toBe('unclear');
    expect(overallIocVerdict([], { ...all, logsSearched: 0 })).toBe('no_logs');
  });
});
