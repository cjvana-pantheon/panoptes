import { describe, it, expect } from 'vitest';
import {
  ANONYMOUS_IDENTITY,
  CAPABILITY_EVENTS,
  EVENTS,
  EXCEPTION_MESSAGE,
  analyticsOrigin,
  exceptionContext,
  errorClass,
  memorySink,
  noopSink,
  readAnalyticsConfig,
  scrub,
  serverEvent,
  settleQuietly,
  type AnalyticsEvent,
  type ServerEventBase,
} from './index.js';

const base: ServerEventBase = {
  face: 'rest',
  identity: ANONYMOUS_IDENTITY,
  shared: { service: 'api', app_version: 'unrecorded', app_env: 'unrecorded' },
};
describe('local instrumentation', () => {
  it('cannot be configured to export data', async () => {
    const settings = new Proxy(
      {},
      {
        get() {
          throw new Error('environment read');
        },
      }
    );
    expect(readAnalyticsConfig(settings)).toBeNull();
    expect(analyticsOrigin('https://example.test')).toBeUndefined();
    noopSink.capture(serverEvent(base, 'jobs_reclaimed', { count: 1 }));
    noopSink.captureException(new Error('not retained'), {});
    await noopSink.shutdown(1);
    expect(noopSink).not.toHaveProperty('events');
    expect(CAPABILITY_EVENTS).not.toContain('capability_invoked');
    expect(EVENTS.finding_filed.origin).toEqual('capability');
  });
  it('preserves only catalogued counters and flags before any callback', () => {
    const inputs = {
      job_id: 'not stored',
      kind: 'outside title',
      attempt: 2,
      duration_ms: 15,
      final: true,
      error_class: 'not stored',
      timed_out: false,
    };
    const event = serverEvent(base, 'job_failed', inputs);
    expect(event.properties).toEqual({
      attempt: 2,
      duration_ms: 15,
      final: true,
      timed_out: false,
    });
    expect(JSON.stringify(event)).not.toMatch(/outside|unrecorded|not stored/);
    const sink = memorySink();
    sink.capture({
      ...event,
      properties: { ...event.properties, count: 500, duration_ms: Infinity },
    });
    expect(sink.events[0]?.properties).toEqual({ attempt: 2, final: true, timed_out: false });
    expect(scrub({ text: 'outside' }).text).not.toContain('outside');
    expect(scrub({ count: 3, title: 'outside' })).toEqual({ count: 3 });
  });
  it('keeps a finite window and ignores invalid events or accesses after close', async () => {
    const sink = memorySink(2);
    for (const count of [1, 2, 3]) sink.capture(serverEvent(base, 'jobs_reclaimed', { count }));
    sink.capture({
      event: 'not_registered',
      properties: { count: 4 },
    } as unknown as AnalyticsEvent);
    await sink.shutdown(5);
    sink.capture(serverEvent(base, 'jobs_reclaimed', { count: 4 }));
    expect(sink.events.map((x) => x.properties.count)).toEqual([2, 3]);
    expect(() => memorySink(0)).toThrow(RangeError);
  });
  it('does not read error messages, stacks or attached metadata', () => {
    const err = Object.assign(new TypeError('unrecorded'), { code: '23505' });
    err.name = 'unrecorded';
    const sink = memorySink();
    sink.captureException(err, {
      ...exceptionContext(base, err),
      properties: { reason: 'unrecorded' },
    });
    expect(sink.exceptions[0]?.error).toEqual({
      type: 'TypeError',
      value: EXCEPTION_MESSAGE,
      frames: [],
    });
    expect(sink.exceptions[0]?.properties.sqlstate).toBe('23505');
    expect(JSON.stringify(sink.exceptions)).not.toContain('unrecorded');
    expect(errorClass('unrecorded')).toBe('NonError');
    const hostile = new Proxy(
      {},
      {
        getPrototypeOf() {
          throw new Error('blocked');
        },
      }
    );
    expect(errorClass(hostile)).toBe('NonError');
    settleQuietly(Promise.reject(new Error('discarded')));
  });
});
