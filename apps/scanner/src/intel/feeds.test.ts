// The feed clients refuse an answer larger than its limit instead of reading it whole: by its
// Content-Length when it states one, and by counting bytes as they arrive when it does not (or
// states a smaller one), cancelling the body as soon as the limit is passed.

import { describe, expect, it } from 'vitest';
import {
  FEED_LIMITS,
  FeedFailed,
  type Fetch,
  epssScores,
  kevCatalog,
  osvQueryBatch,
  osvRecord,
  readJsonWithin,
} from './feeds.js';

const MIB = 1024 * 1024;
const signal = new AbortController().signal;

/** A body that hands out `chunk` bytes per pull, up to `total`, and records what it gave. */
function trackedBody(total: number, chunk = 64 * 1024) {
  const seen = { pulled: 0, cancelled: false };
  const stream = new ReadableStream<Uint8Array>({
    pull(controller) {
      const size = Math.min(chunk, total - seen.pulled);
      if (size <= 0) {
        controller.close();
        return;
      }
      seen.pulled += size;
      controller.enqueue(new Uint8Array(size).fill(0x20));
    },
    cancel() {
      seen.cancelled = true;
    },
  });
  return { stream, seen };
}

/** A fetch that answers every request with `body` and `headers`. */
function answering(body: () => ReadableStream<Uint8Array>, headers: Record<string, string>): Fetch {
  return () => Promise.resolve(new Response(body(), { status: 200, headers }));
}

describe('feed answer limits', () => {
  it('are the sizes the brief names, with room above what each feed sends', () => {
    expect(FEED_LIMITS).toEqual({
      osvRecord: 5 * MIB,
      osvBatch: 20 * MIB,
      kev: 50 * MIB,
      epss: 5 * MIB,
    });
  });

  it('refuse an answer whose Content-Length is over the limit, without reading its body', async () => {
    const cases: [string, number, (fetcher: Fetch) => Promise<unknown>][] = [
      ['OSV record', FEED_LIMITS.osvRecord, (f) => osvRecord(f, 'http://osv', 'GHSA-x', signal)],
      [
        'OSV batch',
        FEED_LIMITS.osvBatch,
        (f) =>
          osvQueryBatch(
            f,
            'http://osv',
            [{ ecosystem: 'npm', name: 'left-pad', version: '1.0.0' }],
            signal,
            { requests: 0 }
          ),
      ],
      ['CISA KEV', FEED_LIMITS.kev, (f) => kevCatalog(f, 'http://kev', signal)],
      [
        'EPSS',
        FEED_LIMITS.epss,
        (f) => epssScores(f, 'http://epss', ['CVE-2024-0001'], signal, { requests: 0 }),
      ],
    ];
    for (const [name, limit, run] of cases) {
      const { stream, seen } = trackedBody(limit + 1);
      const result = await run(
        answering(() => stream, {
          'content-type': 'application/json',
          'content-length': String(limit + 1),
        })
      ).then(
        () => 'read',
        (error: unknown) => (error instanceof FeedFailed ? error.message : 'other')
      );
      expect({ name, result, cancelled: seen.cancelled }).toEqual({
        name,
        result: expect.stringContaining('larger than') as unknown,
        cancelled: true,
      });
      // At most what the stream had queued before the answer was refused.
      expect(seen.pulled).toBeLessThan(limit);
    }
  });

  it('stop reading a body that passes the limit when no Content-Length says so', async () => {
    const { stream, seen } = trackedBody(10 * MIB);
    const refused = await readJsonWithin(new Response(stream), 1 * MIB, 'OSV').then(
      () => undefined,
      (error: unknown) => error
    );
    expect(refused).toBeInstanceOf(FeedFailed);
    expect(seen.cancelled).toBe(true);
    expect(seen.pulled).toBeLessThan(2 * MIB);
    // A Content-Length smaller than the body does not let the rest in.
    const lying = trackedBody(10 * MIB);
    await expect(
      readJsonWithin(
        new Response(lying.stream, { headers: { 'content-length': '10' } }),
        1 * MIB,
        'OSV'
      )
    ).rejects.toBeInstanceOf(FeedFailed);
    expect(lying.seen.pulled).toBeLessThan(2 * MIB);
  });

  it('read an answer within the limit as JSON, and refuse one that is not JSON', async () => {
    const text = JSON.stringify({ id: 'GHSA-a', modified: '2026-12-01T00:00:00Z' });
    expect(await readJsonWithin(new Response(text), text.length, 'OSV')).toEqual({
      id: 'GHSA-a',
      modified: '2026-12-01T00:00:00Z',
    });
    await expect(readJsonWithin(new Response('{not json'), 100, 'OSV')).rejects.toThrow(
      'OSV answered with something that is not JSON'
    );
  });
});
