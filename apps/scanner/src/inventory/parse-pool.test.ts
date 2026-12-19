// The worker thread that reads repository files: the answers match the parsers run in place, the
// main thread's event loop keeps turning while a slow file is read, and a file over the time or
// memory limit, or a job that is stopped, ends the thread and leaves the next file readable.

import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { afterEach, describe, expect, it } from 'vitest';
import { cleanItems, parsePackageLock } from './parse.js';
import { type FileReader, FileNotRead, fileReader } from './parse-pool.js';

const FIXTURES = fileURLToPath(new URL('./fixtures/', import.meta.url));
// YAML the parser takes seconds per megabyte over: nothing but quotation marks.
const SLOW = '"'.repeat(3 * 1024 * 1024);

let reader: FileReader | undefined;
afterEach(async () => {
  await reader?.close();
  reader = undefined;
});

async function failure(work: Promise<unknown>): Promise<unknown> {
  return work.then(
    () => undefined,
    (error: unknown) => error
  );
}

describe('the file reader thread', () => {
  it('answers what the parsers answer in place', async () => {
    reader = fileReader({ signal: new AbortController().signal });
    const lock = readFileSync(`${FIXTURES}package-lock.json.fixture`, 'utf8');
    expect(await reader.items('apps/web/package-lock.json', lock)).toEqual(
      cleanItems(parsePackageLock(lock))
    );
    expect(await reader.need('package.json', '{"dependencies": {"react": "19.0.0"}}')).toBe(
      'lockfile'
    );
    expect(await reader.need('package.json', '{"name": "x"}')).toBe('none');
    expect(await reader.need('pyproject.toml', '[project')).toBe('unreadable');
    expect(await reader.fetches('FetchContent_Declare(fmt URL x)')).toBe(true);
    expect(await reader.fetches('project(x)')).toBe(false);
    // A file the parser refuses, and a path no parser reads.
    expect(await failure(reader.items('package-lock.json', '{'))).toMatchObject({ why: 'refused' });
    expect(await failure(reader.items('README.md', 'x'))).toBeInstanceOf(FileNotRead);
  });

  it('gives up on a file that takes too long, with the event loop turning all the while', async () => {
    reader = fileReader({ signal: new AbortController().signal, timeoutMs: 1_500 });
    await reader.fetches('warm up the thread');
    let turns = 0;
    const turning = setInterval(() => {
      turns += 1;
    }, 50);
    const started = performance.now();
    const error = await failure(reader.items('pnpm-lock.yaml', SLOW));
    const elapsed = performance.now() - started;
    clearInterval(turning);
    expect(error).toMatchObject({
      why: 'too_slow',
      message: 'the file took longer to read than the scanner allows',
    });
    expect(elapsed).toBeGreaterThanOrEqual(1_400);
    expect(elapsed).toBeLessThan(4_000);
    // Read in place, the same file would have held every one of these turns back.
    expect(turns).toBeGreaterThanOrEqual(15);
    // The thread was ended; the next file is read by a new one.
    expect(await reader.fetches('ExternalProject_Add(x)')).toBe(true);
  });

  it('stops at once when the job is stopped, and reads nothing after', async () => {
    const job = new AbortController();
    reader = fileReader({ signal: job.signal });
    await reader.fetches('warm up the thread');
    const pending = failure(reader.items('pnpm-lock.yaml', SLOW));
    const started = performance.now();
    setTimeout(() => job.abort(), 200);
    expect(await pending).toMatchObject({ why: 'stopped' });
    expect(performance.now() - started).toBeLessThan(2_000);
    expect(await failure(reader.fetches('x'))).toMatchObject({ why: 'stopped' });
  });

  it('ends a thread that runs out of memory and reads the next file', async () => {
    reader = fileReader({ signal: new AbortController().signal, heapMb: 24 });
    // A lockfile whose parsed form does not fit the thread's small heap.
    const entries = Array.from(
      { length: 150_000 },
      (_, n) => `"node_modules/p${String(n)}":{"version":"1.0.${String(n)}"}`
    );
    const large = `{"lockfileVersion":3,"packages":{${entries.join(',')}}}`;
    expect(await failure(reader.items('package-lock.json', large))).toMatchObject({
      why: 'thread_ended',
    });
    expect(await reader.need('package.json', '{}')).toBe('none');
  });
});
