// githubGet: GET only, no redirect followed, the token only when held, and each way it can fail
// named, its own timeout included. A stand-in fetch; nothing reaches GitHub.

import { describe, expect, it } from 'vitest';
import { githubGet } from './read.js';

const NEVER: AbortSignal = new AbortController().signal;

describe('githubGet', () => {
  it('gives up after its timeout as unreachable', async () => {
    const hanging = (_url: string | URL | Request, init?: RequestInit): Promise<Response> =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')));
      });
    const started = Date.now();
    const answer = await githubGet(
      { apiUrl: 'https://api.example', fetch: hanging, timeoutMs: 50 },
      '/repos/o/r/pulls',
      1024,
      NEVER
    );
    expect(answer).toEqual({ ok: false, class: 'unreachable' });
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it('follows no redirect, sends the token only when held, and refuses an odd path', async () => {
    const seen: { method: string | undefined; redirect: string | undefined; auth: boolean }[] = [];
    const redirecting = (_url: string | URL | Request, init?: RequestInit): Promise<Response> => {
      const headers = new Headers(init?.headers);
      seen.push({
        method: init?.method,
        redirect: init?.redirect,
        auth: headers.has('authorization'),
      });
      return Promise.resolve(
        new Response(null, { status: 302, headers: { location: 'https://x' } })
      );
    };
    expect(
      await githubGet({ apiUrl: 'https://api.example', fetch: redirecting }, '/x', 1024, NEVER)
    ).toEqual({ ok: false, class: 'http_error' });
    await githubGet(
      { apiUrl: 'https://api.example', fetch: redirecting, token: 'held' },
      '/x',
      1024,
      NEVER
    );
    expect(seen).toEqual([
      { method: 'GET', redirect: 'manual', auth: false },
      { method: 'GET', redirect: 'manual', auth: true },
    ]);
    await expect(
      githubGet({ apiUrl: 'https://api.example', fetch: redirecting }, '/a/../b', 1024, NEVER)
    ).rejects.toThrow();
  });

  it('reads a 403 as not permitted or rate limited only when GitHub says so', async () => {
    const answer =
      (body: unknown, headers: Record<string, string> = {}) =>
      (): Promise<Response> =>
        Promise.resolve(
          new Response(JSON.stringify(body), {
            status: 403,
            headers: { 'content-type': 'application/json', ...headers },
          })
        );
    const ask = (fetcher: () => Promise<Response>) =>
      githubGet({ apiUrl: 'https://api.example', fetch: fetcher }, '/x', 1024, NEVER);
    for (const message of [
      'Resource not accessible by integration',
      'Resource not accessible by personal access token',
    ]) {
      expect(await ask(answer({ message }))).toEqual({ ok: false, class: 'not_permitted' });
    }
    expect(
      await ask(answer({ message: 'You have exceeded a secondary rate limit. Please wait.' }))
    ).toEqual({ ok: false, class: 'rate_limited' });
    expect(await ask(answer({ message: 'Must have admin rights to Repository.' }))).toEqual({
      ok: false,
      class: 'http_error',
    });
    expect(await ask(answer('x'.repeat(100_000)))).toEqual({ ok: false, class: 'http_error' });
  });
});
