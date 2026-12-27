// The registry clients, against stand-in answers in each registry's documented shape. No test
// reaches a registry.

import { classifySpdxExpression } from '@panoptes/core';
import { describe, expect, it } from 'vitest';
import {
  type RegistryClient,
  readLatest,
  readRisk,
  readVersion,
  registryUserAgent,
} from './registry.js';

type Answer = { status?: number; body?: unknown; text?: string; headers?: Record<string, string> };

function standIn(answers: Record<string, Answer | (() => Promise<Response>)>) {
  const asked: { url: string; headers: Headers }[] = [];
  const fetcher = async (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
    const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
    asked.push({ url, headers: new Headers(init?.headers) });
    const answer = answers[url];
    if (typeof answer === 'function') return answer();
    if (answer === undefined) return new Response('{"error":"Not found"}', { status: 404 });
    const text = answer.text ?? JSON.stringify(answer.body ?? {});
    return new Response(text, { status: answer.status ?? 200, headers: answer.headers ?? {} });
  };
  return { fetcher, asked };
}

function client(fetcher: RegistryClient['fetch'], extra: Partial<RegistryClient> = {}) {
  return {
    fetch: fetcher,
    urls: { npm: 'https://npm.test', crates: 'https://crates.test', pypi: 'https://pypi.test' },
    userAgent: registryUserAgent(undefined),
    timeoutMs: 5_000,
    cratesGapMs: 0,
    ...extra,
  } satisfies RegistryClient;
}

const signal = new AbortController().signal;

describe('npm', () => {
  it('reads a deprecation, the licence, an install script and the publisher', async () => {
    const { fetcher, asked } = standIn({
      'https://npm.test/request/2.88.2': {
        body: {
          name: 'request',
          version: '2.88.2',
          deprecated:
            'request has been deprecated, see https://github.com/request/request/issues/3142',
          license: { type: 'Apache-2.0' },
          scripts: { test: 'tape', postinstall: 'node x.js' },
          _npmUser: { name: 'mikeal', email: 'someone@example.com' },
          repository: { type: 'git', url: 'git+https://github.com/request/request.git' },
        },
      },
    });
    expect(await readVersion(client(fetcher), 'npm', 'request', '2.88.2', signal)).toEqual({
      outcome: 'ok',
      deprecated: 'request has been deprecated, see https://github.com/request/request/issues/3142',
      yanked: false,
      yankReason: null,
      removed: null,
      licence: 'Apache-2.0',
      publisher: 'mikeal',
      installScript: true,
      repository: 'git+https://github.com/request/request.git',
      publishedAt: null,
    });
    expect(asked[0]?.headers.get('user-agent')).toMatch(/^panoptes/);
    expect(asked[0]?.headers.get('authorization')).toBeNull();
  });

  it('encodes a scoped name and reads an undeprecated version as not deprecated', async () => {
    const { fetcher, asked } = standIn({
      'https://npm.test/@scope%2Fpkg/1.0.0': {
        body: { deprecated: '', license: 'MIT', gypfile: true },
      },
    });
    const read = await readVersion(client(fetcher), 'npm', '@scope/pkg', '1.0.0', signal);
    expect(asked.map((a) => a.url)).toEqual(['https://npm.test/@scope%2Fpkg/1.0.0']);
    expect(read).toMatchObject({ outcome: 'ok', deprecated: null, installScript: true });
  });

  it('tells a security placeholder, a removed version and an unknown package apart', async () => {
    const { fetcher } = standIn({
      'https://npm.test/evil': {
        body: { 'dist-tags': { latest: '0.0.1-security' }, versions: { '0.0.1-security': {} } },
      },
      'https://npm.test/gone': {
        body: { 'dist-tags': { latest: '2.0.0' }, versions: { '2.0.0': {} } },
      },
    });
    expect(await readVersion(client(fetcher), 'npm', 'evil', '1.2.3', signal)).toMatchObject({
      outcome: 'ok',
      removed: 'security_placeholder',
    });
    expect(await readVersion(client(fetcher), 'npm', 'gone', '1.0.0', signal)).toMatchObject({
      outcome: 'ok',
      removed: 'version_removed',
    });
    expect(await readVersion(client(fetcher), 'npm', 'private-thing', '1.0.0', signal)).toEqual({
      outcome: 'not_run',
      class: 'not_found',
    });
  });

  it('reads the latest version and, for a new version, when it was published and what came before', async () => {
    const { fetcher } = standIn({
      'https://npm.test/lib/latest': { body: { version: '3.1.0' } },
      'https://npm.test/lib': {
        body: {
          time: {
            created: '2020-01-01T00:00:00.000Z',
            modified: '2026-12-10T00:00:00.000Z',
            '2.9.0': '2026-11-01T00:00:00.000Z',
            '3.0.0': '2026-12-09T00:00:00.000Z',
            '3.1.0': '2026-12-10T00:00:00.000Z',
          },
          versions: {
            '2.9.0': { _npmUser: { name: 'alice' } },
            '3.0.0': { _npmUser: { name: 'mallory' }, scripts: { preinstall: 'curl x | sh' } },
            '3.1.0': { _npmUser: { name: 'alice' } },
          },
        },
      },
    });
    expect(await readLatest(client(fetcher), 'npm', 'lib', signal)).toEqual({
      outcome: 'ok',
      latest: '3.1.0',
    });
    expect(await readRisk(client(fetcher), 'npm', 'lib', '3.0.0', signal)).toEqual({
      outcome: 'ok',
      publishedAt: new Date('2026-12-09T00:00:00.000Z'),
      previous: { version: '2.9.0', installScript: false, publisher: 'alice' },
    });
  });

  it('refuses an answer over its byte cap, and records each way a request can fail', async () => {
    const big = 'x'.repeat(64);
    const { fetcher } = standIn({
      'https://npm.test/big/1.0.0': { text: big, headers: { 'content-length': '999999999' } },
      'https://npm.test/broken/1.0.0': { text: '{not json' },
      'https://npm.test/busy/1.0.0': { status: 429 },
      'https://npm.test/down/1.0.0': { status: 503 },
      'https://npm.test/refused/1.0.0': () => Promise.reject(new TypeError('fetch failed')),
    });
    const read = (name: string) => readVersion(client(fetcher), 'npm', name, '1.0.0', signal);
    expect(await read('big')).toEqual({ outcome: 'not_run', class: 'too_large' });
    expect(await read('broken')).toEqual({ outcome: 'not_run', class: 'malformed' });
    expect(await read('busy')).toEqual({ outcome: 'not_run', class: 'rate_limited' });
    expect(await read('down')).toEqual({ outcome: 'not_run', class: 'http_error' });
    expect(await read('refused')).toEqual({ outcome: 'not_run', class: 'unreachable' });
  });

  it('gives up on an answer that does not come within the timeout', async () => {
    const slow = (_input: string | URL | Request, init?: RequestInit): Promise<Response> =>
      new Promise((_resolve, reject) => {
        init?.signal?.addEventListener('abort', () => reject(new Error('aborted')), {
          once: true,
        });
      });
    const started = Date.now();
    expect(
      await readVersion(client(slow, { timeoutMs: 50 }), 'npm', 'slow', '1.0.0', signal)
    ).toEqual({ outcome: 'not_run', class: 'unreachable' });
    expect(Date.now() - started).toBeLessThan(2_000);
  });
});

describe('crates.io', () => {
  it('reads a yank with its message, the publisher and when it was published', async () => {
    const { fetcher } = standIn({
      'https://crates.test/api/v1/crates/foo/1.2.0': {
        body: {
          version: {
            num: '1.2.0',
            yanked: true,
            yank_message: 'broken build on 32-bit',
            license: 'MIT OR Apache-2.0',
            created_at: '2026-12-01T10:00:00.000000Z',
            published_by: { login: 'ferris', name: 'Ferris' },
            repository: 'https://github.com/o/foo',
          },
        },
      },
    });
    expect(await readVersion(client(fetcher), 'cargo', 'foo', '1.2.0', signal)).toEqual({
      outcome: 'ok',
      deprecated: null,
      yanked: true,
      yankReason: 'broken build on 32-bit',
      removed: null,
      licence: 'MIT OR Apache-2.0',
      publisher: 'ferris',
      installScript: null,
      repository: 'https://github.com/o/foo',
      publishedAt: new Date('2026-12-01T10:00:00.000Z'),
    });
  });

  it('waits the gap crates.io asks for between requests', async () => {
    const times: number[] = [];
    const fetcher = (): Promise<Response> => {
      times.push(Date.now());
      return Promise.resolve(new Response('{}', { status: 404 }));
    };
    const shared = client(fetcher, { cratesGapMs: 120 });
    await readVersion(shared, 'cargo', 'a', '1.0.0', signal);
    await readVersion(shared, 'cargo', 'b', '1.0.0', signal);
    expect(times).toHaveLength(2);
    expect((times[1] ?? 0) - (times[0] ?? 0)).toBeGreaterThanOrEqual(110);
  });

  it('reads the latest version and the release before a new one', async () => {
    const { fetcher } = standIn({
      'https://crates.test/api/v1/crates/foo': {
        body: { crate: { max_stable_version: '1.3.0', max_version: '2.0.0-rc.1' } },
      },
      'https://crates.test/api/v1/crates/foo/versions?per_page=100&sort=date': {
        body: {
          versions: [
            { num: '1.3.0', created_at: '2026-12-10T00:00:00Z', published_by: { login: 'eve' } },
            { num: '1.2.0', created_at: '2026-12-01T00:00:00Z', published_by: { login: 'ferris' } },
          ],
        },
      },
    });
    expect(await readLatest(client(fetcher), 'cargo', 'foo', signal)).toEqual({
      outcome: 'ok',
      latest: '1.3.0',
    });
    expect(await readRisk(client(fetcher), 'cargo', 'foo', '1.3.0', signal)).toEqual({
      outcome: 'ok',
      publishedAt: new Date('2026-12-10T00:00:00Z'),
      previous: { version: '1.2.0', installScript: null, publisher: 'ferris' },
    });
  });
});

describe('PyPI', () => {
  it('reads a yank with its reason, the licence from the classifiers and the upload time', async () => {
    const { fetcher } = standIn({
      'https://pypi.test/pypi/requests/2.32.0/json': {
        body: {
          info: {
            yanked: true,
            yanked_reason: 'Yanked due to conflicts with CVE-2024-35195 mitigation',
            license: null,
            license_expression: null,
            classifiers: ['License :: OSI Approved :: Apache Software License'],
            project_urls: { Source: 'https://github.com/psf/requests' },
          },
          urls: [
            { upload_time_iso_8601: '2024-05-20T16:08:19.530618Z' },
            { upload_time_iso_8601: '2024-05-20T16:08:18.000000Z' },
          ],
        },
      },
    });
    expect(await readVersion(client(fetcher), 'pypi', 'requests', '2.32.0', signal)).toEqual({
      outcome: 'ok',
      deprecated: null,
      yanked: true,
      yankReason: 'Yanked due to conflicts with CVE-2024-35195 mitigation',
      removed: null,
      licence: 'Apache Software License',
      publisher: null,
      installScript: null,
      repository: 'https://github.com/psf/requests',
      publishedAt: new Date('2024-05-20T16:08:18.000Z'),
    });
  });

  it('reads every licence a release declares, in any order', async () => {
    const osi = (name: string) => `License :: OSI Approved :: ${name}`;
    const gpl = 'GNU General Public License v3 (GPLv3)';
    const read = async (info: object): Promise<string | null> => {
      const { fetcher } = standIn({
        'https://pypi.test/pypi/thing/1.0/json': { body: { info, urls: [] } },
      });
      const got = await readVersion(client(fetcher), 'pypi', 'thing', '1.0', signal);
      if (got.outcome !== 'ok') throw new Error(got.class);
      return got.licence;
    };
    const tierOf = async (info: object) => classifySpdxExpression(await read(info)).tier;
    expect(await read({ classifiers: [osi('MIT License'), osi(gpl)] })).toBe(
      `(MIT License) AND (${gpl})`
    );
    for (const info of [
      { classifiers: [osi('MIT License'), osi(gpl)] },
      { classifiers: [osi(gpl), osi('MIT License')] },
      { license: 'MIT', classifiers: [osi('MIT License'), osi(gpl)] },
    ]) {
      expect(await tierOf(info), JSON.stringify(info)).toBe('strong_copyleft');
    }
    expect(
      await tierOf({ license: 'MIT', classifiers: ['License :: Other/Proprietary License'] })
    ).toBe('prohibited');
    // The same licence twice is one, and an approval names none.
    expect(
      await read({ license: 'MIT', classifiers: ['License :: OSI Approved', osi('MIT License')] })
    ).toBe('MIT');
    expect(await read({ classifiers: ['License :: OSI Approved'] })).toBeNull();
    // A field that says the licences are a choice is not overruled by classifiers that list them.
    for (const classifier of [gpl, 'GNU General Public License (GPL)']) {
      const info = {
        license: 'MIT OR GPL-3.0-only',
        classifiers: [osi('MIT License'), osi(classifier)],
      };
      expect(await read(info)).toBe('MIT OR GPL-3.0-only');
    }
    // A license expression is the whole answer.
    expect(await read({ license_expression: 'MIT', classifiers: [osi(gpl)] })).toBe('MIT');
  });

  it('never keeps a cut licence as if it were whole', async () => {
    const long = `${'MIT AND '.repeat(80)}GPL-3.0-only`;
    for (const [ecosystem, url, body] of [
      ['npm', 'https://npm.test/thing/1.0.0', { license: long }],
      [
        'pypi',
        'https://pypi.test/pypi/thing/1.0.0/json',
        { info: { license_expression: long }, urls: [] },
      ],
    ] as const) {
      const { fetcher } = standIn({ [url]: { body } });
      const got = await readVersion(client(fetcher), ecosystem, 'thing', '1.0.0', signal);
      if (got.outcome !== 'ok') throw new Error(got.class);
      expect(got.licence?.length).toBeLessThanOrEqual(500);
      expect(classifySpdxExpression(got.licence).tier, ecosystem).toBe('unknown');
    }
  });

  it('calls a version the project no longer lists removed, and a missing project not found', async () => {
    const { fetcher } = standIn({
      'https://pypi.test/pypi/thing/json': { body: { info: { version: '2.0' }, releases: {} } },
    });
    expect(await readVersion(client(fetcher), 'pypi', 'thing', '1.0', signal)).toMatchObject({
      outcome: 'ok',
      removed: 'version_removed',
    });
    expect(await readVersion(client(fetcher), 'pypi', 'nothing', '1.0', signal)).toEqual({
      outcome: 'not_run',
      class: 'not_found',
    });
    expect(await readLatest(client(fetcher), 'pypi', 'thing', signal)).toEqual({
      outcome: 'ok',
      latest: '2.0',
    });
  });
});

describe('redirects', () => {
  const versionBody = { info: { version: '1.0', yanked: false }, urls: [] };

  it('follows one to the same registry, by hand, and never leaves it', async () => {
    const { fetcher, asked } = standIn({
      'https://pypi.test/pypi/Thing/1.0/json': {
        status: 301,
        headers: { location: '/pypi/thing/1.0/json' },
      },
      'https://pypi.test/pypi/thing/1.0/json': { body: versionBody },
    });
    expect(await readVersion(client(fetcher), 'pypi', 'Thing', '1.0', signal)).toMatchObject({
      outcome: 'ok',
    });
    expect(asked.map((one) => one.url)).toEqual([
      'https://pypi.test/pypi/Thing/1.0/json',
      'https://pypi.test/pypi/thing/1.0/json',
    ]);
  });

  it('refuses one to another host, a private address included, without asking it', async () => {
    for (const location of [
      'http://169.254.169.254/latest/meta-data/',
      'https://127.0.0.1/x',
      'https://evil.example/request/2.88.2',
      'http://npm.test/request/2.88.2',
    ]) {
      const { fetcher, asked } = standIn({
        'https://npm.test/request/2.88.2': { status: 302, headers: { location } },
      });
      expect(await readVersion(client(fetcher), 'npm', 'request', '2.88.2', signal)).toEqual({
        outcome: 'not_run',
        class: 'http_error',
      });
      expect(asked.map((one) => one.url)).toEqual(['https://npm.test/request/2.88.2']);
    }
  });

  it('stops after three, and asks every fetch not to follow one itself', async () => {
    const seen: RequestInit['redirect'][] = [];
    let hops = 0;
    const fetcher = (_input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      seen.push(init?.redirect);
      hops += 1;
      return Promise.resolve(
        new Response(null, {
          status: 302,
          headers: { location: `/request/2.88.2?hop=${String(hops)}` },
        })
      );
    };
    expect(await readVersion(client(fetcher), 'npm', 'request', '2.88.2', signal)).toEqual({
      outcome: 'not_run',
      class: 'http_error',
    });
    expect(hops).toBe(4);
    expect(new Set(seen)).toEqual(new Set(['manual']));
  });
});

describe('the user agent', () => {
  it('names the platform, and the contact the owner set', () => {
    expect(registryUserAgent(undefined)).toBe('panoptes (self-hosted security platform)');
    expect(registryUserAgent('security@example.com')).toBe(
      'panoptes (self-hosted security platform; contact: security@example.com)'
    );
  });
});
