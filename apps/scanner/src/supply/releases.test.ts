// The release-note rules and the GitHub reader they use. No test reaches GitHub.

import { describe, expect, it } from 'vitest';
import { githubGet } from '../github-read.js';
import {
  flaggedReleases,
  githubSlug,
  readReleases,
  releaseVersion,
  securityLines,
} from './releases.js';

describe('securityLines', () => {
  it('flags lines that speak of a security fix', () => {
    for (const line of [
      'Fix a security issue in the URL parser',
      'fix: prevent prototype pollution in merge()',
      'This release patches CVE-2026-12345.',
      'Fixed a ReDoS vulnerability in the date parser (#812)',
      'Mitigates a vulnerability where cookies leaked across origins',
      'Upgrading is recommended: the vulnerability is fixed in this release',
      'See GHSA-9c47-m6qq-7p4h for details',
      '* Security: compare tokens in constant time',
    ]) {
      expect({ line, flagged: securityLines(line) }).toEqual({ line, flagged: [line] });
    }
  });

  it('leaves near misses alone: a policy file, a link, a scanner, headers', () => {
    for (const line of [
      'See our [security policy](https://github.com/o/r/security/policy) to report issues',
      'Updated SECURITY.md with the new contact',
      'Moved the docs to https://example.com/security/advisories-and-more',
      'Bump the security-scanner dev dependency',
      'Add a vulnerability scanner to CI',
      'Improve security headers on the demo site',
      'Mention the security team in the README',
    ]) {
      expect({ line, flagged: securityLines(line) }).toEqual({ line, flagged: [] });
    }
  });

  it('flags the entries under a Security heading of a changelog section', () => {
    const body = [
      '## Changed',
      '- faster startup',
      '### Security',
      '- Reject oversized headers',
      '- Tighten cookie parsing',
      '### Fixed',
      '- a typo',
    ].join(String.fromCharCode(10));
    expect(securityLines(body)).toEqual(['- Reject oversized headers', '- Tighten cookie parsing']);
  });

  it('handles adversarial long lines in linear time without backtracking', () => {
    const started = Date.now();
    for (const line of [
      'a'.repeat(50_000),
      `${' '.repeat(50_000)}a`,
      ']('.repeat(20_000),
      `${'.'.repeat(50_000)}a`,
      `${'*'.repeat(50_000)}a`,
    ]) {
      expect(securityLines(line)).toEqual([]);
    }
    expect(Date.now() - started).toBeLessThan(200);
    expect(securityLines('  - **Security**: compare tokens in constant time')).toEqual([
      '  - **Security**: compare tokens in constant time',
    ]);
  });
});

describe('releases and versions', () => {
  it('reads owner and name from the ways registries write a GitHub repository', () => {
    expect(githubSlug('git+https://github.com/request/request.git')).toBe('request/request');
    expect(githubSlug('https://github.com/psf/requests')).toBe('psf/requests');
    expect(githubSlug('git://github.com/o/r')).toBe('o/r');
    expect(githubSlug('github:o/r')).toBe('o/r');
    expect(githubSlug('https://gitlab.com/o/r')).toBeUndefined();
    expect(githubSlug('https://github.com/o')).toBeUndefined();
    expect(githubSlug(null)).toBeUndefined();
  });

  it('takes a version from a tag only when the tag is this package', () => {
    expect(releaseVersion('v1.2.3', 'lib')).toBe('1.2.3');
    expect(releaseVersion('1.2.3', 'lib')).toBe('1.2.3');
    expect(releaseVersion('lib@1.2.3', 'lib')).toBe('1.2.3');
    expect(releaseVersion('@scope/lib@1.2.3', '@scope/lib')).toBe('1.2.3');
    expect(releaseVersion('lib-v1.2.3', 'lib')).toBe('1.2.3');
    expect(releaseVersion('other@1.2.3', 'lib')).toBeUndefined();
    expect(releaseVersion('other-v1.2.3', 'lib')).toBeUndefined();
  });

  it('flags releases after the locked version up to the latest, unless an advisory covers them', () => {
    const releases = [
      { tag: 'v1.0.0', name: '', published_at: null, lines: ['Fix a security issue'] },
      {
        tag: 'v1.1.0',
        name: '',
        published_at: null,
        lines: ['Fix a security issue in the parser'],
      },
      { tag: 'v1.2.0', name: '', published_at: null, lines: [] },
      { tag: 'v1.3.0', name: '', published_at: null, lines: ['Prevent prototype pollution'] },
      { tag: 'v2.0.0-rc.1', name: '', published_at: null, lines: ['Fix a security issue'] },
      { tag: 'v3.0.0', name: '', published_at: null, lines: ['Fix a security issue'] },
    ];
    const advisories = [
      {
        ecosystem: 'npm',
        package: 'lib',
        ranges: [{ type: 'SEMVER', events: [{ introduced: '0' }, { fixed: '1.3.0' }] }],
        versions: [],
      },
    ];
    expect(
      flaggedReleases(
        releases,
        { ecosystem: 'npm', name: 'lib', locked: '1.0.0', latest: '2.5.0' },
        advisories
      )
    ).toEqual([
      {
        tag: 'v1.1.0',
        version: '1.1.0',
        lines: ['Fix a security issue in the parser'],
        published_at: null,
      },
    ]);
  });
});

function urlOf(input: string | URL | Request): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
}

describe('the GitHub reader and the release list', () => {
  it('sends GET only, with the token, and never follows a redirect', async () => {
    const asked: { url: string; init: RequestInit | undefined }[] = [];
    const fetcher = (input: string | URL | Request, init?: RequestInit): Promise<Response> => {
      asked.push({ url: urlOf(input), init });
      return Promise.resolve(new Response('[]', { status: 200 }));
    };
    await githubGet(
      { apiUrl: 'https://api.test', token: 'held', fetch: fetcher },
      '/repos/o/r/releases',
      1024,
      new AbortController().signal
    );
    expect(asked[0]?.url).toBe('https://api.test/repos/o/r/releases');
    expect(asked[0]?.init?.method).toBe('GET');
    expect(asked[0]?.init?.redirect).toBe('manual');
    expect(new Headers(asked[0]?.init?.headers).get('authorization')).toBe('Bearer held');
  });

  it('reads the matched lines of each release, and stops at the rate limit', async () => {
    const answers: Record<string, Response> = {
      'https://api.test/repos/o/r/releases?per_page=100': new Response(
        JSON.stringify([
          {
            tag_name: 'v1.1.0',
            name: 'One one',
            body: 'Fix a security issue\nfaster',
            published_at: '2026-12-01T00:00:00Z',
            draft: false,
            prerelease: false,
          },
          {
            tag_name: 'v1.2.0',
            name: 'draft',
            body: 'Fix a security issue',
            draft: true,
            prerelease: false,
          },
        ]),
        { status: 200 }
      ),
      'https://api.test/repos/o/limited/releases?per_page=100': new Response('{}', {
        status: 403,
        headers: { 'x-ratelimit-remaining': '0' },
      }),
    };
    const fetcher = (input: string | URL | Request): Promise<Response> =>
      Promise.resolve(answers[urlOf(input)] ?? new Response('{}', { status: 404 }));
    const reader = { apiUrl: 'https://api.test', fetch: fetcher };
    const signal = new AbortController().signal;
    expect(await readReleases(reader, 'o/r', signal)).toEqual({
      outcome: 'ok',
      releases: [
        {
          tag: 'v1.1.0',
          name: 'One one',
          published_at: '2026-12-01T00:00:00Z',
          lines: ['Fix a security issue'],
        },
      ],
    });
    expect(await readReleases(reader, 'o/limited', signal)).toEqual({
      outcome: 'not_run',
      class: 'rate_limited',
    });
    expect(await readReleases(reader, 'o/missing', signal)).toEqual({
      outcome: 'not_run',
      class: 'not_found',
    });
  });
});
