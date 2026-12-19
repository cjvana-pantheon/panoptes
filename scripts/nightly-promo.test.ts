import { describe, expect, it } from 'vitest';
import { PROMOTION_MARKER, buildPromotionPrBody, reconcilePromotionPr } from './nightly-promo.mjs';

const sampleVersions = {
  schema_version: 1,
  arch: 'amd64',
  tools: {
    opengrep: {
      repo: 'opengrep/opengrep',
      tag: 'v2.2.0',
      license: 'LGPL-2.1',
      sha256: 'a'.repeat(64),
    },
    gitleaks: {
      repo: 'gitleaks/gitleaks',
      tag: 'v8.30.1',
      license: 'MIT',
      sha256: 'b'.repeat(64),
    },
  },
};

const sampleButtonmash = {
  findings: [],
  stats: { pagesVisited: 38, actionsTaken: 400, statesDiscovered: 52 },
};

function makeFakeFetch(responses: { status: number; body: unknown }[]) {
  const calls: { url: string; method: string; body: unknown }[] = [];
  let index = 0;
  const fetchImpl = ((input: string | URL | Request, init?: RequestInit) => {
    const urlText =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    const next = responses[index++];
    if (!next) throw new Error(`Unexpected fetch call #${index}: ${urlText}`);
    calls.push({
      url: urlText,
      method: init?.method ?? 'GET',
      body: typeof init?.body === 'string' ? JSON.parse(init.body) : null,
    });
    return Promise.resolve({
      ok: next.status >= 200 && next.status < 300,
      status: next.status,
      text: () => Promise.resolve(JSON.stringify(next.body)),
    } as Response);
  }) as typeof fetch;
  return { calls, fetchImpl };
}

describe('nightly-promo', () => {
  it('formats a complete Qualification Scorecard and scanner versions table', () => {
    const body = buildPromotionPrBody({
      base: 'main',
      head: 'nightly',
      commits: [
        { sha: '1234567890abcdef', message: 'feat(scanner): refresh parser contract\n\nBody' },
      ],
      versions: sampleVersions,
      buttonmash: sampleButtonmash,
      deskDigest: 'ghcr.io/eventools-io/panoptes/desk@sha256:' + '1'.repeat(64),
      scannerDigest: 'ghcr.io/eventools-io/panoptes/scanner@sha256:' + '2'.repeat(64),
      runUrl: 'https://github.com/eventools-io/panoptes/actions/runs/999',
      dateStamp: '2026-12-19',
    });

    expect(body).toContain(PROMOTION_MARKER);
    expect(body).toContain('PASS (38 pages, 400 actions, 0 findings)');
    expect(body).toContain('PASS (2 live binaries + parsers verified)');
    expect(body).toContain('`1234567` feat(scanner): refresh parser contract');
    expect(body).toContain('| `opengrep` | `opengrep/opengrep` | `v2.2.0` | LGPL-2.1 |');
    expect(body).toContain('Create a merge commit');
    expect(body).toContain('no blind auto-merge');
    expect(body).toContain('`0` commits in `nightly..main`');
  });

  it('highlights branch divergence when main has commits not yet in nightly', () => {
    const body = buildPromotionPrBody({
      base: 'main',
      head: 'nightly',
      commits: [{ sha: '11111112222222', message: 'feat(ci): nightly check' }],
      behindBy: 3,
      versions: sampleVersions,
      buttonmash: sampleButtonmash,
      dateStamp: '2026-12-19',
    });
    expect(body).toContain('Branch divergence notice (`nightly..main`)');
    expect(body).toContain('**3** commits not yet in `nightly`');
    expect(body).toContain('| Commits on `main` missing from `nightly` (`nightly..main`) | 3 |');
    expect(body).toContain('Create a merge commit');
  });

  it('skips opening a PR when nightly has zero commits ahead of main', async () => {
    const { calls, fetchImpl } = makeFakeFetch([
      { status: 200, body: { ahead_by: 0, commits: [] } },
    ]);
    const res = await reconcilePromotionPr({
      repo: 'eventools-io/panoptes',
      token: 'fake-token',
      versions: sampleVersions,
      buttonmash: sampleButtonmash,
      dateStamp: '2026-12-19',
      fetchImpl,
    });
    expect(res.action).toBe('skipped_up_to_date');
    expect(calls).toHaveLength(1);
  });

  it('creates a new Promotion PR and applies the release:promotion label when none is open', async () => {
    const { calls, fetchImpl } = makeFakeFetch([
      {
        status: 200,
        body: {
          ahead_by: 1,
          behind_by: 2,
          commits: [{ sha: 'abcdef1234567', commit: { message: 'fix(ui): clean toast focus' } }],
        },
      },
      { status: 201, body: { name: 'release:promotion' } },
      { status: 200, body: [] },
      {
        status: 201,
        body: { number: 42, html_url: 'https://github.com/eventools-io/panoptes/pull/42' },
      },
      { status: 200, body: [{ name: 'release:promotion' }] },
    ]);

    const res = await reconcilePromotionPr({
      repo: 'eventools-io/panoptes',
      token: 'fake-token',
      versions: sampleVersions,
      buttonmash: sampleButtonmash,
      dateStamp: '2026-12-19',
      fetchImpl,
    });
    expect(res.action).toBe('created');
    expect(res.number).toBe(42);
    expect(res.behindBy).toBe(2);
    expect(res.body).toContain('**2** commits not yet in `nightly`');
    expect(calls.map((c) => c.method)).toEqual(['GET', 'POST', 'GET', 'POST', 'POST']);
  });

  it('updates an existing open Promotion PR idempotently instead of opening a duplicate', async () => {
    const { calls, fetchImpl } = makeFakeFetch([
      {
        status: 200,
        body: {
          ahead_by: 2,
          commits: [
            { sha: 'fedcba7654321', commit: { message: 'feat(ci): upgrade verify lanes' } },
          ],
        },
      },
      { status: 422, body: { message: 'already_exists' } },
      {
        status: 200,
        body: [{ number: 42, body: `${PROMOTION_MARKER}\nold body` }],
      },
      {
        status: 200,
        body: { number: 42, html_url: 'https://github.com/eventools-io/panoptes/pull/42' },
      },
      { status: 200, body: [{ name: 'release:promotion' }] },
    ]);

    const res = await reconcilePromotionPr({
      repo: 'eventools-io/panoptes',
      token: 'fake-token',
      versions: sampleVersions,
      buttonmash: sampleButtonmash,
      dateStamp: '2026-12-20',
      fetchImpl,
    });
    expect(res.action).toBe('updated');
    expect(res.number).toBe(42);
    expect(calls[3]?.method).toBe('PATCH');
  });
});
