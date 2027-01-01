import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  PROMOTION_MARKER,
  buildPromotionPrBody,
  formatPromotionStepSummary,
  reconcilePromotionPr,
} from './nightly-promo.mjs';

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

  it('names the qualified commit and lists only the commits up to it', async () => {
    const commit = 'c'.repeat(40);
    const { calls, fetchImpl } = makeFakeFetch([
      { status: 200, body: { object: { sha: commit } } },
      {
        status: 200,
        body: { ahead_by: 1, commits: [{ sha: commit, commit: { message: 'fix(ci): one' } }] },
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
      commit,
      dateStamp: '2026-12-31',
      fetchImpl,
    });
    expect(res.action).toBe('created');
    expect(res.body).toContain(`Qualified commit: \`${commit}\``);
    expect(calls[0]?.url).toMatch(/\/git\/ref\/heads\/nightly$/);
    expect(calls[1]?.url).toMatch(new RegExp(`/compare/main\\.\\.\\.${commit}$`));
  });

  it('leaves the Promotion PR alone when nightly has newer commits than the qualified one', async () => {
    const { calls, fetchImpl } = makeFakeFetch([
      { status: 200, body: { object: { sha: 'd'.repeat(40) } } },
    ]);
    const res = await reconcilePromotionPr({
      repo: 'eventools-io/panoptes',
      token: 'fake-token',
      commit: 'c'.repeat(40),
      dateStamp: '2026-12-31',
      fetchImpl,
    });
    expect(res.action).toBe('skipped_moved_on');
    expect(formatPromotionStepSummary(res)).toContain('has newer commits');
    expect(calls).toHaveLength(1);
  });

  it('fails when it cannot read where nightly points', async () => {
    const { fetchImpl } = makeFakeFetch([{ status: 404, body: { message: 'Not Found' } }]);
    await expect(
      reconcilePromotionPr({
        repo: 'eventools-io/panoptes',
        token: 'fake-token',
        commit: 'c'.repeat(40),
        fetchImpl,
      })
    ).rejects.toThrow('Failed to read nightly: HTTP 404');
  });

  it('falls back gracefully when GitHub Actions is forbidden from creating pull requests (HTTP 403)', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-nightly-promo-'));
    const bodyOut = join(dir, 'promotion-pr-body.md');
    try {
      const { calls, fetchImpl } = makeFakeFetch([
        {
          status: 200,
          body: {
            ahead_by: 1,
            behind_by: 0,
            commits: [{ sha: 'abcdef1234567', commit: { message: 'fix(ci): nightly checkout' } }],
          },
        },
        { status: 403, body: { message: 'Resource not accessible by integration' } },
        { status: 200, body: [] },
        {
          status: 403,
          body: {
            message: 'GitHub Actions is not permitted to create or approve pull requests.',
          },
        },
      ]);

      const res = await reconcilePromotionPr({
        repo: 'eventools-io/panoptes',
        token: 'fake-token',
        versions: sampleVersions,
        buttonmash: sampleButtonmash,
        deskDigest: 'ghcr.io/eventools-io/panoptes/desk@sha256:' + '1'.repeat(64),
        scannerDigest: 'ghcr.io/eventools-io/panoptes/scanner@sha256:' + '2'.repeat(64),
        bodyOut,
        dateStamp: '2026-12-20',
        fetchImpl,
      });

      expect(res.action).toBe('manual_required');
      expect(res.reason).toBe('github_actions_pr_creation_forbidden');
      expect(res.bodyOut).toBe(bodyOut);
      expect(res.manualCommand).toContain('gh pr create --repo eventools-io/panoptes');
      expect(res.manualCommand).toContain('--base main --head nightly');
      expect(res.manualCommand).toContain(`--body-file ${bodyOut}`);
      expect(res.manualCommand).toContain('--label release:promotion');
      expect(readFileSync(bodyOut, 'utf8')).toBe(`${res.body}\n`);
      expect(calls.map((c) => c.method)).toEqual(['GET', 'POST', 'GET', 'POST']);

      const summary = formatPromotionStepSummary(res);
      expect(summary).toContain('Manual Promotion PR required');
      expect(summary).toContain('PANOPTES_PROMOTE_TOKEN');
      expect(summary).toContain(res.manualCommand);
      expect(summary).toContain(PROMOTION_MARKER);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('still fails non-zero on real API errors (401, 500, and non-policy 403)', async () => {
    for (const err of [
      { status: 401, body: { message: 'Bad credentials' } },
      { status: 500, body: { message: 'Internal Server Error' } },
      { status: 403, body: { message: 'API rate limit exceeded' } },
    ]) {
      const { fetchImpl } = makeFakeFetch([
        {
          status: 200,
          body: {
            ahead_by: 1,
            behind_by: 0,
            commits: [{ sha: 'abcdef1234567', commit: { message: 'fix(ci): test' } }],
          },
        },
        { status: 201, body: { name: 'release:promotion' } },
        { status: 200, body: [] },
        err,
      ]);

      await expect(
        reconcilePromotionPr({
          repo: 'eventools-io/panoptes',
          token: 'fake-token',
          versions: sampleVersions,
          buttonmash: sampleButtonmash,
          dateStamp: '2026-12-20',
          fetchImpl,
        })
      ).rejects.toThrow(`HTTP ${err.status}`);
    }
  });
});
