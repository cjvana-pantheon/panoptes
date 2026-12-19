import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { fileFinding, pullRequestAsset } from '@panoptes/capabilities';
import { jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { nextPath as ghNextPath } from '../github/read.js';
import { nextPath as pullsNextPath } from './client.js';
import { listOpenPulls, reviewerComments } from './github.js';
import { pullAdvisoryMatcher, pullsScan } from './scan.js';

const NOW = new Date('2026-12-19T00:00:00.000Z');

describe('Round 2 pulls and github hardening', () => {
  it('sanitizes NUL bytes and split surrogate pairs in PR metadata and review comments', async () => {
    const titleWithSurrogate = `${'x'.repeat(999)}\uD83D\uDE00\u0000end`;
    const bodyWithNul = `review\u0000${'y'.repeat(3995)}\uD83D\uDE00`;
    const fetcher: typeof fetch = (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/pulls?state=open')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                number: 7,
                title: titleWithSurrogate,
                user: { login: 'u\u00001' },
                html_url: 'https://github.com/o/r/pull/7',
                head: { ref: 'feat/\u0000x', sha: 'a'.repeat(40), repo: { full_name: 'o/r' } },
                base: { ref: 'main', repo: { full_name: 'o/r' } },
              },
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      if (url.includes('/comments')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              {
                user: { login: 'bot' },
                body: bodyWithNul,
                path: 'src/\u0000a.ts',
                line: 1,
                html_url: 'https://github.com/o/r/pull/7#c1',
                created_at: '2026-12-19T00:00:00Z',
              },
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      return Promise.resolve(
        new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } })
      );
    };
    const reader = { apiUrl: 'https://api.github.com', fetch: fetcher };
    const listed = await listOpenPulls(reader, 'o/r', new AbortController().signal);
    expect(listed.ok).toBe(true);
    if (listed.ok) {
      expect(listed.pulls[0]?.title.isWellFormed()).toBe(true);
      expect(listed.pulls[0]?.title).not.toContain('\u0000');
      expect(listed.pulls[0]?.headRef).not.toContain('\u0000');
      expect(listed.pulls[0]?.author).not.toContain('\u0000');
    }
    const reviews = await reviewerComments(reader, 'o/r', 7, 'bot', new AbortController().signal);
    expect(reviews.ok).toBe(true);
    if (reviews.ok) {
      expect(reviews.comments[0]?.body.isWellFormed()).toBe(true);
      expect(reviews.comments[0]?.body).not.toContain('\u0000');
      expect(reviews.comments[0]?.path).not.toContain('\u0000');
    }
  });

  it('rejects parent-directory traversal in GitHub Link nextPath helpers', () => {
    const evil = '<https://api.github.com/repos/o/r/../../admin>; rel="next"';
    expect(pullsNextPath(evil, 'https://api.github.com')).toBeUndefined();
    expect(ghNextPath(evil, 'https://api.github.com')).toBeUndefined();
  });

  it('rethrows abort errors from pullAdvisoryMatcher instead of masking as ok: false', async () => {
    const controller = new AbortController();
    controller.abort();
    const matcher = pullAdvisoryMatcher('https://api.osv.dev', () =>
      Promise.reject(new Error('aborted'))
    );
    await expect(
      matcher(
        null as never,
        [
          {
            ecosystem: 'npm',
            package: 'lodash',
            version: '4.17.20',
            previous: null,
            file: 'package-lock.json',
            direct: true,
            prod: true,
          },
        ],
        controller.signal
      )
    ).rejects.toThrow();
  });

  it('never closes non-PR-owned findings or findings of unconfigured hooks on pull assets', async () => {
    const scratchDir = await mkdtemp(path.join(tmpdir(), 'panoptes-pulls-r2-'));
    let openPulls: unknown[] = [
      {
        number: 1,
        title: 'Clean PR',
        user: { login: 'dev' },
        html_url: 'https://github.com/o/r/pull/1',
        head: { ref: 'feat', sha: 'b'.repeat(40), repo: { full_name: 'o/r' } },
        base: { ref: 'main', repo: { full_name: 'o/r' } },
      },
    ];
    const fetcher: typeof fetch = (input) => {
      const url =
        typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes('/pulls?state=open')) {
        return Promise.resolve(
          new Response(JSON.stringify(openPulls), {
            status: 200,
            headers: { 'content-type': 'application/json' },
          })
        );
      }
      if (url.includes('/pulls/1/files')) {
        return Promise.resolve(
          new Response(
            JSON.stringify([
              { filename: 'README.md', status: 'modified', sha: '1'.repeat(40), patch: '+hi' },
            ]),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      if (url.includes('/git/blobs/')) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              content: Buffer.from('hi\n').toString('base64'),
              encoding: 'base64',
              size: 3,
            }),
            { status: 200, headers: { 'content-type': 'application/json' } }
          )
        );
      }
      return Promise.resolve(
        new Response('[]', { status: 200, headers: { 'content-type': 'application/json' } })
      );
    };

    try {
      await withRuntimeTestDb(async (db) => {
        await db`
          insert into repos (name, url, branches, enabled)
          values ('r2-pr', 'https://github.com/o/r', array['main'], true)`;

        await db.begin(async (tx) => {
          const asset = await pullRequestAsset(tx, 'r2-pr', 1, NOW);
          // Non-PR-owned posture finding on pull asset: must NEVER be closed by pulls.scan.
          await fileFinding(tx, NOW, {
            source: 'posture',
            rule_id: 'custom:manual-review',
            asset_key: asset.key,
            anchor: 'manual-1',
            title: 'Manual security note on PR',
            severity: 'medium',
          });
          // Intel finding on pull asset: must NOT be closed when matchVersions is undefined.
          await fileFinding(tx, NOW, {
            source: 'intel',
            rule_id: 'GHSA-1111-2222-3333',
            asset_key: asset.key,
            anchor: 'npm/lodash@4.17.20',
            title: 'Intel advisory on PR',
            severity: 'high',
          });
        });

        const handler = pullsScan({
          scratchDir,
          github: { apiUrl: 'https://api.github.com', fetch: fetcher },
          scan: {}, // No opengrep/gitleaks, no matchVersions, no checkSupply
          now: () => NOW,
        });
        const job = jobFromRow({
          id: '00000000-0000-4000-8000-0000000000e1',
          kind: 'pulls.scan',
          payload: { repo: 'r2-pr' },
          state: 'claimed',
          priority: 0,
          run_after: NOW,
          attempts: 1,
          max_attempts: 3,
          lease_seconds: 900,
          claimed_by: null,
          claimed_at: NOW,
          heartbeat_at: NOW,
          result: null,
          error: null,
          dedupe_key: null,
          created_at: NOW,
          finished_at: null,
        });
        const ctx = {
          db,
          heartbeat: () => Promise.resolve(),
          signal: new AbortController().signal,
        };

        // Run 1: PR #1 scanned without matchVersions -> neither posture nor intel finding is closed!
        await handler(job, ctx);
        const afterScan = await db<{ source: string; status: string }[]>`
          select f.source, f.status from findings f join assets a on a.id = f.asset_id
          where a.key = 'pull:r2-pr#1' order by f.source`;
        expect(afterScan).toEqual([
          { source: 'intel', status: 'open' },
          { source: 'posture', status: 'open' },
        ]);

        // Run 2: PR #1 closes -> PR-owned intel finding closes, but posture finding stays open!
        openPulls = [];
        await handler(job, ctx);
        const afterClose = await db<{ source: string; status: string }[]>`
          select f.source, f.status from findings f join assets a on a.id = f.asset_id
          where a.key = 'pull:r2-pr#1' order by f.source`;
        expect(afterClose).toEqual([
          { source: 'intel', status: 'fixed' },
          { source: 'posture', status: 'open' },
        ]);
      });
    } finally {
      await rm(scratchDir, { recursive: true, force: true });
    }
  });
});
