// pulls.list and pulls.get: the pull requests the scan saw, each with its findings (filed on the
// pull request's own asset parented to the repository asset) and its reviewer's comments, all as
// outside text where GitHub wrote them; and scans.launch kind pulls. Real Postgres.

import { withRuntimeTestDb } from '@panoptes/db';
import type { Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { fileFinding, invoke, pullRequestAsset } from './index.js';
import {
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000e7', ['read']);
const TRIAGER = tokenActor('00000000-0000-4000-8000-0000000000e8', ['triage']);
const NOW = new Date('2026-12-11T12:00:00.000Z');

async function seed(db: Sql): Promise<void> {
  const repos = await db<{ id: string }[]>`
    insert into repos (name, url, branches, enabled)
    values ('hosted', 'https://github.com/o/r.git', array['main'], true), ('local', '/repos/local', array['main'], true)
    returning id`;
  const repoId = repos[0]?.id ?? '';
  await db`
    insert into pull_requests (repo_id, number, title, author, url, base_ref, head_ref, head_sha,
      from_fork, state, updated_at, seen_at, scanned_sha, scanned_at, scan, review_state,
      review_read_at, review_comments)
    values
      (${repoId}, 1, '<b>Add the client</b>', 'outsider', 'https://github.com/o/r/pull/1', 'main',
       'feature/client', ${'a'.repeat(40)}, true, 'open', ${NOW}, ${NOW}, ${'a'.repeat(40)},
       ${NOW}, '{"files_read": 3, "complete": 1}', 'read', ${NOW},
       '[{"kind": "review_comment", "body": "P1: a secret", "path": "config/app.py", "line": 3}]'),
      (${repoId}, 2, 'Docs', 'member', null, 'main', 'docs', ${'c'.repeat(40)}, false, 'closed',
       ${new Date(NOW.getTime() - 60_000)}, ${NOW}, null, null, '{}', 'no_login', null, '[]')`;
  await db.begin(async (tx) => {
    const asset = await pullRequestAsset(tx, 'hosted', 1, NOW);
    await fileFinding(
      tx,
      NOW,
      {
        source: 'scanner',
        rule_id: 'gitleaks:generic-api-key',
        asset_key: asset.key,
        title: 'A generic-api-key secret is in config/app.py',
        severity: 'high',
        anchor: 'config/app.py#newn#22#0',
        location: { path: 'config/app.py', start_line: 3, pull: 1 },
        ref: 'pull/1',
      },
      true
    );
    await fileFinding(
      tx,
      NOW,
      {
        source: 'intel',
        rule_id: 'GHSA-test-lodash',
        asset_key: asset.key,
        title: 'lodash 4.17.20 is affected',
        severity: 'medium',
        anchor: 'npm/lodash@4.17.20',
        ref: 'pull/1',
      },
      true
    );
  });
}

const itemSchema = z.object({
  repo: z.string(),
  number: z.number(),
  title: z.object({ untrusted: z.literal(true), text: z.string() }),
  state: z.string(),
  from_fork: z.boolean(),
  findings_open: z.number(),
  findings_by_severity: z.record(z.string(), z.number()),
  review_state: z.string(),
  scan: z.record(z.string(), z.number()),
});

describe('pulls.list and pulls.get', () => {
  it('lists open pull requests with their open findings, parents the asset and gets comments', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db);
      // Child asset is parented to repo:hosted, so findings.search({ repo: 'hosted' }) sees them.
      const parentCheck = await db<{ parent_key: string | null }[]>`
        select p.key as parent_key
        from assets a left join assets p on p.id = a.parent_id
        where a.key = 'pull:hosted#1'`;
      expect(parentCheck[0]?.parent_key).toBe('repo:hosted');

      const open = z
        .object({ items: z.array(itemSchema), next_cursor: z.string().nullable() })
        .parse(await invoke(ctxFor(db, READER, NOW), 'pulls.list', {}));
      expect(
        open.items.map((p) => [p.repo, p.number, p.title.text, p.findings_open, p.from_fork])
      ).toEqual([['hosted', 1, '<b>Add the client</b>', 2, true]]);
      expect(open.items[0]?.findings_by_severity).toEqual({ high: 1, medium: 1 });
      expect(open.items[0]?.scan).toEqual({ files_read: 3, complete: 1 });
      const closed = z
        .object({ items: z.array(itemSchema) })
        .parse(
          await invoke(ctxFor(db, READER, NOW), 'pulls.list', { state: 'closed', repo: 'hosted' })
        );
      expect(closed.items.map((p) => [p.number, p.review_state])).toEqual([[2, 'no_login']]);

      const got = z
        .object({
          pull: itemSchema,
          findings: z.array(
            z.object({
              id: z.string(),
              rule_id: z.string(),
              severity: z.string(),
              status: z.string(),
              title: z.object({ untrusted: z.literal(true), text: z.string() }),
            })
          ),
          findings_truncated: z.boolean(),
          review: z.object({
            state: z.string(),
            comments: z.object({ untrusted: z.literal(true), text: z.string() }),
          }),
        })
        .parse(await invoke(ctxFor(db, READER, NOW), 'pulls.get', { repo: 'hosted', number: 1 }));
      expect(got.findings_truncated).toBe(false);
      expect(got.findings.map((f) => [f.rule_id, f.severity, f.status])).toEqual([
        ['gitleaks:generic-api-key', 'high', 'open'],
        ['GHSA-test-lodash', 'medium', 'open'],
      ]);
      // Out-of-range 32-bit int PR number fails input validation cleanly.
      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'pulls.get', { repo: 'hosted', number: 2_147_483_648 }),
        'invalid_input'
      );
      expect(JSON.parse(got.review.comments.text)).toEqual([
        { kind: 'review_comment', body: 'P1: a secret', path: 'config/app.py', line: 3 },
      ]);
      // Triaged through findings.triage, like any finding.
      await invoke(ctxFor(db, TRIAGER, NOW), 'findings.triage', {
        id: got.findings[1]?.id,
        status: 'false_positive',
        reason: 'test only',
      });
      const after = z
        .object({ items: z.array(itemSchema) })
        .parse(await invoke(ctxFor(db, READER, NOW), 'pulls.list', {}));
      expect(after.items[0]?.findings_open).toBe(1);
      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'pulls.get', { repo: 'hosted', number: 9 }),
        'not_found'
      );
    }));

  it('launches a pull request scan of each github.com repository for a signed-in admin', () =>
    withRuntimeTestDb(async (db, owner) => {
      await seed(db);
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const launched = z
        .object({ jobs: z.array(z.object({ kind: z.string() })) })
        .parse(await invoke(ctxFor(db, admin, NOW), 'scans.launch', { kind: 'pulls' }));
      expect(launched.jobs.map((job) => job.kind)).toEqual(['pulls.scan']);
    }));

  it('rejects adversarial cursors without internal errors on pulls.list', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db);
      for (const cursor of adversarialCursors()) {
        const outcome = await invoke(ctxFor(db, READER), 'pulls.list', { cursor }).then(
          () => 'page',
          (error: unknown) => (error as { code?: string }).code
        );
        expect(['page', 'invalid_input'], cursor).toContain(outcome);
      }
    }));

  it('caps pulls.get findings at 500 and sets findings_truncated', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db);
      const [asset] = await db<{ id: string }[]>`
        select id from assets where key = 'pull:hosted#1'`;
      await db`
        insert into findings
          (asset_id, fingerprint, source, rule_id, title, severity, first_seen_at, last_seen_at)
        select ${asset!.id},
               md5('pull-bulk-' || g::text) || md5('pull-bulk2-' || g::text),
               'scanner',
               'opengrep:bulk-' || g::text,
               'Bulk finding ' || g::text,
               'low',
               ${NOW},
               ${NOW}
        from generate_series(1, 505) as g`;
      const got = z
        .object({
          findings: z.array(z.object({ id: z.guid() })),
          findings_truncated: z.boolean(),
        })
        .parse(await invoke(ctxFor(db, READER, NOW), 'pulls.get', { repo: 'hosted', number: 1 }));
      expect(got.findings).toHaveLength(500);
      expect(got.findings_truncated).toBe(true);
    }));
});
