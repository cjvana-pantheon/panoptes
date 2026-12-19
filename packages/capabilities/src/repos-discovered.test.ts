// repos.discovered: the repositories the daily discovery saw, the platform's watch beside each (by
// owner/name, without letter case, enabled only), the open posture finding of one not watched, a
// name repos.add can take without overwriting another watch, and how many each owner's listing
// saw. GitHub wrote the names, so they come back as untrusted text. Real Postgres.

import { withRuntimeTestDb } from '@panoptes/db';
import type { Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { fileFinding, invoke, registry } from './index.js';
import { ctxFor, expectCode, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000f1', ['read']);
const NOW = new Date('2026-12-11T12:00:00.000Z');

async function seed(db: Sql): Promise<void> {
  await db`
    insert into repos (name, url, branches, enabled)
    values ('acme.example', 'https://github.com/acme/app.git', array['main'], true),
           ('northwind', '/repos/elsewhere/northwind', array['main'], true),
           ('old', 'https://github.com/acme/old-thing', array['main'], false)`;
  await db`
    insert into discovered_repos (full_name, owner, name, visibility, archived, default_branch,
                                  pushed_at, url, seen_at, gone_at)
    values
      ('acme/app', 'acme', 'acme.example', 'private', false, 'staging',
       ${NOW}, 'https://github.com/acme/app', ${NOW}, null),
      ('acme/northwind', 'acme', 'northwind', 'private', false, 'main', ${NOW},
       'https://github.com/acme/northwind', ${NOW}, null),
      ('acme/old-thing', 'acme', 'old-thing', 'public', false, 'master', null,
       null, ${NOW}, null),
      ('acme/archive-demo', 'acme', 'archive-demo', 'private', true, 'main', null,
       null, ${NOW}, null),
      ('acme/gone', 'acme', 'gone', 'private', false, 'main', null, null, ${NOW},
       ${NOW})`;
  await db`
    insert into discovery_runs (kind, scope, checked_at, outcome, not_run_class, seen)
    values ('github_repos', 'acme', ${NOW}, 'ok', null, 4)`;
  await db`insert into assets (kind, key, name) values ('repo', 'github:acme/northwind', 'p')`;
  await db.begin(async (tx) => {
    await fileFinding(tx, NOW, {
      source: 'posture',
      rule_id: 'discovery:repo-not-watched',
      asset_key: 'github:acme/northwind',
      anchor: 'acme/northwind',
      title: 'Repository acme/northwind is not watched by the platform',
      severity: 'medium',
    });
  });
}

const resultSchema = z.object({
  owners: z.array(
    z.object({
      owner: z.object({ untrusted: z.literal(true), text: z.string() }),
      outcome: z.string(),
      not_run_class: z.string().nullable(),
      seen: z.number().nullable(),
    })
  ),
  items: z.array(
    z.object({
      full_name: z.object({ untrusted: z.literal(true), text: z.string() }),
      default_branch: z.object({ text: z.string() }).nullable(),
      archived: z.boolean(),
      gone: z.boolean(),
      watched_as: z.string().nullable(),
      suggested_name: z.string().nullable(),
      finding: z.object({ severity: z.string(), status: z.string() }).nullable(),
    })
  ),
});

describe('repos.discovered', () => {
  it('lists what the token saw, beside the watch, the finding and a name to watch it under', () =>
    withRuntimeTestDb(async (db) => {
      await seed(db);
      const result = resultSchema.parse(
        await invoke(ctxFor(db, READER, NOW), 'repos.discovered', {})
      );
      expect(result.owners).toEqual([
        {
          owner: { untrusted: true, text: 'acme' },
          outcome: 'ok',
          not_run_class: null,
          seen: 4,
        },
      ]);
      const view = result.items.map((item) => [
        item.full_name.text,
        item.watched_as,
        item.suggested_name,
        item.finding?.severity ?? null,
        item.archived,
        item.gone,
      ]);
      // Not watched first (newest push first), then archived, gone and watched ones.
      expect(view).toEqual([
        // northwind's own name belongs to a watch elsewhere: the owner is put in front.
        ['acme/northwind', null, 'acme-northwind', 'medium', false, false],
        // A disabled watch is not a watch, and keeps its name for repos.add to enable.
        ['acme/old-thing', null, 'old', null, false, false],
        ['acme/archive-demo', null, 'archive-demo', null, true, false],
        ['acme/gone', null, 'gone', null, false, true],
        ['acme/app', 'acme.example', null, null, false, false],
      ]);
    }));

  it('is a read capability any read token may call, also over MCP', () =>
    withRuntimeTestDb(async (db) => {
      const capability = registry.find((one) => one.name === 'repos.discovered');
      expect(capability).toMatchObject({ scope: 'read', write: false });
      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'repos.discovered', { other: 1 }),
        'invalid_input'
      );
    }));
});
