// The stored graph and its chains: a build stored and its chains computed, a chain that closes
// itself when a step disappears and opens again when it comes back, an accepted chain kept as it is,
// a build that did not read the whole tree closing nothing, an admin's target mark recomputing at
// once, findings on nodes, and the capabilities that read it all back. Real Postgres.

import { withRuntimeTestDb } from '@panoptes/db';
import type { Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type Actor, encodeCursor } from './define.js';
import { catalogSnapshotSchema, indexCatalog } from './graph/live.js';
import type { GraphEdgeInput, GraphNodeInput } from './graph/model.js';
import type { LiveCatalog } from './graph/store.js';
import { fileFinding, invoke, recomputeChains, storeGraph } from './index.js';
import {
  NOW,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000e2', ['read']);
const TRIAGE_TOKEN = tokenActor('00000000-0000-4000-8000-0000000000e3', ['read', 'triage']);
const ADMIN_TOKEN = tokenActor('00000000-0000-4000-8000-0000000000e1', ['admin']);

async function accounts(owner: Sql): Promise<{ admin: Actor; triager: Actor }> {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const triager: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage'],
  };
  return { admin, triager };
}

const NODES: GraphNodeInput[] = [
  { natural: 'entry:anonymous', kind: 'entry', label: 'An anonymous visitor', attrs: {} },
  { natural: 'role:anon', kind: 'role', label: 'anon', attrs: {} },
  {
    natural: 'table:public.api_keys',
    kind: 'table',
    label: 'public.api_keys',
    attrs: { rls: false },
    target: { value: 9, reason: 'holds keys, tokens or secrets' },
  },
  { natural: 'table:public.notes', kind: 'table', label: 'public.notes', attrs: { rls: false } },
];

const ACTS: GraphEdgeInput = {
  kind: 'acts_as',
  from: 'entry:anonymous',
  to: 'role:anon',
  strength: 1,
  inferred: false,
  evidence: { note: 'An unsigned request runs as anon.' },
  attrs: {},
};
const READS_KEYS: GraphEdgeInput = {
  kind: 'may_read',
  from: 'role:anon',
  to: 'table:public.api_keys',
  strength: 0.8,
  inferred: true,
  evidence: {
    path: 'supabase/migrations/1_init.sql',
    line: 3,
    statement: 'create table public.api_keys (id int)',
  },
  attrs: { via: 'no_rls', granted: 'default' },
};
const READS_NOTES: GraphEdgeInput = { ...READS_KEYS, to: 'table:public.notes' };

async function build(
  db: Sql,
  edges: GraphEdgeInput[],
  complete = true,
  at = NOW,
  catalogOverride?: LiveCatalog | null
): Promise<void> {
  await db`
    insert into repos (name, url, branches, enabled)
    values ('repo1', 'https://github.com/example/repo1.git', array['main'], true)
    on conflict (name) do nothing`;
  await db.begin(async (tx) => {
    await storeGraph(tx, {
      repo: 'repo1',
      branch: 'main',
      commit: 'abc',
      complete,
      nodes: NODES,
      edges,
      counts: { nodes: {}, edges: {}, not_read: {} },
      at,
    });
    await recomputeChains(tx, 'repo1', 'main', at, catalogOverride);
  });
}

const listSchema = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      kind: z.string(),
      rule: z.string(),
      status: z.string(),
      severity: z.string(),
      score: z.number(),
    })
  ),
});

async function chains(db: Sql, status: string): Promise<z.infer<typeof listSchema>['items']> {
  return listSchema.parse(await invoke(ctxFor(db, READER), 'chains.list', { status })).items;
}

describe('chains', () => {
  it('scores a stored path and a combination, and closes both when a step disappears', () =>
    withRuntimeTestDb(async (db) => {
      await build(db, [ACTS, READS_KEYS, READS_NOTES]);
      const open = await chains(db, 'open');
      expect(open.map((c) => `${c.kind} ${c.rule} ${c.severity} ${c.score}`).sort()).toEqual([
        'combination target-table-exposed high 7.2',
        'path path high 7.2',
      ]);
      // The read of api_keys is gone from a complete build: both close themselves.
      await build(db, [ACTS, READS_NOTES], true, new Date(NOW.getTime() + 60_000));
      expect(await chains(db, 'open')).toEqual([]);
      expect((await chains(db, 'broken')).length).toBe(2);
      const gone = await db<{ n: number }[]>`
        select count(*)::int as n from graph_edges where gone_at is not null and kind = 'may_read'`;
      expect(gone[0]?.n).toBe(1);
      // It comes back: the chains open again, as the same records.
      await build(db, [ACTS, READS_KEYS, READS_NOTES], true, new Date(NOW.getTime() + 120_000));
      const back = await chains(db, 'open');
      expect(back.map((c) => c.id).sort()).toEqual(open.map((c) => c.id).sort());
    }));

  it('stores a build that names a node or an edge twice once', () =>
    withRuntimeTestDb(async (db) => {
      await db`
        insert into repos (name, url, branches, enabled)
        values ('repo1', 'https://github.com/example/repo1.git', array['main'], true)`;
      const stored = await db.begin((tx) =>
        storeGraph(tx, {
          repo: 'repo1',
          branch: 'main',
          commit: 'abc',
          complete: true,
          nodes: [...NODES, ...NODES],
          edges: [ACTS, ACTS, READS_KEYS],
          counts: { nodes: {}, edges: {}, not_read: {} },
          at: NOW,
        })
      );
      expect([stored.edges, stored.edges_without_node]).toEqual([2, 0]);
      const rows = await db<{ n: number }[]>`select count(*)::int as n from graph_nodes`;
      expect(rows[0]?.n).toBe(NODES.length);
    }));

  it('closes nothing after a build that did not read the whole tree', () =>
    withRuntimeTestDb(async (db) => {
      await build(db, [ACTS, READS_KEYS]);
      await build(db, [ACTS], false, new Date(NOW.getTime() + 60_000));
      expect((await chains(db, 'open')).length).toBe(2);
      const gone = await db<{ n: number }[]>`
        select count(*)::int as n from graph_nodes where gone_at is not null`;
      expect(gone[0]?.n).toBe(0);
    }));

  it('keeps an accepted chain accepted, requires a signed-in account and refuses to triage a broken one', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { triager } = await accounts(owner);
      await build(db, [ACTS, READS_KEYS]);
      const [first] = await chains(db, 'open');
      if (first === undefined) throw new Error('no chain');
      await expectCode(
        invoke(ctxFor(db, READER), 'chains.triage', {
          id: first.id,
          status: 'accepted',
          reason: 'x',
        }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, TRIAGE_TOKEN), 'chains.triage', {
          id: first.id,
          status: 'accepted',
          reason: 'x',
        }),
        'forbidden'
      );
      const triaged = z
        .object({ status: z.string(), triage_reason: z.object({ text: z.string() }) })
        .parse(
          await invoke(ctxFor(db, triager), 'chains.triage', {
            id: first.id,
            status: 'accepted',
            reason: 'public by design',
          })
        );
      expect(triaged.status).toBe('accepted');
      expect(triaged.triage_reason.text).toBe('public by design');
      await build(db, [ACTS, READS_KEYS], true, new Date(NOW.getTime() + 60_000));
      expect((await chains(db, 'accepted')).map((c) => c.id)).toEqual([first.id]);
      await build(db, [ACTS], true, new Date(NOW.getTime() + 120_000));
      await expectCode(
        invoke(ctxFor(db, triager), 'chains.triage', { id: first.id, status: 'open', reason: 'y' }),
        'conflict'
      );
    }));

  it('moves a chain the live catalog refutes out of the open count, and back when it is confirmed', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { triager } = await accounts(owner);
      const makeCatalog = (apiKeysSelect: boolean): LiveCatalog => {
        const snapshot = catalogSnapshotSchema.parse({
          taken_at: NOW.toISOString(),
          as_role: 'login',
          server_version: '17.6',
          schemas: [{ name: 'public', usage: { anon: true } }],
          relations: [
            {
              schema: 'public',
              name: 'api_keys',
              kind: 'r',
              rls: false,
              rls_forced: false,
              options: '',
              select: { anon: apiKeysSelect, authenticated: true },
              write: { anon: false, authenticated: false },
            },
          ],
          policies: null,
          functions: null,
        });
        return { snapshot, index: indexCatalog(snapshot) };
      };
      // No source tied: nothing is checked.
      await build(db, [ACTS, READS_KEYS]);
      const live = async () =>
        db<{ status: string; live_state: string; live_reason: string | null }[]>`
          select status, live_state, live_reason from chains order by key`;
      expect((await live()).map((c) => c.live_state)).toEqual(['not_checked', 'not_checked']);
      // anon holds no SELECT live: both chains are contradicted and leave the open count.
      await build(
        db,
        [ACTS, READS_KEYS],
        true,
        new Date(NOW.getTime() + 60_000),
        makeCatalog(false)
      );
      expect(await live()).toEqual([
        {
          status: 'contradicted',
          live_state: 'contradicted',
          live_reason: 'Step 2: anon holds no SELECT on public.api_keys live.',
        },
        {
          status: 'contradicted',
          live_state: 'contradicted',
          live_reason: 'Step 2: anon holds no SELECT on public.api_keys live.',
        },
      ]);
      expect(await chains(db, 'open')).toEqual([]);
      const [first] = await chains(db, 'contradicted');
      if (first === undefined) throw new Error('no chain');
      const filtered = listSchema.parse(
        await invoke(ctxFor(db, READER), 'chains.list', {
          status: 'contradicted',
          live_state: 'contradicted',
        })
      );
      expect(filtered.items.length).toBe(2);
      expect(
        listSchema.parse(
          await invoke(ctxFor(db, READER), 'chains.list', {
            status: 'contradicted',
            live_state: 'confirmed',
          })
        ).items
      ).toEqual([]);
      const detail = z
        .object({
          live_state: z.string(),
          live_reason: z.object({ text: z.string() }),
          steps: z.object({ text: z.string() }),
        })
        .parse(await invoke(ctxFor(db, READER), 'chains.get', { id: first.id }));
      expect(detail.live_state).toBe('contradicted');
      expect(detail.live_reason.text).toBe('Step 2: anon holds no SELECT on public.api_keys live.');
      const steps = z
        .array(z.object({ live: z.object({ state: z.string() }) }))
        .parse(JSON.parse(detail.steps.text));
      expect(steps.map((step) => step.live.state)).toEqual([
        'not_checked',
        'contradicted',
        'confirmed',
      ]);
      await invoke(ctxFor(db, triager), 'chains.triage', {
        id: first.id,
        status: 'accepted',
        reason: 'known',
      });
      await build(
        db,
        [ACTS, READS_KEYS],
        true,
        new Date(NOW.getTime() + 120_000),
        makeCatalog(true)
      );
      expect((await live()).map((c) => [c.status, c.live_state]).sort()).toEqual([
        ['accepted', 'confirmed'],
        ['open', 'confirmed'],
      ]);
      // Refuted again: the open one leaves the open count, the accepted one stays accepted.
      await build(
        db,
        [ACTS, READS_KEYS],
        true,
        new Date(NOW.getTime() + 180_000),
        makeCatalog(false)
      );
      expect((await live()).map((c) => [c.status, c.live_state]).sort()).toEqual([
        ['accepted', 'contradicted'],
        ['contradicted', 'contradicted'],
      ]);
    }));

  it('recomputes at once when an admin marks a node a target, or not one', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { admin, triager } = await accounts(owner);
      await build(db, [ACTS, READS_KEYS, READS_NOTES]);
      const search = z.object({ items: z.array(z.object({ id: z.guid() })) });
      const notes = search.parse(await invoke(ctxFor(db, READER), 'graph.search', { q: 'notes' }))
        .items[0];
      const keys = search.parse(await invoke(ctxFor(db, READER), 'graph.search', { q: 'api_keys' }))
        .items[0];
      if (notes === undefined || keys === undefined) throw new Error('nodes missing');
      await expectCode(
        invoke(ctxFor(db, triager), 'graph.mark_target', {
          id: notes.id,
          target: true,
          reason: 'x',
        }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, ADMIN_TOKEN), 'graph.mark_target', {
          id: notes.id,
          target: true,
          reason: 'x',
        }),
        'forbidden'
      );
      await invoke(ctxFor(db, admin), 'graph.mark_target', {
        id: notes.id,
        target: true,
        reason: 'holds customer notes',
      });
      await invoke(ctxFor(db, admin), 'graph.mark_target', {
        id: keys.id,
        target: false,
        reason: 'test keys only',
      });
      const open = await chains(db, 'open');
      // notes is now a target (a path and an exposed-table combination); api_keys no longer is.
      expect(open.map((c) => `${c.kind} ${c.rule}`).sort()).toEqual([
        'combination target-table-exposed',
        'path path',
      ]);
      const detail = z
        .object({ target: z.object({ label: z.object({ text: z.string() }) }) })
        .parse(await invoke(ctxFor(db, READER), 'chains.get', { id: open[0]?.id }));
      expect(detail.target.label.text).toBe('public.notes');
      expect((await chains(db, 'broken')).length).toBe(2);
      // The mark survives a rebuild.
      await build(db, [ACTS, READS_KEYS, READS_NOTES], true, new Date(NOW.getTime() + 60_000));
      expect((await chains(db, 'open')).length).toBe(2);
      // Clearing the mark restores the rule defaults.
      await invoke(ctxFor(db, admin), 'graph.mark_target', { id: keys.id, target: null });
      await invoke(ctxFor(db, admin), 'graph.mark_target', { id: notes.id, target: null });
      const restored = await chains(db, 'open');
      expect(restored).toHaveLength(2);
    }));

  it('closes the open chains and marks the graph gone when the repository is no longer watched', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { admin } = await accounts(owner);
      await build(db, [ACTS, READS_KEYS]);
      expect((await chains(db, 'open')).length).toBe(2);
      await invoke(ctxFor(db, admin), 'repos.remove', { name: 'repo1' });
      expect(await chains(db, 'open')).toEqual([]);
      expect((await chains(db, 'broken')).length).toBe(2);
      const live = await db<{ n: number }[]>`
        select (select count(*) from graph_nodes where gone_at is null)
             + (select count(*) from graph_edges where gone_at is null) as n`;
      expect(Number(live[0]?.n)).toBe(0);
    }));

  it('reads a node with its edges and evidence, and a chain with its steps and findings', () =>
    withRuntimeTestDb(async (db) => {
      await db`
        insert into assets (kind, key, name) values ('repo', 'repo:repo1', 'repo1')
        on conflict do nothing`;
      await db.begin((tx) =>
        fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'panoptes:supabase-rls-missing',
          asset_key: 'repo:repo1',
          title: 'Row-level security is never enabled on public.api_keys',
          severity: 'high',
          anchor: 'supabase:table:public.api_keys',
          location: { path: 'supabase/migrations/1_init.sql', start_line: 3 },
          evidence: { check: 'supabase-rls-missing', object: 'public.api_keys' },
          ref: 'main',
        })
      );
      await build(db, [ACTS, READS_KEYS]);
      const node = z
        .object({
          items: z.array(
            z.object({ id: z.guid(), target: z.object({ value: z.number() }).nullable() })
          ),
        })
        .parse(
          await invoke(ctxFor(db, READER), 'graph.search', { kind: 'table', targets_only: true })
        ).items;
      expect(node.length).toBe(1);
      const neighbors = z
        .object({
          edges: z.array(
            z.object({
              kind: z.string(),
              direction: z.string(),
              evidence: z.object({ text: z.string() }),
              strength: z.number(),
            })
          ),
          chains: z.array(z.object({ id: z.guid() })),
        })
        .parse(await invoke(ctxFor(db, READER), 'graph.neighbors', { id: node[0]?.id }));
      const read = neighbors.edges.find((e) => e.kind === 'may_read');
      expect(read?.direction).toBe('in');
      expect(read?.strength).toBe(0.8);
      expect(JSON.parse(read?.evidence.text ?? '{}')).toMatchObject({
        path: 'supabase/migrations/1_init.sql',
        line: 3,
      });
      expect(neighbors.edges.some((e) => e.kind === 'finding_on')).toBe(true);
      expect(neighbors.chains.length).toBe(2);
      const detail = z
        .object({
          steps: z.object({ text: z.string() }),
          findings: z.array(z.object({ rule_id: z.string() })),
        })
        .parse(await invoke(ctxFor(db, READER), 'chains.get', { id: neighbors.chains[0]?.id }));
      const steps = z
        .array(z.object({ text: z.string(), to_id: z.guid().nullable() }))
        .parse(JSON.parse(detail.steps.text));
      expect(steps.map((s) => s.text)).toContain('public.api_keys holds keys, tokens or secrets.');
      expect(steps.at(-1)?.to_id).toBe(node[0]?.id);
      expect(detail.findings.map((f) => f.rule_id)).toEqual(['panoptes:supabase-rls-missing']);
    }));

  it('rejects adversarial cursors without internal errors on graph.search and chains.list', () =>
    withRuntimeTestDb(async (db) => {
      await build(db, [ACTS, READS_KEYS]);
      const uuid = '00000000-0000-4000-8000-000000000001';
      await expectCode(
        invoke(ctxFor(db, READER), 'graph.search', {
          cursor: encodeCursor([String.fromCharCode(0), uuid]),
        }),
        'invalid_input'
      );
      await expectCode(
        invoke(ctxFor(db, READER), 'graph.search', {
          cursor: encodeCursor([String.fromCharCode(0xd800), uuid]),
        }),
        'invalid_input'
      );
      for (const capability of ['graph.search', 'chains.list'] as const) {
        for (const cursor of adversarialCursors()) {
          const outcome = await invoke(ctxFor(db, READER), capability, { cursor }).then(
            () => 'page',
            (error: unknown) => (error as { code?: string }).code
          );
          expect(['page', 'invalid_input'], `${capability} ${cursor}`).toContain(outcome);
        }
      }
    }));

  it('paginates graph.search cleanly when node labels exceed cursor length limits', () =>
    withRuntimeTestDb(async (db) => {
      const prefix = 'long_table_name_'.repeat(35); // 560 chars
      await db`
        insert into graph_nodes (key, natural_key, kind, label, source, repo, branch, first_seen_at, last_seen_at)
        values
          ('repo1:main:table:a', 'table:a', 'table', ${prefix + 'a'}, 'scanner', 'repo1', 'main', ${NOW}, ${NOW}),
          ('repo1:main:table:b', 'table:b', 'table', ${prefix + 'b'}, 'scanner', 'repo1', 'main', ${NOW}, ${NOW}),
          ('repo1:main:table:c', 'table:c', 'table', ${prefix + 'c'}, 'scanner', 'repo1', 'main', ${NOW}, ${NOW})`;
      const pageSchema = z.object({
        items: z.array(z.object({ id: z.guid(), label: z.object({ text: z.string() }) })),
        next_cursor: z.string().nullable(),
      });
      const seen: string[] = [];
      let cursor: string | undefined;
      for (;;) {
        const page = pageSchema.parse(
          await invoke(ctxFor(db, READER), 'graph.search', {
            limit: 1,
            ...(cursor === undefined ? {} : { cursor }),
          })
        );
        for (const item of page.items) seen.push(item.label.text);
        if (page.next_cursor === null) break;
        expect(page.next_cursor.length).toBeLessThanOrEqual(512);
        cursor = page.next_cursor;
      }
      expect(seen.sort()).toEqual([prefix + 'a', prefix + 'b', prefix + 'c']);
    }));
});
