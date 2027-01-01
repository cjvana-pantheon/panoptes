import { createHash, randomUUID } from 'node:crypto';
import { memorySink } from '@panoptes/analytics';
import { type DependabotAlert, untrusted } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { setStatus } from './findings.js';
import {
  type Actor,
  DEPENDABOT_RULE,
  dependabotList,
  findingsGet,
  findingsGroups,
  findingsSearch,
  invoke,
  invokeMcpTool,
  providerSignals,
  saveDependabotSnapshot,
} from './index.js';
import { ctxFor, expectCode, insertAccount, NOW, tokenActor } from './test-support.js';

const repository = 'sample/shop';
const other = 'sample/docs';
const sourceOf = (name: string) =>
  'provider-dependabot-' + createHash('sha256').update(name).digest('hex').slice(0, 16);
const source = sourceOf(repository);
const read = tokenActor(randomUUID(), ['read']);
const run = tokenActor(randomUUID(), ['run']);
const at = (minute: number) => new Date(NOW.getTime() + minute * 60_000);
const alert = (
  number: number,
  state: DependabotAlert['state'] = 'open',
  minute = -1
): DependabotAlert => ({
  number,
  state,
  package_name: '@demo/cart',
  ecosystem: 'npm',
  manifest_path: 'apps/web/package.json',
  severity: 'medium',
  created_at: at(-60).toISOString(),
  updated_at: at(minute).toISOString(),
});

async function feed(db: Sql, name = repository) {
  await db`insert into provider_feeds(source,provider,label,created_at,next_attempt_at,configured)
    values (${sourceOf(name)},'dependabot','Sample',${NOW},${NOW},true)`;
}

// Match the worker boundary. The feed checkpoint is part of the transaction.
function save(db: Sql, minute: number, alerts: DependabotAlert[], name = repository) {
  const checkedAt = at(minute);
  const key = sourceOf(name);
  return db.begin(async (tx) => {
    const n = await saveDependabotSnapshot(tx, {
      source: key,
      repository: name,
      checkedAt,
      alerts,
    });
    await tx`update provider_feeds set collected_through=${checkedAt},last_ok_at=${checkedAt} where source=${key}`;
    return n;
  });
}

async function list(db: Sql, args: Record<string, unknown> = {}) {
  return dependabotList.output.parse(
    await invoke(ctxFor(db, read), 'dependabot.list', { source, ...args })
  );
}

describe('saved Dependabot alerts', () => {
  it('pages one source in GitHub update order, including ties, without creating closed tickets or receipts', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      await feed(db, other);
      expect(await list(db)).toMatchObject({
        last_ok_at: null,
        items: [],
        next_cursor: null,
        counts: { total: 0 },
      });
      expect(await save(db, 0, [], other)).toBe(0);
      expect(await list(db, { source: sourceOf(other) })).toMatchObject({
        last_ok_at: NOW,
        items: [],
        counts: { total: 0 },
      });
      const history = [
        alert(1, 'fixed'),
        alert(2, 'dismissed'),
        alert(3, 'auto_dismissed'),
        alert(4, 'fixed', -2),
      ];
      expect(await save(db, 0, history)).toBe(4);
      expect(await db`select id from findings`).toHaveLength(0);
      expect(await db`select id from assets`).toHaveLength(0);
      const page = await list(db, { limit: 2 });
      expect(page.last_ok_at).toEqual(NOW);
      expect(page.counts).toEqual({
        total: 4,
        open: 0,
        fixed: 2,
        dismissed: 1,
        auto_dismissed: 1,
        missing: 0,
      });
      expect(page.items.map((i) => i.number)).toEqual([3, 2]);
      expect(page.items[0]).toEqual({
        number: 3,
        state: 'auto_dismissed',
        package_name: untrusted('@demo/cart'),
        ecosystem: untrusted('npm'),
        manifest_path: untrusted('apps/web/package.json'),
        severity: 'medium',
        created_at: at(-60),
        updated_at: at(-1),
        last_seen_at: NOW,
        missing: false,
        finding_id: null,
      });
      const next = await list(db, { cursor: page.next_cursor, limit: 2 });
      expect(next.items.map((i) => i.number)).toEqual([1, 4]);
      expect(next.next_cursor).toBeNull();
      for (const filter of ['open', 'fixed', 'dismissed', 'auto_dismissed']) {
        const filtered = await list(db, { state: filter });
        expect(filtered.items.map((i) => i.number)).toEqual(
          history.filter((a) => a.state === filter).map((a) => a.number)
        );
        expect(filtered.counts).toEqual(page.counts);
      }
      await expectCode(list(db, { cursor: page.next_cursor, state: 'open' }), 'invalid_input');
      await expectCode(
        list(db, { cursor: page.next_cursor, source: sourceOf(other) }),
        'invalid_input'
      );
      const open = [alert(1, 'open', 1), ...history.slice(1)];
      expect(await save(db, 2, open)).toBe(1);
      expect(await save(db, 2, open)).toBe(0);
      expect(await save(db, 2, [alert(1)], other)).toBe(1);
      const linked = (await list(db)).items[0];
      const id = z.guid().parse(linked?.finding_id);
      expect((await list(db, { source: sourceOf(other) })).items[0]?.finding_id).not.toBe(id);
      const finding = findingsGet.output.parse(
        await invoke(ctxFor(db, read), 'findings.get', { id })
      );
      expect(finding).toMatchObject({
        id,
        source: 'scanner',
        rule_id: DEPENDABOT_RULE,
        status: 'open',
        severity: 'medium',
        first_seen_at: at(2),
        title: untrusted('Dependabot #1 · sample/shop · @demo/cart'),
        asset: { key: 'repo:sample/shop', kind: 'repo' },
        location: untrusted('{"path":"apps/web/package.json"}'),
      });
      expect(JSON.parse(finding.evidence?.text ?? '{}')).toEqual({
        provider: 'dependabot',
        repository,
        number: 1,
        package_name: '@demo/cart',
        ecosystem: 'npm',
        state: 'open',
        updated_at: at(1).toISOString(),
        missing: false,
      });
      expect(await db`select count(*)::int as n from report_finding_history`).toEqual([{ n: 2 }]);
      for (const table of ['events', 'intake_reports', 'intake_entries', 'jobs', 'alerts'])
        expect(await db`select 1 from ${db(table)}`, table).toHaveLength(0);
      expect((await providerSignals(db, at(2))).size).toBe(0);
    }));

  it('keeps a finding cursor usable across unchanged polls while refreshing the observation', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const originals = [alert(1), alert(2), alert(3)];
      await save(db, 0, originals);
      const ids = (await list(db)).items
        .map((item) => z.guid().parse(item.finding_id))
        .sort()
        .reverse();
      expect(ids).toHaveLength(3);
      let cursor: string | null = null;
      for (const [index, id] of ids.entries()) {
        if (index > 0) expect(await save(db, index * 5, originals)).toBe(0);
        const page: z.output<typeof findingsSearch.output> = findingsSearch.output.parse(
          await invoke(ctxFor(db, read), 'findings.search', {
            repo: repository,
            limit: 1,
            ...(cursor ? { cursor } : {}),
          })
        );
        expect(page.items).toMatchObject([{ id, last_seen_at: at(index * 5) }]);
        cursor = page.next_cursor;
        expect(cursor === null).toBe(index === ids.length - 1);
      }
    }));

  it('shows a consistent observation across alert, detail and sorted finding pages, freezing missing rows', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const originals = [alert(1), alert(2), alert(3)];
      await save(db, 0, originals);
      const initial = await list(db);
      const id = (number: number) =>
        z.guid().parse(initial.items.find((item) => item.number === number)?.finding_id);
      const detail = async (findingId: string) =>
        findingsGet.output.parse(await invoke(ctxFor(db, read), 'findings.get', { id: findingId }));
      expect(await save(db, 2, originals)).toBe(0);
      expect((await detail(id(2))).last_seen_at).toEqual(at(2));
      const local = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, run, at(3)), 'findings.file', {
          asset_key: 'repo:sample/shop',
          source: 'scanner',
          rule_id: 'manual.report',
          title: 'Other report',
          severity: 'medium',
        })
      );
      await save(db, 4, [alert(1), alert(3)]);
      await db`update provider_feeds set last_error='unreachable' where source=${source}`;
      const saved = await list(db);
      expect(saved.last_ok_at).toEqual(at(4));
      expect(saved.counts.missing).toBe(1);
      for (const item of saved.items) {
        const expected = item.number === 2 ? at(2) : at(4);
        expect(item.last_seen_at).toEqual(expected);
        expect((await detail(id(item.number))).last_seen_at).toEqual(expected);
      }
      expect((await detail(local.id)).last_seen_at).toEqual(at(3));
      // Equal stored timestamps use descending UUIDs. An observation only
      // affects the displayed time, so a refresh cannot reshuffle pages.
      const order = [
        { id: local.id, seen: at(3) },
        ...[id(1), id(2), id(3)]
          .sort()
          .reverse()
          .map((key) => ({ id: key, seen: key === id(2) ? at(2) : at(4) })),
      ];
      let cursor: string | null = null;
      for (const [i, expected] of order.entries()) {
        const result: z.output<typeof findingsSearch.output> = findingsSearch.output.parse(
          await invoke(ctxFor(db, read), 'findings.search', {
            repo: repository,
            limit: 1,
            ...(cursor ? { cursor } : {}),
          })
        );
        expect(result.items).toMatchObject([{ id: expected.id, last_seen_at: expected.seen }]);
        cursor = result.next_cursor;
        expect(cursor === null).toBe(i === order.length - 1);
      }
    }));

  it('keeps reviewed handoffs and groups stable on repeat, and preserves tracked or scheduled work on a fix', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const operator: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
      const call = (name: string, args: unknown) => invoke(ctxFor(db, operator, at(2)), name, args);
      const originals = [
        alert(1),
        alert(2),
        alert(3),
        alert(4),
        { ...alert(5), severity: 'critical' as const },
      ];
      await save(db, 0, originals);
      const { items } = await list(db);
      const id = (number: number) =>
        z.guid().parse(items.find((item) => item.number === number)?.finding_id);
      const groups = async (filters: object = {}) =>
        findingsGroups.output.parse(await call('findings.groups', { repo: repository, ...filters }))
          .items;
      const first = await groups();
      expect(first).toMatchObject([
        { title: untrusted('Dependabot alerts · sample/shop'), count: 5, severity: 'critical' },
      ]);
      expect(await groups({ severity: 'critical' })).toMatchObject([
        {
          count: 1,
          title: untrusted('Dependabot #5 · sample/shop · @demo/cart'),
          severity: 'critical',
        },
      ]);
      const preview = async (n: number) =>
        z
          .object({ revision: z.string() })
          .parse(await call('sharing.preview', { finding_id: id(n) }));
      const reviewed = await preview(1);
      expect(await save(db, 1, originals)).toBe(0);
      expect(await groups()).toEqual(first);
      expect(await preview(1)).toEqual(reviewed);
      await call('sharing.prepare', {
        finding_id: id(1),
        revision: reviewed.revision,
        format: 'json',
        method: 'copy',
      });
      for (const n of [1, 2]) {
        const link = z.object({ link_id: z.guid() }).parse(
          await call('sharing.record', {
            finding_id: id(n),
            revision: (await preview(n)).revision,
            change: {
              action: 'linked',
              provider: 'github',
              state: 'open',
              reference: 'sample/shop#' + n,
            },
          })
        );
        if (n === 2)
          await call('sharing.record', {
            finding_id: id(n),
            revision: (await preview(n)).revision,
            change: { action: 'removed', link_id: link.link_id },
          });
      }
      await db`insert into workflow_ticket_meta(kind,id,due_days,labels)
        values ('finding',${id(3)},9,'{}'),('finding',${id(4)},null,array['routed'])`;
      const fixes = originals.map((item) => ({
        ...item,
        state: 'fixed' as const,
        updated_at: at(3).toISOString(),
      }));
      expect(await save(db, 4, fixes)).toBe(5);
      const rows = await db`select a.number,f.status,f.owner_account_id from dependabot_alerts a
        join findings f on f.id=a.finding_id where a.source=${source} order by a.number`;
      expect(rows).toEqual(
        originals.map(({ number }) => ({
          number,
          status: number === 5 ? 'fixed' : 'open',
          owner_account_id: null,
        }))
      );
      expect(await call('sharing.history', { finding_id: id(2) })).toMatchObject({
        items: [{ action: 'removed' }, { action: 'linked' }],
      });
    }));

  it('accepts the full bounded history and caps reads at 200 records without rewriting unchanged alerts', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const history = Array.from({ length: 10_000 }, (_, i) =>
        alert(i + 1, i < 2 ? 'open' : 'fixed')
      );
      expect(await save(db, 0, history)).toBe(history.length);
      const first = await list(db, { limit: 500 });
      expect(first.counts).toMatchObject({ total: 10_000, fixed: 9_998, open: 2 });
      expect(first.items).toHaveLength(200);
      expect(first.items.at(-1)?.number).toBe(9_801);
      const page = await list(db, { cursor: first.next_cursor });
      expect(page.items[0]?.number).toBe(9_800);
      expect(page.items).toHaveLength(50);
      expect(await save(db, 1, history)).toBe(0);
      expect(
        await db`select count(*)::int as n from dependabot_alerts where last_seen_at=${NOW}`
      ).toEqual([{ n: 10_000 }]);
      expect((await list(db, { state: 'open' })).items.map((item) => item.last_seen_at)).toEqual([
        at(1),
        at(1),
      ]);
      await expectCode(save(db, 2, [...history, alert(10_001)]), 'invalid_input');
    }));

  it('retains the last observation on disappearance and records only explicit fixes and recurrences', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const initial = alert(1);
      const results = await Promise.all([save(db, 0, [initial]), save(db, 0, [initial])]);
      expect(results.sort()).toEqual([0, 1]);
      const id = z.guid().parse((await list(db)).items[0]?.finding_id);
      const finding = async () =>
        findingsGet.output.parse(await invoke(ctxFor(db, read), 'findings.get', { id }));
      expect(await save(db, 2, [initial])).toBe(0);
      expect((await list(db)).items[0]?.last_seen_at).toEqual(at(2));
      expect(await save(db, 3, [])).toBe(0);
      expect(await save(db, 4, [])).toBe(0);
      expect(await list(db)).toMatchObject({
        counts: { total: 1, open: 1, missing: 1 },
        items: [{ finding_id: id, last_seen_at: at(2), state: 'open', missing: true }],
      });
      const missing = await finding();
      expect(missing.status).toBe('open');
      expect(missing.evidence?.text).toContain('"missing":true');
      expect(await save(db, 5, [initial])).toBe(1);
      expect((await list(db)).items[0]).toMatchObject({
        missing: false,
        last_seen_at: at(5),
        finding_id: id,
      });
      for (const [i, state] of (['dismissed', 'auto_dismissed'] as const).entries()) {
        expect(await save(db, 7 + i, [alert(1, state, 6 + i)])).toBe(1);
        const dismissed = await finding();
        expect(dismissed.status).toBe('open');
        expect(dismissed.evidence?.text).toContain(state);
      }
      const fixed = alert(1, 'fixed', 9);
      expect(await save(db, 10, [fixed])).toBe(1);
      expect(await finding()).toMatchObject({
        status: 'fixed',
        resolved_at: at(10),
        comments_total: 1,
      });
      expect(await save(db, 11, [fixed])).toBe(0);
      expect(await save(db, 12, [alert(1, 'open', 9.5)])).toBe(1);
      expect(await finding()).toMatchObject({
        id,
        status: 'open',
        first_seen_at: NOW,
        resolved_at: null,
        comments_total: 2,
      });
      expect(await db`select transition from report_finding_history order by id`).toEqual(
        ['opened', 'fixed', 'reopened'].map((transition) => ({ transition }))
      );
      const member: Actor = {
        kind: 'account',
        id: await insertAccount(db, { role: 'member' }),
        scopes: ['triage'],
      };
      await invoke(ctxFor(db, member, at(15)), 'findings.triage', {
        id,
        status: 'fixed',
        reason: 'Locally reviewed',
      });
      await save(db, 16, [alert(1, 'fixed', 13)]);
      await save(db, 17, [alert(1, 'open', 14)]);
      expect(await finding()).toMatchObject({ status: 'fixed', resolved_at: at(15) });
      await save(db, 18, [alert(1, 'fixed', 17)]);
      await save(db, 20, [alert(1, 'open', 19)]);
      expect(await finding()).toMatchObject({ id, status: 'open', resolved_at: null });
    }));

  it('keeps operator decisions and notes, while a real severity change expires prior approval', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      const actor: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
      const call = (name: string, args: unknown) => invoke(ctxFor(db, actor, at(1)), name, args);
      const originals = Array.from({ length: 9 }, (_, i) => alert(i + 1));
      await save(db, 0, originals);
      const records = (await list(db)).items;
      const id = (n: number) =>
        z.guid().parse(records.find((item) => item.number === n)?.finding_id);
      const detail = async (n: number) =>
        findingsGet.output.parse(await call('findings.get', { id: id(n) }));
      await call('findings.assign', { id: id(1), owner_account_id: actor.id });
      await call('findings.comment', { id: id(2), body: 'Reviewed by our team.' });
      for (const [i, status] of [
        'triaged',
        'awaiting_promotion',
        'false_positive',
        'fixed',
        'open',
      ].entries())
        await call('findings.triage', { id: id(3 + i), status, reason: 'Local decision' });
      await db`insert into workflow_ticket_meta(kind,id,due_days,labels) values ('finding',${id(1)},5,array['team'])`;
      for (const n of [8, 9]) {
        const request = z.object({ id: z.guid() }).parse(
          await call('workflow.exceptions_request', {
            finding_id: id(n),
            days: 7,
            reason: 'Temporary review',
          })
        );
        if (n === 8)
          await call('workflow.exceptions_decide', {
            id: request.id,
            decision: 'approve',
            note: 'Approved review',
          });
      }
      const revised = originals.map((a) => alert(a.number, a.number === 6 ? 'open' : 'fixed', 2));
      expect(await save(db, 3, revised)).toBe(9);
      expect(await detail(1)).toMatchObject({
        owner_account_id: actor.id,
        labels: [untrusted('team')],
        due_at: new Date(NOW.getTime() + 5 * 86_400_000),
        status: 'open',
      });
      expect(await detail(2)).toMatchObject({
        status: 'open',
        comments: [{ body: untrusted('Reviewed by our team.') }],
      });
      for (const [i, status] of [
        'triaged',
        'awaiting_promotion',
        'false_positive',
        'fixed',
        'open',
      ].entries())
        expect(await detail(3 + i)).toMatchObject({ status, comments_total: 1 });
      expect(await detail(8)).toMatchObject({ status: 'accepted_risk', request_state: 'approved' });
      expect(await detail(9)).toMatchObject({ status: 'open', request_state: 'pending' });
      const renewed = revised.map((a) =>
        a.number === 8 || a.number === 5
          ? { ...alert(a.number, 'open', 4), severity: 'critical' as const }
          : a
      );
      expect(await save(db, 5, renewed)).toBe(2);
      expect(await detail(8)).toMatchObject({
        status: 'open',
        severity: 'critical',
        request_state: null,
      });
      expect(await detail(5)).toMatchObject({
        status: 'false_positive',
        severity: 'critical',
        false_positive_severity: 'medium',
      });
      expect(
        await db`select state,review_note from workflow_exceptions where finding_id=${id(8)}`
      ).toEqual([{ state: 'superseded', review_note: 'Approved review' }]);
    }));

  it('rejects mixed, stale and ambiguous snapshots atomically, including a retired asset', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      await save(db, 0, [alert(1), alert(2, 'fixed')]);
      const before = await list(db);
      const set = alert(3, 'open', 1);
      await expectCode(save(db, -1, []), 'conflict');
      await expectCode(save(db, 0, []), 'conflict');
      await expectCode(save(db, 2, [set, alert(1, 'fixed', -2)]), 'conflict');
      await expectCode(save(db, 2, [set, alert(1, 'fixed')]), 'conflict');
      await expectCode(
        save(db, 2, [set, { ...alert(1, 'open', 1), created_at: at(-15).toISOString() }]),
        'conflict'
      );
      await expectCode(save(db, 2, [set, set]), 'invalid_input');
      await expectCode(
        save(db, 2, [set, { ...alert(2), manifest_path: '../outside' }]),
        'invalid_input'
      );
      await expectCode(save(db, 2, [set, alert(4, 'open', 4)]), 'invalid_input');
      await expectCode(
        db.begin((tx) =>
          saveDependabotSnapshot(tx, { source, repository: other, checkedAt: at(2), alerts: [set] })
        ),
        'invalid_input'
      );
      await expect(
        db.begin(async (tx) => {
          await saveDependabotSnapshot(tx, { source, repository, checkedAt: at(2), alerts: [set] });
          throw new Error('Simulated checkpoint failure');
        })
      ).rejects.toThrow('Simulated checkpoint failure');
      await db`update assets set retired_at=now() where key='repo:sample/shop'`;
      await expectCode(save(db, 2, [set]), 'conflict');
      await expectCode(save(db, 2, [alert(1), alert(2, 'fixed')]), 'conflict');
      expect(await list(db)).toEqual(before);
      expect(await db`select collected_through from provider_feeds`).toEqual([
        { collected_through: NOW },
      ]);
      expect(await db`select status,evidence->>'missing' as missing from findings`).toEqual([
        { status: 'open', missing: 'false' },
      ]);
      await db`update provider_feeds set current_scope=false,configured=false`;
      await expectCode(save(db, 2, []), 'not_found');
      await expectCode(list(db), 'not_found');
      await db`update provider_feeds set current_scope=true,configured=true`;
      expect(await list(db)).toEqual(before);
    }));

  it('exposes a strict read grant, reserves provenance and sends no report text to analytics', () =>
    withRuntimeTestDb(async (db) => {
      await feed(db);
      await save(db, 0, [alert(1)]);
      const sink = memorySink();
      const call = (actor: Actor, args: unknown) =>
        invoke(
          { ...ctxFor(db, actor), analytics: { face: 'rest', shared: { service: 'api' }, sink } },
          'dependabot.list',
          args
        );
      const answer = await call(read, { source });
      expect(sink.events).toHaveLength(0);
      for (const role of ['member', 'admin'] as const) {
        const actor: Actor = {
          kind: 'account',
          id: await insertAccount(db, { role }),
          scopes: role === 'admin' ? ['admin'] : ['read', 'triage', 'run'],
        };
        expect(await call(actor, { source })).toEqual(answer);
      }
      expect(await invokeMcpTool(ctxFor(db, read), 'dependabot_list', { source })).toEqual(answer);
      await expectCode(call(run, { source }), 'forbidden');
      await expectCode(
        call(
          {
            kind: 'token',
            id: randomUUID(),
            scopes: ['read'],
            prefix: 'Example1',
            ownerAccountId: randomUUID(),
            collector: 'sample',
          },
          { source }
        ),
        'forbidden'
      );
      await expectCode(call(read, { source: sourceOf(other) }), 'not_found');
      for (const invalid of [
        {},
        { source, limit: 0 },
        { source, state: 'other' },
        { source, cursor: 'nonsense' },
        { source, extra: 1 },
        { source: 'provider-dependabot' },
        { source: 'provider-github' },
      ])
        await expectCode(call(read, invalid), 'invalid_input');
      expect(sink.events.length).toBeGreaterThan(0);
      expect(JSON.stringify(sink.events)).not.toMatch(/provider-dependabot|sample|apps\/web|cart/);
      expect(JSON.stringify(await db`select args from audit_log`)).not.toMatch(/apps\/web|cart/);
      const event = {
        event_id: 'fixture',
        action: 'export',
        at: NOW.toISOString(),
        actor: { kind: 'system' },
      };
      for (const key of [source, 'provider-dependabot'])
        await expectCode(
          invoke(ctxFor(db, run), 'events.ingest', { events: [{ ...event, source: key }] }),
          'invalid_input'
        );
      await expectCode(
        invoke(ctxFor(db, run), 'findings.file', {
          rule_id: DEPENDABOT_RULE,
          source: 'scanner',
          asset_key: 'repo:sample/shop',
          severity: 'low',
          anchor: '1',
          title: 'Other',
        }),
        'invalid_input'
      );
      expect(await db`select severity from findings`).toEqual([{ severity: 'medium' }]);
    }));

  it('lowers fixture manifest Dependabot alerts to low with fixture_manifest evidence and honors workspace suppressions', () =>
    withRuntimeTestDb(async (db, owner) => {
      await feed(db);
      const adminId = await insertAccount(owner);
      const [sup] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at, created_by)
        values
          ('Suppress docs dep alert', ${repository}, 'scanner', ${DEPENDABOT_RULE}, 'docs/**',
           'suppress_at_scan', 'Documentation sample lockfile', ${at(60 * 24)}, ${adminId})
        returning id`;

      const fixtureAlert: DependabotAlert = {
        ...alert(101, 'open'),
        package_name: 'Django',
        ecosystem: 'pip',
        manifest_path: 'apps/scanner/src/inventory/fixtures/requirements-dev.txt',
        severity: 'critical',
      };
      const suppressedAlert: DependabotAlert = {
        ...alert(102, 'open'),
        package_name: 'lodash',
        ecosystem: 'npm',
        manifest_path: 'docs/sample/package.json',
        severity: 'high',
      };
      const criticalRealAlert: DependabotAlert = {
        ...alert(103, 'open'),
        package_name: 'openssl',
        ecosystem: 'npm',
        manifest_path: 'docs/sample/package.json',
        severity: 'critical',
      };

      expect(await save(db, 0, [fixtureAlert, suppressedAlert, criticalRealAlert])).toBe(3);

      const rows = await db<
        { title: string; severity: string; status: string; evidence: Record<string, unknown> }[]
      >`select title, severity, status, evidence from findings order by title asc`;
      // #101 (fixture) lowered from critical to low with fixture_manifest: true.
      // #102 (high in docs/**) suppressed by workspace rule -> false_positive (never open).
      // #103 (critical in docs/**) NOT suppressed because allow_critical is false!
      expect(rows).toHaveLength(3);
      expect(rows[0]?.title).toContain('#101');
      expect(rows[0]).toMatchObject({ severity: 'low', status: 'open' });
      expect(rows[0]?.evidence).toMatchObject({ fixture_manifest: true });
      expect(rows[1]?.title).toContain('#102');
      expect(rows[1]).toMatchObject({ severity: 'high', status: 'false_positive' });
      expect(rows[1]?.evidence).toMatchObject({
        suppressed_by: 'workspace_rule',
        suppression_rule_id: sup!.id,
      });
      expect(rows[2]?.title).toContain('#103');
      expect(rows[2]).toMatchObject({ severity: 'critical', status: 'open' });

      const [hitRow] = await owner<{ hit_count: number; last_hit_at: Date | null }[]>`
        select hit_count, last_hit_at from finding_suppressions where id = ${sup!.id}`;
      expect(hitRow).toEqual({ hit_count: 1, last_hit_at: NOW });
    }));

  it('reconciles pre-existing fixture alerts and new suppressions on unchanged polls without misclassifying fixed alerts', () =>
    withRuntimeTestDb(async (db, owner) => {
      await feed(db);
      const adminId = await insertAccount(owner);

      // 1. Seed pre-existing alerts (simulating rows already ingested prior to fixture/suppression rules).
      const preFixture: DependabotAlert = {
        ...alert(201, 'open'),
        package_name: 'Django',
        ecosystem: 'pip',
        manifest_path: 'apps/scanner/src/inventory/fixtures/requirements-dev.txt',
        severity: 'critical',
      };
      const preNormal: DependabotAlert = {
        ...alert(202, 'open'),
        package_name: 'qs',
        ecosystem: 'npm',
        manifest_path: 'docs/examples/package.json',
        severity: 'high',
      };
      const preFixable: DependabotAlert = {
        ...alert(203, 'open'),
        package_name: 'minimist',
        ecosystem: 'npm',
        manifest_path: 'docs/examples/package.json',
        severity: 'high',
      };
      expect(await save(db, 0, [preFixture, preNormal, preFixable])).toBe(3);

      // Simulate legacy pre-Round-3 state for #201 (critical severity without fixture_manifest flag).
      await owner`
        update findings
        set severity = 'critical',
            evidence = evidence - 'fixture_manifest'
        where title like '%#201%'`;

      // Add a new workspace suppression rule matching docs/examples/** after ingestion.
      const [sup] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at, created_by)
        values
          ('Suppress docs examples', ${repository}, 'scanner', ${DEPENDABOT_RULE}, 'docs/examples/**',
           'auto_false_positive', 'Sample lockfile only', ${at(60 * 24)}, ${adminId})
        returning id`;

      // 2. Next poll: #201 & #202 are UNCHANGED on GitHub, while #203 transitioned to fixed upstream.
      const fixed203: DependabotAlert = {
        ...preFixable,
        state: 'fixed',
        updated_at: at(1).toISOString(),
      };
      expect(await save(db, 2, [preFixture, preNormal, fixed203])).toBe(1);

      const rows = await db<
        { title: string; severity: string; status: string; evidence: Record<string, unknown> }[]
      >`select title, severity, status, evidence from findings order by title asc`;
      expect(rows).toHaveLength(3);
      // #201 demoted from critical -> low with fixture_manifest: true even though GitHub alert was unchanged!
      expect(rows[0]?.title).toContain('#201');
      expect(rows[0]).toMatchObject({ severity: 'low', status: 'open' });
      expect(rows[0]?.evidence).toMatchObject({ fixture_manifest: true });
      // #202 reconciled to false_positive by newly created suppression rule even though unchanged!
      expect(rows[1]?.title).toContain('#202');
      expect(rows[1]).toMatchObject({ severity: 'high', status: 'false_positive' });
      expect(rows[1]?.evidence).toMatchObject({
        suppressed_by: 'workspace_rule',
        suppression_rule_id: sup!.id,
      });
      // #203 transitioned to fixed upstream -> MUST be 'fixed', NOT 'false_positive', and NOT tagged suppressed_by!
      expect(rows[2]?.title).toContain('#203');
      expect(rows[2]).toMatchObject({ severity: 'high', status: 'fixed' });
      expect(rows[2]?.evidence.suppressed_by).toBeUndefined();

      // Only #202 counted as a suppression hit (#203 was fixed, not open).
      const [hitsAfterFirst] = await owner<{ hit_count: number }[]>`
        select hit_count from finding_suppressions where id = ${sup!.id}`;
      expect(hitsAfterFirst).toEqual({ hit_count: 1 });

      // 3. Subsequent unchanged poll is a complete no-op (zero rewrites, hit_count stays 1).
      expect(await save(db, 3, [preFixture, preNormal, fixed203])).toBe(0);
      const [hitsAfterSecond] = await owner<{ hit_count: number }[]>`
        select hit_count from finding_suppressions where id = ${sup!.id}`;
      expect(hitsAfterSecond).toEqual({ hit_count: 1 });
    }));

  describe('accepted risk when the stored severity changes', () => {
    const later = (
      severity: DependabotAlert['severity'],
      state: DependabotAlert['state'] = 'open'
    ) => ({
      ...alert(1, state, 2),
      severity,
    });
    async function accept(db: Sql, owner: Sql, how: 'bulk' | 'exception') {
      const admin = await insertAccount(owner);
      const actor: Actor = {
        kind: 'account',
        id: admin,
        scopes: ['read', 'triage', 'run', 'admin'],
      };
      const [row] = await db<{ id: string }[]>`select id from findings`;
      const id = row?.id ?? '';
      if (how === 'bulk')
        await invoke(ctxFor(db, actor), 'findings.bulk_triage', {
          items: [{ finding_id: id, status: 'accepted_risk', reason: 'Accepted in review' }],
        });
      else
        await invoke(ctxFor(db, actor), 'workflow.exceptions_accept', {
          finding_id: id,
          days: 30,
          reason: 'Accepted in review',
        });
      return async () =>
        findingsGet.output.parse(await invoke(ctxFor(db, read), 'findings.get', { id }));
    }

    it('reopens a bulk-accepted alert when GitHub raises its severity', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'bulk');
        await save(db, 3, [later('critical')]);
        const found = await detail();
        expect(found).toMatchObject({
          status: 'open',
          severity: 'critical',
          reopened_at: at(3),
          suppressed_reason: null,
          comments_total: 2,
        });
        expect(found.comments[0]).toMatchObject({
          author_kind: 'system',
          body: untrusted('open - Risk acceptance ended: severity was medium and is now critical.'),
        });
      }));

    it('keeps a bulk acceptance until GitHub exceeds the severity that was accepted', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'bulk');
        for (const [minute, severity] of [
          [3, 'low'],
          [5, 'medium'],
          [7, 'low'],
        ] as const) {
          await save(db, minute, [{ ...alert(1, 'open', minute - 1), severity }]);
          // The accepted severity stays on record, because the next report is compared with it.
          expect(await detail(), severity).toMatchObject({
            status: 'accepted_risk',
            severity: 'medium',
            comments_total: 1,
          });
        }
        await save(db, 9, [{ ...alert(1, 'open', 8), severity: 'high' }]);
        expect(await detail()).toMatchObject({
          status: 'open',
          severity: 'high',
          comments_total: 2,
        });
      }));

    it('shows the lower GitHub severity again once someone reopens the finding', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'bulk');
        const lowered = later('low');
        await save(db, 3, [lowered]);
        const { id } = await detail();
        await owner.begin((tx) =>
          setStatus(tx, [id], 'open', 'Look at it again', { kind: 'system' }, at(4))
        );
        await save(db, 5, [lowered]);
        expect(await detail()).toMatchObject({ status: 'open', severity: 'low' });
      }));

    it('ends a formal exception when GitHub lowers the severity', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'exception');
        await save(db, 3, [later('low')]);
        expect(await detail()).toMatchObject({
          status: 'open',
          severity: 'low',
          comments_total: 2,
        });
      }));

    it('says why a formal exception ended', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'exception');
        await save(db, 3, [later('critical')]);
        const found = await detail();
        expect(found).toMatchObject({ status: 'open', request_state: null, comments_total: 2 });
        expect(found.comments[0]).toMatchObject({
          author_kind: 'system',
          body: untrusted('Risk exception ended: severity was medium and is now critical.'),
        });
      }));

    it.each([
      ['fixed', 'bulk'],
      ['dismissed', 'bulk'],
      ['fixed', 'exception'],
    ] as const)(
      'ends the acceptance when a %s alert returns at a higher severity (%s)',
      (state, how) =>
        withRuntimeTestDb(async (db, owner) => {
          await feed(db);
          await save(db, 0, [{ ...alert(1), severity: 'low' }]);
          const detail = await accept(db, owner, how);
          // Nothing is open upstream, so the severity that was accepted stays on record.
          await save(db, 3, [later('critical', state)]);
          expect(await detail()).toMatchObject({
            status: 'accepted_risk',
            severity: 'low',
            comments_total: 1,
          });
          await save(db, 5, [{ ...alert(1, 'open', 4), severity: 'critical' }]);
          const found = await detail();
          expect(found).toMatchObject({ status: 'open', severity: 'critical', comments_total: 2 });
          expect(found.comments[0]?.body.text).toContain('severity was low and is now critical.');
        })
    );

    it('keeps the acceptance when a fixed alert returns at the same severity', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await save(db, 0, [alert(1)]);
        const detail = await accept(db, owner, 'bulk');
        await save(db, 3, [later('medium', 'fixed')]);
        await save(db, 5, [alert(1, 'open', 4)]);
        expect(await detail()).toMatchObject({
          status: 'accepted_risk',
          severity: 'medium',
          comments_total: 1,
        });
      }));

    it('keeps the acceptance when GitHub fixes an alert that a rule had lowered', () =>
      withRuntimeTestDb(async (db, owner) => {
        await feed(db);
        await owner`insert into finding_suppressions
            (name,repo_name,source,rule_pattern,action,target_severity,reason,expires_at,created_by)
          values ('Internal tool',${repository},'scanner',${DEPENDABOT_RULE},'lower_severity','low',
            'Not reachable from outside',${at(60 * 24)},${await insertAccount(owner)})`;
        await save(db, 0, [{ ...alert(1), severity: 'high' }]);
        const detail = await accept(db, owner, 'bulk');
        expect(await detail()).toMatchObject({ status: 'accepted_risk', severity: 'low' });
        // The rule covers open alerts only, so the fix carries the raw severity.
        const unchanged = { status: 'accepted_risk', severity: 'low', comments_total: 1 };
        await save(db, 3, [later('high', 'fixed')]);
        expect(await detail()).toMatchObject(unchanged);
        await save(db, 5, [{ ...alert(1, 'open', 4), severity: 'high' }]);
        expect(await detail()).toMatchObject(unchanged);
      }));
  });
});
