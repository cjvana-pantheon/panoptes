import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { untrusted } from '@panoptes/core';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { alertsSearch, casesSearch, casesGet } from './cases.js';
import { invokeWith } from './invoke.js';
import { ctxFor, insertAccount, tokenActor, NOW } from './test-support.js';
import type { Actor } from './define.js';

async function seed(db: Sql) {
  const id = await insertAccount(db, { role: 'member' });
  const actor: Actor = { kind: 'account', id, scopes: ['read', 'triage', 'run'] };
  const token = tokenActor(randomUUID(), ['read']);
  const read = (name: string, input: unknown, by: Actor = actor) =>
    invokeWith([alertsSearch, casesSearch, casesGet], ctxFor(db, by), name, input);
  const ids = z.array(z.object({ id: z.guid() }));
  await db`update accounts set display_name='<Case owner>' where id=${id}`;
  const cases = ids.parse(
    await db`insert into cases(title,written_by_kind,severity,assignee_account_id)
 values('Follow 5%_ change','system','high',${id}),('Follow 56X change','system','info',null)
 returning id`
  );
  const first = cases[0]!.id;
  await db`with rule as (
 insert into detections (key,title,severity,definition,created_by) values ('desk_sync','<Desk 2%_ review>','high','{}','system') returning id
 ) insert into alerts(detection_id,case_id,severity,first_event_at,last_event_at)
 select rule.id,${first},'high',${NOW},${NOW} from rule`;
  return { first, read, token, id };
}
it('matches literal rule labels and keys and retains the same untrusted name on the case', () =>
  withRuntimeTestDb(async (db) => {
    const { read, first, token } = await seed(db);
    const expected = { detection: 'desk_sync', detection_title: untrusted('<Desk 2%_ review>') };
    for (const q of ['Desk_Sy', '2%_ R']) {
      expect(await read('alerts.search', { q }, token)).toMatchObject({ items: [expected] });
    }
    expect(await read('alerts.search', { q: '2%_ OTHER' })).toMatchObject({ items: [] });
    expect(await read('alerts.search', { q: 'Desk', state: 'closed' })).toMatchObject({
      items: [],
    });
    expect(await read('cases.get', { id: first })).toMatchObject({ alerts: [expected] });
  }));
it('combines title, exact id, severity, paging and assignment, keeping owner labels inside signed-in views', () =>
  withRuntimeTestDb(async (db) => {
    const { read, first, token, id } = await seed(db);
    const result = { id: first, assignee_name: untrusted('<Case owner>') };
    for (const q of ['5%_', first.toUpperCase()]) {
      expect(await read('cases.search', { q })).toMatchObject({ items: [result] });
    }
    expect(await read('cases.search', { q: first.slice(0, 15) })).toMatchObject({ items: [] });
    expect(
      await read('cases.search', { q: 'FOLLOW', severity: 'info', assignee_account_id: id })
    ).toMatchObject({ items: [] });
    const slice = z.object({
      items: z.array(z.object({ id: z.guid() })),
      next_cursor: z.string().nullable(),
    });
    const a = slice.parse(await read('cases.search', { q: 'follow', limit: 1 }));
    const b = slice.parse(
      await read('cases.search', { q: 'follow', limit: 1, cursor: a.next_cursor })
    );
    expect(new Set([...a.items, ...b.items].map((r) => r.id)).size).toBe(2);
    expect(b.next_cursor).toBeNull();
    expect(await read('cases.get', { id: first })).toMatchObject(result);
    expect(await read('cases.search', { q: first }, token)).toMatchObject({
      items: [{ assignee_name: null }],
    });
    expect(await read('cases.get', { id: first }, token)).toMatchObject({ assignee_name: null });
    await db`update accounts set disabled_at=now() where id=${id}`;
    const other: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
    expect(await read('cases.search', { q: first }, other)).toMatchObject({
      items: [{ assignee_name: null }],
    });
    expect(await read('cases.get', { id: first }, other)).toMatchObject({ assignee_name: null });
  }));
it('excludes rejected filter values from logging and requires read access', () =>
  withRuntimeTestDb(async (db) => {
    const { read } = await seed(db);
    for (const name of ['cases.search', 'alerts.search']) {
      await expect(read(name, { q: 'private-query'.repeat(20) })).rejects.toMatchObject({
        code: 'invalid_input',
      });
      await expect(
        read(name, { q: 'private-query' }, tokenActor(randomUUID(), ['run']))
      ).rejects.toMatchObject({ code: 'forbidden' });
    }
    const rows =
      await db`select args from audit_log where capability in ('cases.search','alerts.search')`;
    expect(rows.length).toBeGreaterThanOrEqual(2);
    expect(JSON.stringify(rows)).not.toContain('private-query');
  }));
