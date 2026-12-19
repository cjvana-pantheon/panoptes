import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { it, expect } from 'vitest';
import type { Actor } from './define.js';
import { invokeWith } from './invoke.js';
import { inboxCapabilities } from './inbox.js';
import { ctxFor, expectCode, insertAccount, tokenActor, auditRows } from './test-support.js';

async function operator(db: Sql, admin = false) {
  const id = await insertAccount(db, { role: admin ? 'admin' : 'member' });
  const actor: Actor = { kind: 'account', id, scopes: admin ? ['admin'] : ['read', 'triage'] };
  return { id, actor, call: commands(db, actor) };
}
function commands(db: Sql, actor: Actor) {
  return (name: string, input: object = {}) =>
    invokeWith(inboxCapabilities, ctxFor(db, actor, new Date()), 'notifications.' + name, input);
}

it('snapshots active recipients, enforces owner-scoped reads and keeps separate receipts', () =>
  withRuntimeTestDb(async (db) => {
    const alice = await operator(db),
      bob = await operator(db);
    await insertAccount(db, { disabled: true });
    await db`insert into cases(title,severity,written_by_kind) values ('Synthetic review','high','system')`;
    const later = await operator(db);
    const [record] = await db<
      { id: string; subject_id: string }[]
    >`select id,subject_id from inbox_notices`;
    if (!record) throw new Error('Expected a case notification');
    expect(await alice.call('list')).toMatchObject({
      items: [
        {
          kind: 'case_opened',
          read_at: null,
          context: { untrusted: true, text: 'Synthetic review' },
          href: '/cases/' + record.subject_id,
        },
      ],
      next_cursor: null,
    });
    expect(await db`select account_id from inbox_recipients`).toHaveLength(2);
    const input = { ids: [record.id] };
    await expectCode(alice.call('mark_read', { ...input, account_id: bob.id }), 'invalid_input');
    const read = commands(db, tokenActor(randomUUID(), ['read'], { ownerAccountId: alice.id }));
    expect(await read('count')).toEqual({ unread: 1 });
    await expectCode(read('mark_read', input), 'forbidden');
    expect(await later.call('mark_read', input)).toEqual({ changed: 0 });
    expect(await alice.call('mark_read', input)).toEqual({ changed: 1 });
    expect(await alice.call('mark_read', input)).toEqual({ changed: 0 });
    expect(await read('count')).toEqual({ unread: 0 });
    expect(await bob.call('count')).toEqual({ unread: 1 });
    expect(
      (await auditRows(db)).filter(
        (r) => r.capability === 'notifications.mark_read' && r.outcome === 'ok'
      )
    ).toHaveLength(3);
    expect(await alice.call('list', { unread: true })).toEqual({ items: [], next_cursor: null });
  }));

it('keeps stable pages when many records share the same creation time', () =>
  withRuntimeTestDb(async (db) => {
    const { call } = await operator(db);
    await db`insert into cases(title,severity,written_by_kind)
      select 'Fixture '||n,'medium','system' from generate_series(1,3)n`;
    const first = (await call('list', { limit: 2 })) as {
      items: { id: string }[];
      next_cursor: string;
    };
    const last = (await call('list', { limit: 2, cursor: first.next_cursor })) as typeof first;
    expect(first.items).toHaveLength(2);
    expect(last.next_cursor).toBeNull();
    expect(new Set(first.items.concat(last.items).map((r) => r.id)).size).toBe(3);
    await expectCode(call('list', { cursor: 'not a cursor' }), 'invalid_input');
    expect(await call('list', { kind: 'proposal' })).toMatchObject({ items: [] });
  }));

it('requires a signed-in administrator and prevents stale writes or a muted inbox', () =>
  withRuntimeTestDb(async (db) => {
    const admin = await operator(db, true),
      member = await operator(db);
    const credential = commands(
      db,
      tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id })
    );
    const mute = { kind: 'case_opened', version: 1, inbox: false, discord: false };
    await expectCode(member.call('settings_set', mute), 'forbidden');
    await expectCode(credential('settings_set', mute), 'forbidden');
    await expectCode(credential('test'), 'forbidden');
    await expectCode(admin.call('test'), 'conflict');
    await admin.call('settings_set', mute);
    await expectCode(admin.call('settings_set', mute), 'conflict');
    await db`insert into cases(title,severity,written_by_kind) values ('Muted','low','system')`;
    await admin.call('settings_set', { ...mute, inbox: true, version: 2 });
    expect(await member.call('count')).toEqual({ unread: 0 });
    await db`update inbox_topics set inbox=false where kind not in ('case_opened','alert')`;
    const result = await Promise.allSettled([
      admin.call('settings_set', { ...mute, version: 3 }),
      admin.call('settings_set', { ...mute, kind: 'alert' }),
    ]);
    expect(result.filter((x) => x.status === 'fulfilled')).toHaveLength(1);
    expect(await db`select kind from inbox_topics where inbox`).toHaveLength(1);
  }));

it('queues only a fixed admin test, rate limits the team and audits the request', () =>
  withRuntimeTestDb(async (db) => {
    const { call } = await operator(db, true);
    await db`update inbox_runtime set channel='ready',checked_at=now()`;
    await expectCode(call('test', { message: 'arbitrary' }), 'invalid_input');
    expect(await call('test')).toEqual({ queued: true });
    await expectCode(call('test'), 'rate_limited');
    expect(await call('settings_get')).toMatchObject({
      channel: 'ready',
      last_test: { delivery: 'queued' },
    });
    await db`update inbox_runtime set checked_at=now()-interval '7 minutes'`;
    expect(await call('settings_get')).toMatchObject({ channel: 'stale' });
    expect(await call('count')).toEqual({ unread: 0 });
    expect((await auditRows(db)).filter((r) => r.outcome === 'ok')).toMatchObject([
      { capability: 'notifications.test' },
    ]);
  }));

it('deduplicates finding, alert, case and manual handoff transitions and rolls back aborted changes', () =>
  withRuntimeTestDb(async (db) => {
    const { call } = await operator(db);
    await db`with a as (insert into assets(kind,key,name) values('repo','sample','Example') returning id)
      insert into findings(asset_id,source,fingerprint,rule_id,title,severity)
      select id,'scanner','sample-finding','sample-rule','Imported','medium' from a`;
    await db`update findings set severity='high'`;
    await db`update findings set severity='critical'`;
    await db`with d as (insert into detections(key,title,severity,definition,created_by)
      values ('sample','Example','medium','{}','system') returning id)
      insert into alerts(detection_id,severity,first_event_at,last_event_at,event_count)
        select id,'medium',now(),now(),3 from d`;
    await db`update alerts set event_count=5`;
    await db`insert into cases(title,severity,written_by_kind) values ('Example','low','system')`;
    await db`update cases set severity='high'`;
    await db`update cases set severity='medium'`;
    await db`update cases set severity='high'`;
    await db`update cases set status='closed'`;
    await db`update cases set status='open'`;
    await db`insert into response_actions(source,digest,expires_at,reason,action,target_kind,target_id,proposed_by_kind)
      values('manual-staging',repeat('a',64),now()+interval '1 day','Review access','review','sample','one','system')`;
    await db`update response_actions set state='approved'`;
    const [action] = await db<
      { id: string }[]
    >`update response_actions set state='done' returning id`;
    expect(await call('list', { kind: 'response' })).toMatchObject({
      items: [{ href: '/response/' + action?.id, message: 'Response completed.' }],
    });
    await expect(
      db.begin(async (tx) => {
        await tx`insert into cases(title,severity,written_by_kind) values ('Rolled back','high','system')`;
        throw new Error('rollback');
      })
    ).rejects.toThrow('rollback');
    expect(
      (await db<{ kind: string }[]>`select kind from inbox_notices order by kind`).map(
        (r) => r.kind
      )
    ).toEqual(['alert', 'case_opened', 'case_raised', 'finding', 'proposal', 'response']);
  }));

it('notifies once for opted-in workflows and playbooks and once per repeated job failure', () =>
  withRuntimeTestDb(async (db) => {
    const { call } = await operator(db);
    await db`insert into jobs(kind,state) select 'summary','failed' from generate_series(1,4)`;
    await db`update jobs set state='failed'`;
    await db`insert into jobs(kind,state) values ('summary','done')`;
    await db`insert into jobs(kind,state) select 'summary','failed' from generate_series(1,3)`;
    expect(await call('count')).toEqual({ unread: 2 });
    await db`with r as (insert into workflow_rules(name,kind,filters,actions) values ('Fixture','alert','{}','{}') returning id)
      insert into workflow_applications(rule_id,kind,subject_id,severity,change_id,applied_at,outcome,notify)
      select id,'alert',gen_random_uuid(),'high',gen_random_uuid(),now(),'{}',enabled from r, (values(true),(false)) f(enabled)`;
    const item = randomUUID(),
      op = randomUUID();
    for (let i = 0; i < 2; i++)
      await db`select inbox_notify('playbook','case',${item}::uuid,${op}::uuid,'low',now())`;
    expect(await call('count')).toEqual({ unread: 4 });
  }));
