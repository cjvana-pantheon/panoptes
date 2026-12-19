import { randomUUID } from 'node:crypto';
import { timelineRecords } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { casesUpdate, casesAddNote } from './cases.js';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import { playbooksCapabilities } from './playbooks.js';
import { responseCapabilities, responseList, responsePropose } from './response.js';
import {
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  insertToken,
  NOW,
  SYSTEM,
  tokenActor,
} from './test-support.js';
import { timelineCapabilities } from './timeline.js';

const registry = [
  ...timelineCapabilities,
  casesUpdate,
  casesAddNote,
  ...responseCapabilities,
  ...playbooksCapabilities,
];
const [history, conclude, exporter] = timelineCapabilities;
function client(db: Sql, actor: Actor) {
  const call = (name: string, input: object) =>
    invokeWith(registry, ctxFor(db, actor), name, input);
  return {
    call,
    list: async (case_id: string, extra: object = {}) =>
      history.output.parse(await call(history.name, { case_id, ...extra })),
    sign: async (case_id: string, revision: string, extra: object = {}) =>
      conclude.output.parse(
        await call(conclude.name, {
          case_id,
          revision,
          assessment: 'expected',
          brief: '  Private observation  ',
          ...extra,
        })
      ),
    download: async (case_id: string, revision: string, format = 'json') =>
      exporter.output.parse(await call(exporter.name, { case_id, revision, format })),
  };
}
async function open(db: Sql) {
  const id = randomUUID();
  await db`insert into cases(id,title,severity,written_by_kind,opened_at,updated_at) values
    (${id},'Private case','medium','system',${NOW},${NOW})`;
  return id;
}
async function seed(db: Sql) {
  const id = await open(db),
    author = await insertAccount(db);
  return { id, author, ...client(db, { kind: 'account', id: author, scopes: ['admin'] }) };
}
async function linkActivity(db: Sql, id: string) {
  const alert = randomUUID();
  await db`insert into detections(key,title,severity,definition,created_by) values
    ('sample_activity','Private rule','high','{}','system')`;
  await db`insert into events(ingest_key,source,actor_kind,actor_id,at,action,outcome)
    values('sample','sample-app','user','private-person',${NOW},'export','success')`;
  await db`insert into alerts(id,detection_id,case_id,severity,at,event_count,event_ids,first_event_at,last_event_at,summary)
    select ${alert},d.id,${id},'medium',${NOW},3,array[e.id],e.at,e.at,'Private summary'
    from detections d cross join events e where d.key='sample_activity'`;
  await db`update alerts set event_count=4,updated_at=${NOW} where id=${alert}`;
  return alert;
}
it('keeps dated case changes, reassignments, note authors and alert counts without attributing subsequent edits to the creator', () =>
  withRuntimeTestDb(async (db) => {
    const { id, author, call, list } = await seed(db);
    const other = await insertAccount(db, { role: 'member' });
    const alert = await linkActivity(db, id);
    await call('cases.update', { id, severity: 'high', assignee_account_id: author });
    await call('cases.update', { id, assignee_account_id: other });
    await call('cases.update', { id, status: 'closed', assignee_account_id: null });
    await call('cases.update', { id, status: 'closed' });
    await call('cases.update', { id, status: 'open' });
    await call('cases.add_note', { id, body: 'Private note' });
    await db`update cases set verdict='benign' where id=${id}`;
    const page = await list(id);
    expect(page.summary).toMatchObject({
      alerts: 1,
      reported_events: 4,
      retained_events: 1,
      first_activity: NOW,
      last_activity: NOW,
      assigned: false,
      severity: 'high',
      status: 'open',
      verdict: 'benign',
      notes: 1,
      operations: 12,
    });
    expect(page.items.map((v) => v.state)).toEqual([
      'opened',
      'new',
      'new',
      'high',
      'assigned',
      'reassigned',
      'closed',
      'unassigned',
      'closed',
      'open',
      'added',
      'benign',
    ]);
    const cases = (await list(id, { group: 'case' })).items;
    expect(cases.filter((x) => x.category === 'assignment').map((x) => x.assignee_id)).toEqual([
      author,
      other,
      null,
    ]);
    expect(
      cases
        .filter((x) => x.category === 'status')
        .map((x) => [x.previous_state, x.state, x.actor_kind])
    ).toEqual([
      ['open', 'closed', null],
      ['closed', 'open', null],
    ]);
    expect(
      (await list(id, { group: 'alerts' })).items.map((x) => [
        x.record_id,
        x.state,
        x.event_count,
        x.detail?.text,
      ])
    ).toEqual([
      [alert, 'new', 3, 'sample_activity'],
      [alert, 'new', 4, 'sample_activity'],
      [alert, 'closed', 4, 'sample_activity'],
    ]);
    expect((await list(id, { group: 'notes' })).items[0]).toMatchObject({
      detail: { untrusted: true, text: 'Private note' },
      actor_id: author,
      actor_kind: 'account',
    });
    expect((await list(id, { group: 'conclusions' })).items).toEqual([]);
    const different = await open(db);
    expect((await list(different)).summary).toMatchObject({
      alerts: 0,
      retained_events: 0,
      operations: 1,
    });
    await expectCode(list(randomUUID()), 'not_found');
  }));

it('tracks completed and reopened tasks, draft reviews and proposal decisions without treating any as signoff', () =>
  withRuntimeTestDb(async (db) => {
    const { id, author, call, list } = await seed(db);
    await call('playbooks.run', { case_id: id, key: 'case_review' });
    const task = z
      .object({ id: z.guid() })
      .parse(await call('playbooks.task_add', { case_id: id, title: 'Private task' }));
    for (const [revision, done] of [
      [1, true],
      [2, false],
    ] as const) {
      await call('playbooks.task_update', { case_id: id, id: task.id, revision, done });
    }
    const { id: runner } = await insertToken(db, { owner: author, scopes: ['investigate'] });
    const item = randomUUID();
    await db`insert into analysis_items(id,kind,subject_id,state) values(${item},'case',${id},'done')`;
    for (const outcome of ['accepted', 'dismissed']) {
      const run = randomUUID();
      await db`insert into investigator_runs(id,item_id,case_id,runner_id,evidence_hash,started_at,outcome)
      values(${run},${item},${id},${runner},'sample',${NOW},'running')`;
      await db`update investigator_runs set outcome='draft',finished_at=${NOW} where id=${run}`;
      await db`update investigator_runs set outcome=${outcome},reviewed_at=${NOW},reviewed_by=${author} where id=${run}`;
    }
    const proposed = responsePropose.output.parse(
      await call('response.propose', {
        case_id: id,
        source: 'manual-staging',
        action: 'review_access',
        target_id: 'private-account',
        reason: 'Private context',
      })
    );
    const row = responseList.output.parse(await call('response.list', { id: proposed.id }))
      .items[0];
    const decision = { id: proposed.id, digest: row?.digest };
    await call('response.approve', decision);
    await call('response.record', { ...decision, outcome: 'done', note: 'Private response' });
    const progress = (await list(id, { group: 'tasks' })).items;
    expect(progress.find((r) => r.category === 'checklist')?.state).toBe('manual');
    expect(progress.filter((r) => r.record_id === task.id).map((x) => x.state)).toEqual([
      'pending',
      'done',
      'pending',
    ]);
    expect((await list(id, { group: 'drafts' })).items.map((x) => x.state)).toEqual([
      'running',
      'draft',
      'accepted',
      'running',
      'draft',
      'dismissed',
    ]);
    expect(
      (await list(id, { group: 'responses' })).items.map((x) => [x.state, x.actor_id])
    ).toEqual([
      ['proposed', author],
      ['approved', author],
      ['done', author],
    ]);
    expect((await list(id, { group: 'responses' })).items[1]?.detail).toEqual({
      untrusted: true,
      text: 'Review access',
    });
    const final = await list(id);
    expect(final.summary).toMatchObject({
      completed: 0,
      approvals: 1,
      proposals: 1,
      drafts: 2,
      accepted: 1,
      dismissed: 1,
      signoff: null,
    });
    expect(final.latest).toBeNull();
  }));

it('holds a stable chronological cursor through tied timestamps, rejecting other filters, cases and changed revisions', () =>
  withRuntimeTestDb(async (db) => {
    const { id, list } = await seed(db);
    await db`insert into case_notes(case_id,created_at,author_kind,body)
    select ${id},${NOW}::timestamptz + (n/2)*interval '1 microsecond','system','Line '||n
    from generate_series(1,8)n order by n`;
    const page = await list(id, { group: 'notes', limit: 3 });
    expect(page.items.map((row) => row.detail?.text)).toEqual(['Line 1', 'Line 2', 'Line 3']);
    const cursor = page.next_cursor;
    const later = await list(id, { group: 'notes', cursor });
    expect(later.items.map((row) => row.detail?.text)).toEqual([
      'Line 4',
      'Line 5',
      'Line 6',
      'Line 7',
      'Line 8',
    ]);
    expect(later.next_cursor).toBeNull();
    await expectCode(list(id, { group: 'case', cursor }), 'invalid_input');
    await expectCode(list(await open(db), { group: 'notes', cursor }), 'conflict');
    await expectCode(list(id, { group: 'notes', cursor: 'invalid' }), 'invalid_input');
    await db`insert into case_notes(case_id,created_at,author_kind,body)
    values(${id},${NOW}::timestamptz-interval '1 minute','system','Late arrival')`;
    await expectCode(list(id, { group: 'notes', cursor }), 'conflict');
  }));

it('requires an active signed-in operator, binds a signature to one review and redacts every audit path', () =>
  withRuntimeTestDb(async (db) => {
    const { id, author, sign, list, download } = await seed(db);
    const initial = await list(id);
    const actors: Actor[] = [
      SYSTEM,
      tokenActor(randomUUID(), ['admin']),
      { kind: 'account', id: await insertAccount(db, { disabled: true }), scopes: ['admin'] },
    ];
    for (const actor of actors) {
      const c = client(db, actor);
      await expectCode(c.list(id), 'forbidden');
      await expectCode(c.sign(id, initial.revision), 'forbidden');
      await expectCode(c.download(id, initial.revision), 'forbidden');
    }
    expect(timelineCapabilities.filter(exposedOverMcp)).toEqual([]);
    await expectCode(
      client(db, { kind: 'account', id: author, scopes: ['read'] }).sign(id, initial.revision),
      'forbidden'
    );
    for (const invalid of [
      { brief: ' ' },
      { brief: 'y'.repeat(2001) },
      { brief: '\u0000' },
      { author_id: randomUUID() },
      { assessment: 'automatic' },
    ]) {
      await expectCode(sign(id, initial.revision, invalid), 'invalid_input');
    }
    const parallel = await Promise.allSettled([
      sign(id, initial.revision),
      sign(id, initial.revision),
    ]);
    expect(parallel.filter((result) => result.status === 'fulfilled')).toHaveLength(1);
    expect(parallel.find((result) => result.status === 'rejected')).toMatchObject({
      reason: { code: 'conflict' },
    });
    await expectCode(download(id, initial.revision), 'conflict');
    const current = await list(id);
    expect(current.summary).toMatchObject({
      status: 'open',
      verdict: 'undetermined',
      signoff: {
        assessment: 'expected',
        later_changes: 0,
        at: NOW,
      },
    });
    expect(current.latest).toMatchObject({
      reviewed_count: 1,
      signed_at: NOW,
      author_id: author,
      brief: { text: 'Private observation', untrusted: true },
    });
    await db`insert into case_notes(case_id,body,author_kind) values(${id},'Sample note','system')`;
    await expectCode(sign(id, current.revision), 'conflict');
    const changed = await list(id);
    expect(changed.summary.signoff?.later_changes).toBe(1);
    await sign(id, changed.revision, { assessment: 'follow_up', brief: 'Private follow-up' });
    expect((await list(id, { group: 'conclusions' })).items.map((x) => x.state)).toEqual([
      'expected',
      'follow_up',
    ]);
    const audit = await auditRows(db);
    expect(
      audit.filter((a) => a.capability === 'timeline.conclude' && a.outcome === 'ok')
    ).toHaveLength(2);
    expect(JSON.stringify(audit)).not.toContain('Private');
    expect(await db`select id from response_actions`).toHaveLength(0);
  }));

it('exports the complete case through an allowlist even when viewed from a filtered page', () =>
  withRuntimeTestDb(async (db) => {
    const { id, author, sign, list, call, download } = await seed(db);
    const alert = await linkActivity(db, id);
    await call('cases.add_note', { id, body: 'Private narrative [example]' });
    await call('playbooks.task_add', { case_id: id, title: 'Private review' });
    await call('response.propose', {
      case_id: id,
      source: 'manual-staging',
      action: 'review_access',
      target_id: 'private-account',
      reason: 'Private reason',
    });
    await sign(id, (await list(id)).revision);
    const page = await list(id, { group: 'notes', limit: 1 });
    const json = await download(id, page.revision);
    const md = await download(id, page.revision, 'markdown');
    const packet = z
      .object({
        summary: z.object({ operations: z.int() }),
        history: z.array(
          z.object({
            at: z.string(),
            state: z.string(),
            item: z.number(),
            category: z.string(),
          })
        ),
      })
      .parse(JSON.parse(json.content));
    expect(packet.summary.operations).toBe(page.summary.operations);
    expect(packet.history).toHaveLength(page.summary.operations);
    expect(packet.history.at(-1)?.category).toBe('conclusion');
    expect(packet.history[1]?.item).toBe(packet.history[2]?.item);
    expect(md.content).toContain('Signed as expected');
    expect(md.content).toContain('Complete local case history');
    expect(md.content.split('\n').filter((line) => line.startsWith('| 2026-'))).toHaveLength(
      packet.history.length
    );
    for (const item of [json, md]) {
      expect(item.operations).toBe(packet.history.length);
      for (const text of [
        id,
        author,
        alert,
        'private',
        'example',
        'sample-app',
        'sample_activity',
        'manual-staging',
        '@',
        'review_access',
        'event_ids',
      ])
        expect(item.content.toLowerCase()).not.toContain(text);
    }
    expect(
      (await auditRows(db)).filter((a) => a.capability === 'timeline.export' && a.outcome === 'ok')
    ).toHaveLength(2);
    await expectCode(download(id, page.revision, 'html'), 'invalid_input');
  }));

it('never emits a partial export or a state outside the closed vocabulary', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { id, list, download } = await seed(db);
    const { export_limit } = await list(id);
    await owner`insert into case_transitions(case_id,record_id,at,category,state)
    select ${id},gen_random_uuid(),${NOW},'note','added' from generate_series(1,${export_limit - 1})`;
    const full = await list(id);
    expect((await download(id, full.revision)).operations).toBe(export_limit);
    await db`insert into case_notes(case_id,author_kind,body) values(${id},'system','One more')`;
    const excess = await list(id);
    for (const format of ['json', 'markdown'])
      await expectCode(download(id, excess.revision, format), 'conflict');
    const other = await open(db);
    await owner`insert into case_transitions(case_id,record_id,at,category,state)
    values(${other},gen_random_uuid(),${NOW},'task','Private unsupported value')`;
    const clean = await list(other, { group: 'case' });
    await expectCode(download(other, clean.revision), 'internal');
  }));

it('denies edits to either ledger, validates record contracts and rolls back failed source writes', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { id, list, sign } = await seed(db);
    await sign(id, (await list(id)).revision);
    const [transition] = await db`select * from case_transitions where category='conclusion'`;
    const [conclusion] = await db`select * from case_conclusions`;
    expect(timelineRecords.case_transitions.fromRow(transition).state).toBe('expected');
    expect(timelineRecords.case_conclusions.fromRow(conclusion).brief.untrusted).toBe(true);
    await expect(db`insert into case_transitions default values`).rejects.toMatchObject({
      code: '42501',
    });
    for (const table of ['case_transitions', 'case_conclusions']) {
      await expect(db`delete from ${db(table)} where false`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(db`update ${db(table)} set id=id where false`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(owner`delete from ${owner(table)} where false`).rejects.toThrow('append-only');
      await expect(owner`update ${owner(table)} set id=id where false`).rejects.toThrow(
        'append-only'
      );
      await expect(owner`truncate ${owner(table)}`).rejects.toThrow('append-only');
    }
    await expect(
      db.begin(async (tx) => {
        await tx`insert into case_notes(case_id,body,author_kind) values(${id},'Cancelled note','system')`;
        throw new Error('Rolled back');
      })
    ).rejects.toThrow('Rolled back');
    expect((await list(id)).items).toHaveLength(2);
  }));
