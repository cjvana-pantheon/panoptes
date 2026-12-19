import { randomUUID } from 'node:crypto';
import { buildCorpus } from '@panoptes/core';
import { eventsIngest } from './events.js';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { type Actor } from './define.js';
import { invokeWith } from './invoke.js';
import {
  playbooksCapabilities,
  processPlaybooks,
  readPlaybooks,
  validatePlaybook,
} from './playbooks.js';
import {
  detectionsCapabilities,
  ensureDetectionRows,
  evaluateNewEvents,
  platformRules,
  refreshBaselines,
} from './detections.js';
import { runHunt } from './detect/hunt.js';
import { loadLists } from './detect/lists.js';
import { recomputeRisk, scoreOf } from './detect/risk.js';
import { identitiesCapabilities } from './identities.js';
import { listsCapabilities } from './lists.js';
import { ctxFor, expectCode, insertAccount, NOW, SYSTEM, auditRows } from './test-support.js';

const registry = [
  eventsIngest,
  ...playbooksCapabilities,
  ...detectionsCapabilities,
  ...identitiesCapabilities,
  ...listsCapabilities,
];
function calls(db: Sql, actor: Actor = SYSTEM, now = NOW) {
  return (name: string, input: object = {}) =>
    invokeWith(registry, ctxFor(db, actor, now), name, input);
}
const reader: Actor = { kind: 'account', id: randomUUID(), scopes: ['read'] };
const later = new Date(NOW.getTime() + 86400000);
const page = z.object({
  next_cursor: z.string().nullable(),
  items: z.array(z.object({ id: z.guid() })),
});
const ref = { kind: 'user', external_id: 'example-editor' };
const key = 'role_then_export';
const sequence = platformRules().find((r) => r.key === key);
if (!sequence) throw new Error('A sample rule is missing');
const document = sequence.document;
async function openCase(db: Sql) {
  const id = randomUUID();
  await db`insert into cases(id,title,severity,written_by_kind) values(${id},'Example review','medium','system')`;
  return id;
}
async function events(db: Sql) {
  await db`insert into events(source,actor_kind,actor_id,action,outcome,at,ingest_key) values
 ('example-app','user',${ref.external_id},'role_change','success',${NOW}::timestamptz+interval '1 minute','change'),
 ('example-app','user',${ref.external_id},'export','success',${NOW}::timestamptz+interval '10 minutes','export')`;
}

describe('incident review', () => {
  it('ships one local checklist per application rule plus a manual version', () => {
    const books = readPlaybooks();
    expect(books.map((b) => b.key).sort()).toEqual(
      [...platformRules().map((r) => r.key), 'case_review'].sort()
    );
    const manual = books.find((b) => b.trigger === 'manual');
    if (!manual) throw new Error('A manual review is missing');
    expect(() => validatePlaybook({ ...manual, script: 'invalid' })).toThrow();
    expect(() =>
      validatePlaybook({ ...manual, steps: [...manual.steps, { kind: 'notify' }] })
    ).toThrow();
    expect(() =>
      validatePlaybook({ ...manual, steps: [...manual.steps, { kind: 'response' }] })
    ).toThrow();
    expect(() =>
      validatePlaybook({ ...manual, steps: [...manual.steps, { kind: 'gather' }] })
    ).toThrow();
  });
  it('serializes retries, ties receipts to a case and applies revision-based task updates', () =>
    withRuntimeTestDb(async (db) => {
      const accountId = await insertAccount(db, { role: 'member' });
      const operator: Actor = { kind: 'account', id: accountId, scopes: ['read', 'triage'] };
      const call = calls(db, operator),
        read = calls(db, reader);
      const first = await openCase(db),
        second = await openCase(db);
      const input = { case_id: first, key: 'case_review' };
      await expectCode(read('playbooks.run', input), 'forbidden');
      await expectCode(
        read('playbooks.task_add', { case_id: first, title: 'Review' }),
        'forbidden'
      );
      await expectCode(call('playbooks.run', { ...input, key }), 'invalid_input');
      await expectCode(call('playbooks.run', { ...input, case_id: randomUUID() }), 'not_found');
      expect(await read('playbooks.runs', { case_id: first })).toMatchObject({
        tasks: [],
        can_start: true,
        items: [],
      });
      const [a, b] = await Promise.all([
        call('playbooks.run', input),
        call('playbooks.run', input),
      ]);
      expect(a).toEqual(b);
      expect(await db`select actor_id,mode from playbook_runs`).toEqual([
        { actor_id: accountId, mode: 'manual' },
      ]);
      const tasks = await db`select id from playbook_tasks where case_id=${first}`;
      expect(tasks).toHaveLength(3);
      for (const title of [' ', 'x'.repeat(241)])
        await expectCode(call('playbooks.task_add', { case_id: first, title }), 'invalid_input');
      const add = { case_id: first, title: '  Review with a colleague  ' };
      const task = z
        .object({ id: z.guid(), title: z.object({ text: z.string() }), revision: z.int() })
        .parse(await call('playbooks.task_add', add));
      expect(task.title.text).toBe('Review with a colleague');
      await expectCode(call('playbooks.task_add', add), 'conflict');
      const checked = { case_id: first, id: task.id, revision: task.revision, done: true };
      await expectCode(read('playbooks.task_update', checked), 'forbidden');
      await expectCode(call('playbooks.task_update', { ...checked, case_id: second }), 'not_found');
      expect(await call('playbooks.task_update', checked)).toMatchObject({
        revision: 2,
        done: true,
        updated_by_id: accountId,
      });
      await expectCode(call('playbooks.task_update', checked), 'conflict');
      await db`update cases set status='closed',closed_at=${NOW} where id=${first}`;
      const reopen = { ...checked, revision: 2, done: false };
      await expectCode(call('playbooks.task_update', reopen), 'conflict');
      await expectCode(call('playbooks.run', input), 'conflict');
      await db`update cases set status='open',closed_at=null where id=${first}`;
      expect(await call('playbooks.task_update', reopen)).toMatchObject({
        revision: 3,
        done: false,
      });
      await call('playbooks.run', { ...input, case_id: second });
      const p = page.parse(await read('playbooks.runs', { limit: 1 }));
      expect(p.next_cursor).toBeTruthy();
      const q = page.parse(await read('playbooks.runs', { limit: 1, cursor: p.next_cursor }));
      expect(q.next_cursor).toBeNull();
      expect(p.items[0]?.id).not.toBe(q.items[0]?.id);
      expect(await read('playbooks.runs', { case_id: first })).toMatchObject({
        can_start: false,
        items: [{ mode: 'manual' }],
      });
      await db`insert into playbook_tasks(case_id,position,title,created_at,updated_at,updated_by_kind)
   select ${first},n,'Check '||n,${NOW},${NOW},'system' from generate_series(5,200)n`;
      await expectCode(
        call('playbooks.task_add', { case_id: first, title: 'Task beyond limit' }),
        'conflict'
      );
      await expect(db`update playbook_runs set version=2`).rejects.toMatchObject({ code: '42501' });
      await expect(db`update playbook_tasks set title='Rename'`).rejects.toMatchObject({
        code: '42501',
      });
      expect(
        (await auditRows(db)).some(
          (a) =>
            a.outcome === 'ok' &&
            a.actor_id === accountId &&
            a.capability === 'playbooks.task_update'
        )
      ).toBe(true);
    }));
  it('rolls back a failed alert review and retries once with notification, workflow and metadata', () =>
    withRuntimeTestDb(async (db, owner) => {
      const call = calls(db);
      await insertAccount(db);
      await ensureDetectionRows(db);
      await call('identities.upsert', {
        identities: [{ ...ref, team_admin: true, project_ids: [randomUUID()] }],
      });
      await call('detections.set_enabled', { key, enabled: true });
      await events(db);
      const moment = new Date(NOW.getTime() + 3600000);
      await evaluateNewEvents({ db, now: () => moment });
      await owner`alter table playbook_runs add constraint pause_reviews check(false)`;
      await expect(processPlaybooks(db, moment)).rejects.toMatchObject({ code: '23514' });
      expect(await db`select id from playbook_tasks`).toHaveLength(0);
      expect(await db`select id from inbox_notices where kind='playbook'`).toHaveLength(0);
      await owner`alter table playbook_runs drop constraint pause_reviews`;
      await db`with saved as (insert into workflow_rules(name,kind,filters,actions)
   values ('Example task','alert','{}','{"playbook":"case_review"}') returning id)
   insert into workflow_applications(rule_id,kind,subject_id,severity,change_id,applied_at,outcome,playbook)
   select saved.id,'alert',a.id,a.severity,gen_random_uuid(),${moment},'{}','case_review' from saved,alerts a`;
      await Promise.all([processPlaybooks(db, moment), processPlaybooks(db, moment)]);
      await processPlaybooks(db, moment);
      const rows = await db<
        { case_id: string; id: string; mode: string; context: unknown }[]
      >`select case_id,id,mode,context from playbook_runs order by mode`;
      expect(rows.map((r) => r.mode)).toEqual(['alert', 'workflow']);
      expect(rows[0]?.context).toMatchObject({
        events: 2,
        sources: 1,
        alerts: 1,
        identities: 1,
        known_identities: 1,
        admins: 1,
        recent_events: 2,
        projects: 1,
      });
      expect(
        await call('playbooks.run', { case_id: rows[0]?.case_id, key: 'case_review' })
      ).toEqual({ id: rows[1]?.id });
      expect(await db`select id from playbook_tasks`).toHaveLength(5);
      expect(await db`select id from analysis_items`).toHaveLength(1);
      expect(await db`select id from response_actions`).toHaveLength(0);
      expect(await db`select event_key from inbox_notices where kind='playbook'`).toEqual([
        { event_key: rows[0]?.id },
      ]);
      expect(await db`select due_days from workflow_ticket_meta where kind='case'`).toEqual([
        { due_days: 2 },
      ]);
      expect(
        await db`select id from audit_log where capability='playbooks.run' and outcome='ok'`
      ).toHaveLength(3);
    }));
});

describe('rule activation and historical review', () => {
  it('reserves synthetic review records and rejects the whole external batch before insertion', () =>
    withRuntimeTestDb(async (db) => {
      const call = calls(db);
      const [sample] = buildCorpus({ start: NOW }).events;
      if (!sample) throw new Error('Missing example record');
      for (const fields of [
        { source: 'review' },
        { action: 'risk_score_crossed' },
        { source: 'review', action: 'risk_score_crossed' },
      ]) {
        const external = { ...sample, event_id: 'second-sample', ...fields };
        await expectCode(call('events.ingest', { events: [sample, external] }), 'invalid_input');
      }
      expect(await db`select id from events`).toHaveLength(0);
      expect(await call('events.ingest', { events: [sample] })).toMatchObject({ inserted: 1 });
    }));
  it('ingests the local example corpus only once and refreshes scores during quiet periods', () =>
    withRuntimeTestDb(async (db) => {
      const call = calls(db);
      const corpus = buildCorpus({ start: NOW });
      await ensureDetectionRows(db);
      await call('detections.set_enabled', { key, enabled: true });
      expect(await call('identities.upsert', { identities: corpus.identities })).toMatchObject({
        inserted: 2,
      });
      expect(await call('events.ingest', { events: corpus.events })).toEqual({
        received: 5,
        inserted: 5,
        duplicates: 0,
      });
      expect(await call('events.ingest', { events: corpus.events })).toEqual({
        received: 5,
        inserted: 0,
        duplicates: 5,
      });
      const moment = new Date(NOW.getTime() + 3600000);
      expect(await evaluateNewEvents({ db, now: () => moment })).toMatchObject({
        alerts_opened: 1,
        cases_opened: 1,
      });
      expect(await db`select score from identity_risk`).toEqual([{ score: 35 }]);
      await refreshBaselines(db, new Date(moment.getTime() + 14 * 86400000));
      expect(await db`select score from identity_risk`).toEqual([{ score: 22 }]);
      await db`insert into events(source,actor_kind,actor_id,action,outcome,at,ingest_key)
     values ('example-app','user','example-owner','export','success',${moment},'sample-followup')`;
      expect(await evaluateNewEvents({ db, now: () => moment })).toMatchObject({
        alerts_opened: 0,
        alerts_updated: 1,
      });
      expect(await db`select event_count,summary from alerts`).toEqual([
        { event_count: 3, summary: 'Role change followed by export (3 records)' },
      ]);
    }));
  it('checks drafts without persistence, versions edits, rejects stale writes and enforces activation boundaries', () =>
    withRuntimeTestDb(async (db) => {
      await ensureDetectionRows(db);
      const read = calls(db, reader),
        call = calls(db);
      const custom = { ...document, key: 'example_export', title: 'Example export' };
      const invalid = { document: { ...custom, match: { single: {}, unrecognized: 1 } } };
      const original = await read('detections.list');
      expect(
        z.object({ items: z.array(z.object({ enabled: z.literal(false) })) }).parse(original).items
      ).toHaveLength(17);
      expect(await read('detections.get', { key })).toMatchObject({
        key,
        version: 1,
        builtin: true,
        enabled: false,
      });
      expect(await read('detections.validate', invalid)).toMatchObject({ valid: false });
      expect(await read('detections.validate', { document: custom })).toEqual({
        valid: true,
        issues: [],
      });
      expect(await read('detections.test', { key, version: 1 })).toMatchObject({ passed: true });
      expect(await read('detections.test', { document: { ...custom, tests: [] } })).toMatchObject({
        passed: false,
      });
      await expectCode(read('detections.save', { document: custom }), 'forbidden');
      await expectCode(read('detections.set_enabled', { key, enabled: true }), 'forbidden');
      await expectCode(read('detections.replay', { key }), 'forbidden');
      await expectCode(call('detections.save', { document }), 'conflict');
      await expectCode(
        call('detections.save', { document: { ...custom, tests: [] } }),
        'invalid_input'
      );
      expect(await call('detections.save', { document: custom })).toMatchObject({
        created: true,
        version: 1,
        enabled: false,
      });
      expect(await call('detections.save', { document: custom })).toMatchObject({
        created: false,
        version: 1,
        changed: false,
      });
      const selected = { key: custom.key };
      const activate = { ...selected, enabled: true, expected_version: 1 };
      expect(await call('detections.replay', selected)).toMatchObject({ passed: true });
      await events(db);
      await call('detections.set_enabled', activate);
      const context = { db, now: () => later };
      expect((await evaluateNewEvents(context)).alerts_opened).toBe(0);
      await db`insert into events(source,actor_kind,actor_id,action,outcome,at,ingest_key)
   values ('example-app','user',${ref.external_id},'role_change','success',${NOW}::timestamptz+interval '2 hours','new-change'),
   ('example-app','user',${ref.external_id},'export','success',${NOW}::timestamptz+interval '2 hours 1 minute','new-export')`;
      await call('detections.set_enabled', activate);
      expect((await evaluateNewEvents(context)).alerts_opened).toBe(1);
      const change = { document: { ...custom, title: 'Example export revised' } };
      await expectCode(call('detections.save', change), 'conflict');
      expect(await call('detections.save', { ...change, expected_version: 1 })).toMatchObject({
        version: 2,
        changed: true,
        enabled: false,
      });
      await expectCode(call('detections.set_enabled', activate), 'conflict');
      expect(await read('detections.get', { ...selected, version: 1 })).toMatchObject({
        version: 1,
        versions: [{ version: 2 }, { version: 1 }],
      });
      const range = { ...selected, since: NOW.toISOString(), until: later.toISOString() };
      await expectCode(read('detections.run', range), 'forbidden');
      await expectCode(call('detections.run', { ...range, until: range.since }), 'invalid_input');
      expect(await call('detections.run', range)).toMatchObject({ deduplicated: false });
      expect(await call('detections.run', range)).toMatchObject({ deduplicated: true });
      expect(await call('detections.set_enabled', { ...selected, enabled: false })).toMatchObject({
        enabled: false,
      });
      await processPlaybooks(db, later);
      expect(await db`select id from playbook_runs`).toHaveLength(0);
    }));
  it('samples stored activity separately from case creation and records bounded results and cancellation', () =>
    withRuntimeTestDb(async (db) => {
      await events(db);
      async function request() {
        const id = randomUUID();
        await db`insert into hunts(id,started_by_kind,since,until,document) values(${id},'system',${NOW},${later},${db.json(document)})`;
        return { db, huntId: id, now: later };
      }
      const normal = await request();
      expect(await runHunt(normal)).toMatchObject({
        events_read: 2,
        matches: 1,
        row_cap_hit: false,
        timed_out: false,
      });
      await expect(runHunt(normal)).rejects.toThrow('already run');
      expect(await db`select event_count from hunt_matches where hunt_id=${normal.huntId}`).toEqual(
        [{ event_count: 2 }]
      );
      expect(await runHunt({ ...(await request()), rowCap: 1 })).toMatchObject({
        row_cap_hit: true,
        events_read: 1,
        matches: 0,
      });
      const abandoned = await request();
      await expect(
        runHunt({
          ...abandoned,
          heartbeat: async () => {
            await db`update hunts set state='failed',finished_at=${later} where id=${abandoned.huntId}`;
          },
        })
      ).rejects.toThrow('no longer running');
      expect(await db`select id from hunt_matches where hunt_id=${abandoned.huntId}`).toHaveLength(
        0
      );
      const cancelled = await request();
      await expect(runHunt({ ...cancelled, signal: AbortSignal.abort() })).rejects.toThrow();
      expect(await db`select state from hunts where id=${cancelled.huntId}`).toEqual([
        { state: 'failed' },
      ]);
      expect(await db`select id from cases`).toHaveLength(0);
      expect(await db`select id from alerts`).toHaveLength(0);
    }));
});
describe('review data', () => {
  it('normalizes reference entries, expires them and keeps built-in membership read only', () =>
    withRuntimeTestDb(async (db) => {
      const call = calls(db),
        read = calls(db, reader);
      const name = 'review_countries',
        create = { name, value_type: 'country', description: 'Example' };
      await expectCode(read('lists.save', create), 'forbidden');
      await expectCode(call('lists.save', { ...create, name: 'team_admins' }), 'conflict');
      await expectCode(
        call('lists.save', { ...create, name: 'Unavailable Name' }),
        'invalid_input'
      );
      expect(await call('lists.save', create)).toEqual({ name, created: true });
      await expectCode(call('lists.save', { ...create, create_only: true }), 'conflict');
      await expectCode(call('lists.save', { ...create, value_type: 'string' }), 'conflict');
      expect(await call('lists.save', { ...create, description: 'Approved regions' })).toEqual({
        name,
        created: false,
      });
      // Synthetic examples use the list's declared type, without reading its live entries.
      const sample = {
        ...document,
        events: { actions: ['read'], where: [{ field: 'country', in_list: name }] },
        match: { single: {} },
        tests: [
          {
            name: 'Listed',
            expect: 'fire',
            events: [{ at: '0s', action: 'read', country: 'CA' }],
            lists: { [name]: ['ca'] },
          },
          {
            name: 'Ordinary',
            expect: 'no_fire',
            events: [{ at: '0s', action: 'read', country: 'DE' }],
            lists: { [name]: ['ca'] },
          },
        ],
      };
      expect(await read('detections.test', { document: sample })).toMatchObject({ passed: true });
      const invalid = {
        ...sample,
        tests: sample.tests.map((t) => ({ ...t, lists: { [name]: ['not a country'] } })),
      };
      expect(await read('detections.validate', { document: invalid })).toMatchObject({
        valid: false,
      });
      const save = 'lists.add_entries',
        remove = 'lists.remove_entries';
      await expectCode(read(save, { name, entries: [{ value: 'us' }] }), 'forbidden');
      await expectCode(read(remove, { name, values: ['US'] }), 'forbidden');
      for (const entries of [
        [{ value: 'ca' }, { value: ' CA ' }],
        [{ value: 'unknown' }],
        [{ value: 'de', expires_at: NOW.toISOString() }],
      ])
        await expectCode(call(save, { name, entries }), 'invalid_input');
      expect(await db`select id from reference_list_entries`).toHaveLength(0);
      expect(await call(save, { name, entries: [{ value: 'ca' }, { value: 'us' }] })).toEqual({
        added: 2,
        updated: 0,
      });
      expect(
        await call(save, {
          name,
          entries: [{ value: 'CA', reason: 'Temporary', expires_at: later.toISOString() }],
        })
      ).toEqual({ added: 0, updated: 1 });
      const p = z
        .object({ next_cursor: z.string() })
        .parse(await read('lists.get', { name, limit: 1 }));
      await expectCode(
        read('lists.get', { name: 'team_admins', cursor: p.next_cursor }),
        'invalid_input'
      );
      expect(await read('lists.get', { name, limit: 1, cursor: p.next_cursor })).toMatchObject({
        next_cursor: null,
      });
      expect((await loadLists(db, [name], NOW))(name, 'ca')).toBe(true);
      expect((await loadLists(db, [name], later))(name, 'CA')).toBe(false);
      expect(await calls(db, reader, later)('lists.list')).toMatchObject({
        items: [
          { name: 'team_admins', derived: true },
          { name, entries: 2, active: 1 },
        ],
      });
      expect(await call(remove, { name, values: ['ca', 'Ca'] })).toEqual({ removed: 1 });
      expect(await call(remove, { name, values: ['ca'] })).toEqual({ removed: 0 });
    }));
  it('surfaces metadata, source history, open case links and explained review scores', () =>
    withRuntimeTestDb(async (db) => {
      const call = calls(db),
        read = calls(db, reader);
      await ensureDetectionRows(db);
      expect(await read('identities.get', ref)).toMatchObject({
        seen: false,
        baseline: null,
        context: null,
        risk: { score: 0 },
      });
      const batch = {
        identities: [
          { ...ref, display_name: 'Sample Editor', team_admin: true },
          { kind: 'user', external_id: 'other', team_admin: false },
        ],
      };
      await expectCode(read('identities.upsert', batch), 'forbidden');
      expect(await call('identities.upsert', batch)).toEqual({
        received: 2,
        inserted: 2,
        updated: 0,
      });
      await call('identities.upsert', { identities: [{ ...ref, role: 'Publisher' }] });
      expect(await read('lists.get', { name: 'team_admins' })).toMatchObject({
        entries: [{ value: { text: 'user:example-editor' } }],
      });
      expect(await read('identities.search', { q: 'SAMPLE', team_admin: true })).toMatchObject({
        items: [{ role: { text: 'Publisher' }, team_admin: true }],
      });
      for (const sort of ['updated', 'risk']) {
        const p = page.parse(await read('identities.search', { sort, limit: 1 }));
        const q = page.parse(
          await read('identities.search', { sort, limit: 1, cursor: p.next_cursor })
        );
        expect(q.next_cursor).toBeNull();
        expect(q.items[0]?.id).not.toBe(p.items[0]?.id);
        await expectCode(
          read('identities.search', {
            sort: sort === 'risk' ? 'updated' : 'risk',
            cursor: p.next_cursor,
          }),
          'invalid_input'
        );
      }
      await call('detections.set_enabled', { key, enabled: true });
      await events(db);
      const moment = new Date(NOW.getTime() + 3600000);
      await evaluateNewEvents({ db, now: () => moment });
      await refreshBaselines(db, moment);
      expect(await read('identities.get', ref)).toMatchObject({
        seen: true,
        baseline: { events: 2 },
        risk: { score: 35 },
        cases: [{ id: (await db<{ id: string }[]>`select id from cases`)[0]?.id }],
      });
      await db`update alerts set severity='critical'`;
      expect(await recomputeRisk(db, moment)).toEqual({ scored: 1, crossed: 1 });
      expect(await recomputeRisk(db, moment)).toEqual({ scored: 1, crossed: 0 });
      expect(
        await db`select id from events where action='risk_score_crossed' and source='review'`
      ).toHaveLength(1);
      await db`update alerts set state='closed'`;
      await recomputeRisk(db, moment);
      expect(await read('identities.get', ref)).toMatchObject({
        risk: { score: 0, contributions: [] },
      });
      const parts = scoreOf(
        [{ id: randomUUID(), detection: 'test', severity: 'medium', last_event_at: NOW }],
        false,
        new Date(NOW.getTime() + 14 * 86400000)
      );
      expect(parts[0]?.points).toBe(5);
    }));
});
