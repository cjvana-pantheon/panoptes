import { randomUUID } from 'node:crypto';
import { ticketKey } from '@panoptes/core/sharing';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, it, expect } from 'vitest';
import { z } from 'zod';
import { exposedOverMcp, type Actor } from './define.js';
import { intakeCapabilities } from './intake.js';
import { findingsCapabilities } from './findings.js';
import { invokeWith } from './invoke.js';
import { sharingCapabilities } from './sharing.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const tools = [...sharingCapabilities, ...intakeCapabilities, ...findingsCapabilities];
const key = { action: 'linked', provider: 'github', reference: 'Example/Desk#72', state: 'open' };
const event = z.object({
  id: z.guid(),
  link_id: z.guid(),
  sequence_no: z.int(),
  action: z.string(),
  state: z.string(),
  reference: z.object({ untrusted: z.literal(true), text: z.string() }),
});
const approved = z.object({
  revision: z.string(),
  links: z.array(event),
  limit: z.int(),
  draft: z.object({
    markdown: z.object({ text: z.string() }),
    json: z.object({ text: z.string() }),
  }),
});

async function fixture(db: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['read', 'triage'],
  };
  const call = (name: string, input: object, actor: Actor = admin) =>
    invokeWith(tools, ctxFor(db, actor, NOW), name, input);
  const report = {
    repository: 'demo/shop',
    workspace: 'apps/cart',
    branch: 'main',
    commit_sha: 'a'.repeat(40),
    report: JSON.stringify({
      format: 'issues-v1',
      tool: 'Internal details',
      issues: [{ path: 'src/forms.ts', rule: 'label', line: 20, severity: 'medium' }],
    }),
  };
  const { digest } = z.object({ digest: z.string() }).parse(await call('intake.preview', report));
  await call('intake.apply', { ...report, digest });
  const [row] = await db`select id from findings`;
  const ref = { finding_id: z.guid().parse(row?.id) };
  const preview = async (user: Actor = admin) =>
    approved.parse(await call('sharing.preview', ref, user));
  const record = (revision: string, change: object = key, user: Actor = admin) =>
    call('sharing.record', { ...ref, revision, change }, user);
  const prepare = (revision: string, user: Actor = admin, format = 'markdown', method = 'copy') =>
    call('sharing.prepare', { ...ref, revision, format, method }, user);
  return { admin, member, call, ref, preview, record, prepare };
}

describe('minimal developer handoff', () => {
  it('normalizes provider-specific keys and rejects addresses, markup and ambiguous references', () => {
    expect(ticketKey('github', ' Example/Desk#39 ')).toBe('example/desk#39');
    expect(ticketKey('jira', 'team_alpha-27')).toBe('TEAM_ALPHA-27');
    expect(ticketKey('linear', 'app-1')).toBe('APP-1');
    for (const invalid of [
      'a/b#0',
      'a/b#01',
      'a/..#1',
      'a/./b#1',
      '/org/repo#1',
      'a/b#1?x',
      'x/b#1\n@name',
      'a/b#' + '1'.repeat(13),
      'example:/repo#1',
    ])
      expect(ticketKey('github', invalid)).toBeNull();
    for (const invalid of [
      '1AB-1',
      'ABC-0',
      'ABC-00',
      'abc 2',
      '<x>-9',
      'x-1#2',
      'a'.repeat(40) + '-7',
      'A/ABC-1',
      'A-7?source=x',
    ])
      expect(ticketKey('jira', invalid)).toBeNull();
    expect(sharingCapabilities.some(exposedOverMcp)).toBe(false);
  });

  it('projects only the allowlisted report context and prepares the exact reviewed bytes', () =>
    withRuntimeTestDb(async (db) => {
      const { ref, call, preview, prepare } = await fixture(db);
      await db`update findings set title='Private title',description='Private summary',remediation='Private advice',
       evidence='{"detail":"Private evidence"}',location='{"path":"Private path"}' where id=${ref.finding_id}`;
      await call('findings.comment', { id: ref.finding_id, body: 'Private comment' });
      const { draft, revision } = await preview();
      expect(JSON.parse(draft.json.text)).toMatchObject({
        repository: 'demo/shop',
        workspace: 'apps/cart',
        path: 'apps/cart/src/forms.ts',
        line: 20,
        rule: 'ci:label',
        status: 'open',
        severity: 'medium',
        commit: 'a'.repeat(40),
      });
      expect(draft.markdown.text).toContain('apps/cart/src/forms.ts');
      expect(JSON.stringify(draft)).not.toMatch(
        /Private|Internal details|evidence|comment|account_id/
      );
      for (const [format, method] of [
        ['markdown', 'copy'],
        ['json', 'file'],
      ] as const) {
        expect(await prepare(revision, undefined, format, method)).toMatchObject({
          content: { untrusted: true, text: draft[format].text },
        });
      }
      const audit =
        await db`select args from audit_log where capability='sharing.prepare' and outcome='ok'`;
      expect(audit).toHaveLength(2);
      expect(JSON.stringify(audit)).not.toMatch(/Private|forms[.]ts|repo|draft/);
      expect(await db`select * from sharing_events`).toHaveLength(0);
      await db`update findings set rule_id='scheme://example',severity='high' where id=${ref.finding_id}`;
      await expectCode(prepare(revision), 'conflict');
      await expectCode(call('sharing.record', { ...ref, revision, change: key }), 'conflict');
      expect((await preview()).draft.markdown.text).not.toContain('scheme:');
    }));

  it('checks fresh account and ownership under lock and rejects system, service and former operators', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { admin, member, call, ref, preview, record, prepare } = await fixture(db);
      const { revision } = await preview();
      expect(await call('sharing.preview', ref, member)).toMatchObject({ draft: null, links: [] });
      const read: Actor = { ...member, scopes: ['read'] };
      for (const who of [read, member, SYSTEM, tokenActor(randomUUID(), ['admin'])]) {
        await expectCode(record(revision, key, who), 'forbidden');
        await expectCode(prepare(revision, who), 'forbidden');
      }
      await call('findings.assign', { id: ref.finding_id, owner_account_id: member.id });
      expect(await call('sharing.preview', ref, read)).toMatchObject({ draft: null });
      const grant = (await preview(member)).revision;
      await expectCode(prepare(grant, admin), 'conflict');
      await record(grant, key, member);
      const own = await preview(member);
      expect(own.links).toHaveLength(1);
      await call('findings.assign', { id: ref.finding_id, owner_account_id: null });
      await expectCode(prepare(own.revision, member), 'forbidden');
      await expectCode(
        record(own.revision, { action: 'removed', link_id: own.links[0]?.link_id }, member),
        'forbidden'
      );
      expect(await call('sharing.history', ref, member)).toMatchObject({
        items: [{ actor_account_id: member.id }],
      });
      const current = await preview();
      await owner`update accounts set role='member' where id=${admin.id}`;
      await expectCode(prepare(current.revision), 'forbidden');
      await owner`update accounts set disabled_at=now() where id=${admin.id}`;
      await expectCode(record(current.revision), 'forbidden');
      await expectCode(call('sharing.preview', ref), 'forbidden');
      await expectCode(call('sharing.history', ref), 'forbidden');
      expect(await db`select * from sharing_events`).toHaveLength(1);
    }));

  it('serializes changes, keeps removed links in stable pages, keeps the finding independent and enforces append-only grants', () =>
    withRuntimeTestDb(async (db) => {
      const { ref, call, preview, record } = await fixture(db);
      const { revision } = await preview();
      const race = await Promise.allSettled([record(revision), record(revision)]);
      expect(race.filter((row) => row.status === 'fulfilled')).toHaveLength(1);
      const fresh = await preview();
      expect(fresh.links[0]?.reference.text).toBe('example/desk#72');
      const link_id = z.guid().parse(fresh.links[0]?.link_id);
      await expectCode(
        record(fresh.revision, { ...key, reference: 'example/desk#72' }),
        'conflict'
      );
      await expectCode(
        record(fresh.revision, { action: 'updated', link_id, state: 'open' }),
        'invalid_input'
      );
      await expectCode(
        record(fresh.revision, { action: 'updated', link_id: randomUUID(), state: 'done' }),
        'conflict'
      );
      await record(fresh.revision, { action: 'updated', link_id, state: 'done' });
      const updated = await preview();
      await expectCode(record(fresh.revision, { action: 'removed', link_id }), 'conflict');
      await record(updated.revision, { action: 'removed', link_id });
      const gone = await preview();
      expect(gone.links).toHaveLength(0);
      const again = event.parse(await record(gone.revision));
      expect(again.link_id).not.toBe(link_id);
      const page = z.object({ items: z.array(event), next_cursor: z.string().nullable() });
      const first = page.parse(await call('sharing.history', { ...ref, limit: 2 }));
      const last = page.parse(
        await call('sharing.history', { ...ref, limit: 2, cursor: first.next_cursor })
      );
      expect([...first.items, ...last.items].map((i) => [i.sequence_no, i.action])).toEqual([
        [4, 'linked'],
        [3, 'removed'],
        [2, 'updated'],
        [1, 'linked'],
      ]);
      expect(last.next_cursor).toBeNull();
      await expectCode(
        call('sharing.history', { finding_id: randomUUID(), cursor: first.next_cursor }),
        'invalid_input'
      );
      await expectCode(call('sharing.history', { ...ref, cursor: 'bad' }), 'invalid_input');
      expect(await db`select status from findings`).toEqual([{ status: 'open' }]);
      expect(
        await db`select id from audit_log where capability='sharing.record' and outcome='ok'`
      ).toHaveLength(4);
      await expect(db`update sharing_events set state='done'`).rejects.toMatchObject({
        code: '42501',
      });
      await expect(db`delete from sharing_events`).rejects.toMatchObject({ code: '42501' });
    }));

  it('validates inputs and the active link limit on the server', () =>
    withRuntimeTestDb(async (db) => {
      const { call, preview, record } = await fixture(db);
      await expectCode(call('sharing.preview', { finding_id: randomUUID() }), 'not_found');
      const { revision, limit } = await preview();
      for (const invalid of [
        { ...key, provider: 'custom' },
        { ...key, reference: '//example/path' },
        { ...key, state: 'unknown' },
        { ...key, extra: true },
        { ...key, provider: 'jira' },
      ]) {
        await expectCode(record(revision, invalid), 'invalid_input');
      }
      expect(limit).toBe(20);
      for (let i = 1; i <= limit; i++) {
        await record((await preview()).revision, {
          ...key,
          provider: i % 2 ? 'jira' : 'linear',
          reference: 'SAMPLE-' + i,
        });
      }
      const full = await preview();
      expect(full.links).toHaveLength(limit);
      await expectCode(record(full.revision), 'conflict');
      await record(full.revision, { action: 'removed', link_id: full.links[0]?.link_id });
      await record((await preview()).revision);
      expect((await preview()).links).toHaveLength(limit);
    }));
});
