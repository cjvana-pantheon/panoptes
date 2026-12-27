import { createHash, randomUUID } from 'node:crypto';
import type { PublicAdvisoryDraftRecord } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  advisoriesSettingsGet,
  advisoriesSettingsSet,
  advisoriesTrackerApprove,
  advisoriesTrackerDraft,
  advisoriesTrackerList,
  advisoryCapabilities,
} from './advisories.js';
import { type Actor, exposedOverMcp } from './define.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  clientsOn,
  ctxFor,
  endClients,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const ALL = advisoryCapabilities;
const CVE = 'CVE-2026-90001';
const triage = tokenActor(randomUUID(), ['triage', 'read']);
const sha256 = (text: string) => createHash('sha256').update(text, 'utf8').digest('hex');

const draft = async (db: Sql, actor: Actor, change: Record<string, unknown> = {}, now = NOW) =>
  (await invokeWith(ALL, ctxFor(db, actor, now), 'advisories.tracker_draft', {
    slug: 'kernel-update',
    published_date: '2026-12-23',
    cve_ids: [CVE],
    title: `${CVE}: Linux kernel update`,
    affects: 'Linux kernel 6.12',
    description: 'Under review.',
    what_is_it: 'A kernel memory flaw.',
    are_systems_affected: 'Under review.',
    what_we_did: 'Reviewing host images.',
    what_to_do: 'No action is needed.',
    ...change,
  })) as PublicAdvisoryDraftRecord;
const approve = async (
  db: Sql,
  actor: Actor,
  read: Pick<PublicAdvisoryDraftRecord, 'id' | 'content_hash'>
) =>
  (await invokeWith(ALL, ctxFor(db, actor), 'advisories.tracker_approve', {
    id: read.id,
    content_hash: read.content_hash,
  })) as PublicAdvisoryDraftRecord;
const settings = (db: Sql, actor: Actor, change: Record<string, unknown>) =>
  invokeWith(ALL, ctxFor(db, actor), 'advisories.settings_set', change);
async function administrator(db: Sql): Promise<Actor> {
  const id = await insertAccount(db, { role: 'admin' });
  return { kind: 'account', id, scopes: ['admin', 'run', 'triage', 'read'] };
}

describe('public advisory drafts', () => {
  it('blocks approval on a redaction failure and protects an approved draft', () =>
    withRuntimeTestDb(async (db) => {
      expect(exposedOverMcp(advisoriesTrackerList)).toBe(true);
      for (const capability of [
        advisoriesTrackerDraft,
        advisoriesTrackerApprove,
        advisoriesSettingsGet,
        advisoriesSettingsSet,
      ]) {
        expect(exposedOverMcp(capability), capability.name).toBe(false);
      }

      const admin = await administrator(db);
      const dirty = await draft(db, admin, {
        slug: 'kernel-dirty',
        what_is_it: 'Tracked in SEC-100 internally.',
        are_systems_affected: 'Checking host.prod.internal.',
      });
      expect(dirty).toMatchObject({
        redaction_passed: false,
        redaction_warnings: [
          'Internal ticket identifier on line 14.',
          'Internal host name on line 18.',
        ],
      });
      const refused = await expectCode(approve(db, admin, dirty), 'conflict');
      expect(refused.message).toContain('Internal ticket identifier on line 14.');

      const clean = await draft(db, admin, { slug: 'kernel-clean' });
      expect(clean.redaction_passed).toBe(true);
      expect(await approve(db, admin, clean)).toMatchObject({
        approval_state: 'approved',
        approved_at: NOW,
        content_hash: clean.content_hash,
      });
      await expectCode(approve(db, admin, clean), 'conflict');

      // Non-admin triage token cannot overwrite/reset an approved advisory.
      await expectCode(
        draft(db, triage, { slug: 'kernel-clean', description: 'Attempted overwrite.' }),
        'forbidden'
      );
      expect(await draft(db, admin, { slug: 'kernel-clean' })).toMatchObject({
        approval_state: 'draft',
        approved_by: null,
        approved_at: null,
      });
    }));

  it('stores the digest of the exact text, and a new one when the text changes', () =>
    withRuntimeTestDb(async (db) => {
      const first = await draft(db, triage);
      expect(first.content_hash).toBe(sha256(first.markdown_body.text));
      const second = await draft(db, triage, { what_we_did: 'Updated every host image.' });
      expect(second.id).toBe(first.id);
      expect(second.content_hash).toBe(sha256(second.markdown_body.text));
      expect(second.content_hash).not.toBe(first.content_hash);
    }));

  it('approves only the text the administrator read', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      const read = await draft(db, triage);
      const swapped = await draft(db, triage, {
        are_systems_affected: 'Every customer is affected.',
      });
      await expectCode(approve(db, admin, read), 'conflict');
      const list = (await invokeWith(ALL, ctxFor(db, admin), 'advisories.tracker_list', {})) as {
        items: PublicAdvisoryDraftRecord[];
      };
      expect(list.items).toEqual([expect.objectContaining({ approval_state: 'draft' })]);
      expect((await approve(db, admin, swapped)).markdown_body.text).toContain('Every customer');
      await expectCode(
        invokeWith(ALL, ctxFor(db, admin), 'advisories.tracker_approve', { id: read.id }),
        'invalid_input'
      );
      await expectCode(approve(db, admin, { ...read, id: randomUUID() }), 'not_found');
      await expectCode(approve(db, triage, swapped), 'forbidden');

      // A row whose text no longer matches its digest is not the text anyone read.
      const tampered = await draft(db, triage, { slug: 'kernel-tampered' });
      await db`update public_advisory_drafts set markdown_body = 'Every host is safe.'
        where id = ${tampered.id}`;
      await expectCode(approve(db, admin, tampered), 'conflict');
    }));

  it('never approves a draft that a concurrent save replaced', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      const clients = clientsOn(db, 4);
      try {
        for (let round = 0; round < 10; round += 1) {
          const slug = `kernel-race-${round}`;
          const read = await draft(db, triage, { slug });
          const results = await Promise.allSettled([
            approve(clients[0]!, admin, read),
            draft(clients[1]!, triage, { slug, what_we_did: 'Swapped text one.' }),
            draft(clients[2]!, triage, { slug, what_we_did: 'Swapped text two.' }),
            approve(clients[3]!, admin, read),
          ]);
          const [row] = await db<{ approval_state: string; content_hash: string }[]>`
            select approval_state, content_hash from public_advisory_drafts where slug = ${slug}`;
          if (row?.approval_state === 'approved') expect(row.content_hash).toBe(read.content_hash);
          for (const result of results) {
            if (result.status === 'rejected') {
              expect(result.reason).toMatchObject({ code: /conflict|forbidden/ });
            }
          }
        }
      } finally {
        await endClients(clients);
      }
    }));

  it('checks the date, the slug and the identifiers', () =>
    withRuntimeTestDb(async (db) => {
      for (const published_date of ['2026-99-99', '2026-02-30', '2026-12-23T00:00:00Z']) {
        await expectCode(draft(db, triage, { published_date }), 'invalid_input');
      }
      await expectCode(
        draft(db, triage, { references: ['https://vault.corp/x'] }),
        'invalid_input'
      );
      const unnamed = await draft(db, triage, {
        slug: 'sec-100-acme-outage',
        cve_ids: [],
        title: 'A note',
      });
      expect(unnamed.redaction_warnings).toEqual([
        'Name at least one CVE or GHSA identifier.',
        'The slug holds an internal ticket identifier.',
      ]);
      const ghsa = 'GHSA-35jh-r3h4-6jhm';
      const byGhsa = await draft(db, triage, {
        slug: 'by-ghsa',
        cve_ids: [],
        advisory_ids: [ghsa],
        title: `${ghsa}: update`,
      });
      expect(byGhsa).toMatchObject({
        redaction_passed: true,
        advisory_ids: [{ untrusted: true, text: ghsa }],
      });
    }));

  it('refuses internal text pasted after a tab, and approves a title that names some of many CVEs', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      const pasted = await draft(db, triage, { affects: 'Hosts\t10.0.1.5\tSEC-100' });
      expect(pasted.redaction_warnings).toEqual([
        'Internal ticket identifier on line 7.',
        'Private, loopback, link-local or IPv6 address on line 7.',
      ]);
      await expectCode(approve(db, admin, pasted), 'conflict');

      const cve_ids = Array.from({ length: 25 }, (_, index) => `CVE-2026-${91000 + index}`);
      const many = await draft(db, triage, { cve_ids, title: `${cve_ids[0]} and 24 more` });
      expect(await approve(db, admin, many)).toMatchObject({ approval_state: 'approved', cve_ids });
    }));

  it('pages through drafts without skipping one', () =>
    withRuntimeTestDb(async (db) => {
      for (let index = 0; index < 5; index += 1) await draft(db, triage, { slug: `item-${index}` });
      const slugs: string[] = [];
      let cursor: string | null = null;
      do {
        const page = (await invokeWith(ALL, ctxFor(db, triage), 'advisories.tracker_list', {
          limit: 2,
          approval_state: 'draft',
          ...(cursor === null ? {} : { cursor }),
        })) as { items: { slug: string }[]; next_cursor: string | null };
        slugs.push(...page.items.map((item) => item.slug));
        cursor = page.next_cursor;
      } while (cursor !== null);
      expect(slugs.sort()).toEqual(['item-0', 'item-1', 'item-2', 'item-3', 'item-4']);
    }));
});

describe('advisory settings', () => {
  it('changes what a draft is checked against and built with', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      const read = () => invokeWith(ALL, ctxFor(db, triage), 'advisories.settings_get', {});
      expect(await read()).toMatchObject({
        ticket_prefixes: [],
        allowed_text: [],
        headings: { are_systems_affected: 'Are systems affected?' },
      });
      const contact = { what_to_do: 'Write to security@example.com about LEDGER_12.' };
      expect((await draft(db, triage, contact)).redaction_warnings).toEqual([
        'Email address on line 26.',
      ]);

      await settings(db, admin, { ticket_prefixes: ['ledger'], host_patterns: ['db-*'] });
      const saved = await settings(db, admin, {
        allowed_text: ['security@example.com'],
        headings: { are_systems_affected: 'Is Northwind Ledger affected?' },
      });
      expect(saved).toEqual(await read());
      expect(saved).toMatchObject({
        ticket_prefixes: ['LEDGER'],
        host_patterns: ['db-*'],
        allowed_text: ['security@example.com'],
        headings: {
          what_is_it: 'What is the vulnerability?',
          are_systems_affected: 'Is Northwind Ledger affected?',
        },
      });
      const checked = await draft(db, triage, contact);
      expect(checked.redaction_warnings).toEqual(['Internal ticket identifier on line 26.']);
      expect(checked.markdown_body.text).toContain('\n## Is Northwind Ledger affected?\n');
      expect(checked.markdown_body.text).not.toContain('Are systems affected?');
    }));

  it('checks a draft again under the settings in force when it is approved', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      const clean = await draft(db, triage, { what_we_did: 'Patched db-primary-01.' });
      expect(clean.redaction_passed).toBe(true);
      await settings(db, admin, { host_patterns: ['db-*'] });
      await expectCode(approve(db, admin, clean), 'conflict');
      await settings(db, admin, { host_patterns: [] });

      const contact = await draft(db, triage, { what_to_do: 'Write to security@example.com.' });
      expect(contact.redaction_passed).toBe(false);
      await settings(db, admin, { allowed_text: ['security@example.com'] });
      expect(await approve(db, admin, contact)).toMatchObject({
        approval_state: 'approved',
        redaction_passed: true,
        redaction_warnings: [],
      });
    }));

  it('takes changes only from a signed-in administrator, and no catch-all pattern', () =>
    withRuntimeTestDb(async (db) => {
      const admin = await administrator(db);
      await expectCode(settings(db, triage, { ticket_prefixes: [] }), 'forbidden');
      await expectCode(
        settings(db, tokenActor(randomUUID(), ['admin']), { ticket_prefixes: [] }),
        'forbidden'
      );
      for (const change of [
        { host_patterns: ['***'] },
        { host_patterns: ['*.*'] },
        { ticket_prefixes: ['A|.*'] },
        { allowed_text: ['a'] },
        { allowed_text: ['two\nlines'] },
        { headings: { what_is_it: '# What' } },
        { headings: { what_is_it: 'one\n## two' } },
        { headings: { references: 'Links' } },
      ]) {
        await expectCode(settings(db, admin, change), 'invalid_input');
      }
      expect(await db`select * from advisory_settings`).toHaveLength(0);
    }));
});
