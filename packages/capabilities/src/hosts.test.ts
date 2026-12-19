// hosts.discovered and hosts.dismiss: the names repositories name under a watched domain, with
// where they were named and their DNS read, and an administrator's reason for leaving one off the
// watch list. Real Postgres as the runtime role.

import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { invoke, registry } from './index.js';
import { ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000f3', ['read']);
const NOW = new Date('2026-12-11T12:00:00.000Z');

const listSchema = z.object({
  items: z.array(
    z.object({
      name: z.object({ untrusted: z.literal(true), text: z.string() }),
      resolution: z.string().nullable(),
      watched: z.boolean(),
      dismissed_reason: z.object({ text: z.string() }).nullable(),
    })
  ),
});

describe('domains.add on a discovered name', () => {
  it('queues hosts.resolve on scan_jobs, so the name loses its not-watched finding at once', () =>
    withRuntimeTestDb(async (db, owner) => {
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      await db`
        insert into discovered_hosts (name, parent, sources, first_seen_at, last_seen_at,
                                      resolved_at, resolution, addresses)
        values ('status.example.com', 'example.com', '[]', ${NOW}, ${NOW}, ${NOW}, 'resolves',
                array['192.0.2.1'])`;
      const queued = () =>
        db`select kind from scan_jobs where kind = 'hosts.resolve' and state = 'queued'`;
      // A name no repository named queues no resolve job.
      await invoke(ctxFor(db, admin, NOW), 'domains.add', { name: 'other.example.net' });
      expect(await queued()).toHaveLength(0);
      await invoke(ctxFor(db, admin, NOW), 'domains.add', { name: 'status.example.com' });
      expect(await queued()).toHaveLength(1);
    }));
});

describe('hosts.discovered and hosts.dismiss', () => {
  it('lists each name with its DNS read and whether it is watched; a signed-in admin dismisses one', () =>
    withRuntimeTestDb(async (db, owner) => {
      const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
      const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
      await db`
        insert into discovered_hosts (name, parent, sources, first_seen_at, last_seen_at,
                                      resolved_at, resolution, addresses)
        values ('status.example.com', 'example.com', '[]', ${NOW}, ${NOW}, ${NOW}, 'resolves',
                array['192.0.2.1']),
               ('hub.example.com', 'example.com', '[]', ${NOW}, ${NOW}, null, null, '{}')`;
      await db`insert into domains (name, added_by_kind) values ('hub.example.com', 'system')`;
      const list = async () =>
        listSchema.parse(await invoke(ctxFor(db, READER, NOW), 'hosts.discovered', {})).items;
      expect((await list()).map((item) => [item.name.text, item.resolution, item.watched])).toEqual(
        [
          ['hub.example.com', null, true],
          ['status.example.com', 'resolves', false],
        ]
      );
      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'hosts.dismiss', {
          name: 'status.example.com',
          reason: 'the vendor runs it',
        }),
        'forbidden'
      );
      // Tokens cannot dismiss discovered hostnames (accountOnly).
      await expectCode(
        invoke(ctxFor(db, adminToken, NOW), 'hosts.dismiss', {
          name: 'status.example.com',
          reason: 'the vendor runs it',
        }),
        'forbidden'
      );
      // Whitespace-only reasons are rejected and valid reasons are trimmed.
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'hosts.dismiss', {
          name: 'status.example.com',
          reason: '   \t\n  ',
        }),
        'invalid_input'
      );
      expect(
        await invoke(ctxFor(db, admin, NOW), 'hosts.dismiss', {
          name: 'status.example.com',
          reason: '  the vendor runs it  ',
        })
      ).toEqual({ name: 'status.example.com', dismissed: true });
      expect((await list()).at(-1)?.dismissed_reason?.text).toBe('the vendor runs it');
      // Disabled admin is refused inside the transaction.
      await owner`update accounts set disabled_at = ${NOW} where id = ${admin.id}`;
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'hosts.dismiss', {
          name: 'status.example.com',
          reason: null,
        }),
        'forbidden'
      );
      await owner`update accounts set disabled_at = null where id = ${admin.id}`;
      // The resolve job judges the finding again at once.
      const queued =
        await db`select kind from scan_jobs where kind = 'hosts.resolve' and state = 'queued'`;
      expect(queued).toHaveLength(1);
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'hosts.dismiss', { name: 'nope.example.com', reason: 'x' }),
        'not_found'
      );
      expect(registry.find((one) => one.name === 'hosts.discovered')).toMatchObject({
        scope: 'read',
        write: false,
      });
    }));
});
