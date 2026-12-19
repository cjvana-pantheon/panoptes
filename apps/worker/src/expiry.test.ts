import { withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { expiryCycle } from './expiry.js';

it('ages out expired login metadata in bounded batches and keeps account and audit history', () =>
  withRuntimeTestDb(async (db) => {
    const now = new Date('2026-09-10T00:00:00.000Z');
    await db`insert into accounts(email,display_name,role)
      values ('reader@example.test','Reader','member')`;
    await db`insert into audit_log(actor_kind,capability,outcome,args)
      values ('system','example','ok','{}')`;
    for (const table of ['sessions', 'signin_links']) {
      await db`insert into ${db(table)}(account_id,token_hash,expires_at)
        select id, n::text, ${now}::timestamptz - interval '24 hours' + interval '1 hour' * n
        from accounts cross join generate_series(-1000,25) n`;
    }
    const counts = () => db`select (select count(*)::int from sessions) as sessions,
        (select count(*)::int from signin_links) as links`;
    await expiryCycle(db, now);
    expect(await counts()).toEqual([{ sessions: 26, links: 26 }]);
    await Promise.all([expiryCycle(db, now), expiryCycle(db, now)]);
    expect(await counts()).toEqual([{ sessions: 25, links: 25 }]);
    expect(await db`select id from sessions where expires_at > ${now}`).toHaveLength(1);
    expect(await db`select id from accounts`).toHaveLength(1);
    expect(await db`select id from audit_log`).toHaveLength(1);
  }));
