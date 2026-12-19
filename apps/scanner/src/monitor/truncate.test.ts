// events.truncate_addresses: an address kept raw for 30 days becomes its /24 or /48 network, marked
// with the time it was cut; a younger one is untouched, whatever the caller asks; the runtime role
// may do this through the one function, and still may not update an event itself. Counter copies
// whose window is 30 days old (their key can hold a visitor's address) are dropped. Real Postgres.

import { invoke } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { truncateAddresses } from './truncate.js';

const DAY = 86_400_000;

describe('truncateAddresses', () => {
  it('cuts addresses older than 30 days to their network, once, and leaves younger ones', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      const old = new Date(now.getTime() - 31 * DAY);
      const young = new Date(now.getTime() - 29 * DAY);
      await owner`
        insert into events (at, source, actor_kind, action, outcome, ip, ingest_key) values
          (${old}, 't', 'user', 'sign_in', 'success', '198.51.100.77', 't:1'),
          (${old}, 't', 'user', 'sign_in', 'success', '2001:db8:1234:5678::9', 't:2'),
          (${young}, 't', 'user', 'sign_in', 'success', '203.0.113.9', 't:3'),
          (${old}, 't', 'user', 'sign_in', 'success', null, 't:4')`;
      await owner`
        insert into activity_sources (source, configured) values ('monitor', true)`;
      await owner`
        insert into activity_state (source, view, key, value, seen_at) values
          ('monitor', 'custom_share_password_attempts', 's:198.51.100.77',
           ${owner.json({ attempt_count: 3, window_start: old.toISOString() })}, ${now}),
          ('monitor', 'custom_share_password_attempts', 's:198.51.100.78',
           ${owner.json({ attempt_count: 3, window_start: young.toISOString() })}, ${now}),
          ('monitor', 'organization_members', 'm1',
           ${owner.json({ created_at: old.toISOString() })}, ${now})`;

      expect(await truncateAddresses(app, now)).toEqual({
        addresses_truncated: 2,
        counter_copies_dropped: 1,
      });
      const rows = await owner<{ ingest_key: string; ip: string | null; cut: boolean }[]>`
        select ingest_key, ip::text as ip, ip_truncated_at is not null as cut from events
        order by ingest_key`;
      expect(rows).toEqual([
        { ingest_key: 't:1', ip: '198.51.100.0/24', cut: true },
        { ingest_key: 't:2', ip: '2001:db8:1234::/48', cut: true },
        { ingest_key: 't:3', ip: '203.0.113.9/32', cut: false },
        { ingest_key: 't:4', ip: null, cut: false },
      ]);
      // events.search still reads a cut address, as its network.
      const found = z
        .object({ items: z.array(z.object({ ip: z.string().nullable(), ingest_key: z.string() })) })
        .parse(
          await invoke({ db: app, actor: { kind: 'system' }, now: () => now }, 'events.search', {
            address: '198.51.100.0/24',
            limit: 10,
          })
        );
      expect(found.items.map((item) => [item.ingest_key, item.ip])).toEqual([
        ['t:1', '198.51.100.0/24'],
      ]);
      const keys = await owner<{ key: string }[]>`select key from activity_state order by key`;
      expect(keys.map((row) => row.key)).toEqual(['m1', 's:198.51.100.78']);
      // Once cut, never cut again; and a caller asking the function for a later cutoff still
      // cannot reach the young one.
      expect(await truncateAddresses(app, now)).toEqual({
        addresses_truncated: 0,
        counter_copies_dropped: 0,
      });
      const later = new Date(now.getTime() + 60 * DAY);
      const [forced] = await app<
        { n: number }[]
      >`select truncate_event_addresses(${later}, 100) as n`;
      expect(forced?.n).toBe(0);
      // The runtime role still may not change an event directly.
      await expect(app`update events set ip = null where ingest_key = 't:3'`).rejects.toMatchObject(
        {
          code: '42501',
        }
      );
    }));
});
