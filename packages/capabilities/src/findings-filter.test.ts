import { withRuntimeTestDb } from '@panoptes/db';
import { expect, it } from 'vitest';
import { z } from 'zod';
import { members } from './findings-filter.js';
import { findingObservation } from './dependabot.js';

const measuredPlan = z.tuple([
  z.object({
    Plan: z.object({
      'Actual Rows': z.int(),
      'Shared Hit Blocks': z.int(),
      'Shared Read Blocks': z.int(),
    }),
  }),
]);

it('bounds ticket lookups immediately after a report import, before statistics exist', () =>
  withRuntimeTestDb(async (db) => {
    await db`with repo as (
      insert into assets(kind,key,name) values ('repo','repo:sample/desk','sample/desk') returning id
    ) insert into findings(asset_id,source,fingerprint,rule_id,title,severity,first_seen_at,last_seen_at)
      select repo.id,'scanner',md5(n::text),'layout','Layout ' || n,
        case when n=501 then 'medium' else 'high' end,now(),now()
      from repo cross join generate_series(1,501) n`;

    // Count logical page accesses, independent of machine speed and cache warmth.
    // Allow ample index and policy reads per match, but not another scan of 501 tickets.
    for (const filters of [
      { severity: 'high' },
      { severity: 'high', source: 'scanner' },
      { severity: 'high', status: 'open' },
    ] as const) {
      const plan = await db.begin(async (tx) => {
        const search = 'status' in filters;
        const [row] = await tx`explain (analyze,buffers,timing off,format json)
          select f.id,t.due_at ${search ? tx`,coalesce(observation.seen_at,f.last_seen_at)` : tx``}
          ${members(tx, filters, new Date(), !search, search ? findingObservation(tx) : tx``)}`;
        return measuredPlan.parse(row?.['QUERY PLAN'])[0].Plan;
      });
      expect(plan['Actual Rows']).toBe(500);
      expect(plan['Shared Hit Blocks'] + plan['Shared Read Blocks']).toBeLessThan(500 * 64);
    }
  }));
