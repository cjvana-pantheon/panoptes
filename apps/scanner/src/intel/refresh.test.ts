// The feed refresh when CISA's host refuses or cannot be reached: the catalog is read from CISA's
// GitHub mirror and the job says which answered; when neither answers, the stored known-exploited
// flags stay, EPSS is still read and stored, and the job ends done with kev_failed 1. Against a
// real database as the runtime role, with a stand-in for both catalog hosts and EPSS on loopback.

import { createServer } from 'node:http';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { afterAll, beforeAll, describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { JobContext } from '../loop.js';
import type { FeedUrls } from './feeds.js';
import { intelRefresh } from './refresh.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const LISTED = 'CVE-2020-28500';
const FLAGGED_BEFORE = 'CVE-2019-0001';

const mode = { cisa: 'ok' as 'ok' | '403' | '500', mirror: 'ok' as 'ok' | '500' };
const requests: string[] = [];
let server: ReturnType<typeof createServer>;
let base = '';

const catalog = {
  title: 'CISA Catalog of Known Exploited Vulnerabilities',
  catalogVersion: '2026.12.10',
  dateReleased: '2026-12-10T00:00:00Z',
  count: 1,
  vulnerabilities: [
    {
      cveID: LISTED,
      vendorProject: 'lodash',
      product: 'lodash',
      vulnerabilityName: 'test',
      dateAdded: '2026-12-01',
      shortDescription: 'test',
      requiredAction: 'test',
      dueDate: '2026-12-22',
      knownRansomwareCampaignUse: 'Unknown',
      notes: '',
      cwes: [],
    },
  ],
};

beforeAll(async () => {
  server = createServer((request, response) => {
    const url = request.url ?? '';
    requests.push(url.split('?')[0] ?? '');
    const send = (status: number, value: unknown): void => {
      response.writeHead(status, { 'content-type': 'application/json' });
      response.end(JSON.stringify(value));
    };
    if (url === '/cisa/kev.json') {
      if (mode.cisa === 'ok') send(200, catalog);
      else send(Number(mode.cisa), { error: 'refused' });
    } else if (url === '/mirror/kev.json') {
      if (mode.mirror === 'ok') send(200, catalog);
      else send(500, { error: 'broken' });
    } else if (url.startsWith('/epss?')) {
      send(200, {
        status: 'OK',
        data: [{ cve: LISTED, epss: '0.5', percentile: '0.9', date: '2026-12-10' }],
      });
    } else {
      send(404, {});
    }
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  if (address === null || typeof address === 'string') throw new Error('the stand-in has no port');
  base = `http://127.0.0.1:${String(address.port)}`;
});

afterAll(async () => {
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

function feeds(kev: string): FeedUrls {
  return {
    osv: `${base}/osv`,
    kev,
    kevMirror: `${base}/mirror/kev.json`,
    epss: `${base}/epss`,
  };
}

async function refresh(db: Sql, urls: FeedUrls): Promise<Record<string, unknown>> {
  requests.length = 0;
  const ctx: JobContext = {
    db,
    heartbeat: () => Promise.resolve(),
    signal: new AbortController().signal,
  };
  const job = jobFromRow({
    id: '00000000-0000-4000-8000-0000000000bb',
    kind: 'intel.refresh',
    payload: {},
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: null,
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
  const result = await intelRefresh({ feeds: urls, now: () => NOW })(job, ctx);
  return z.record(z.string(), z.unknown()).parse(result);
}

async function signals(db: Sql): Promise<Record<string, { kev: boolean; epss: number | null }>> {
  const rows = await db`select cve, kev, epss from intel_signals order by cve`;
  return Object.fromEntries(
    rows.map((row) => {
      const signal = z
        .object({ cve: z.string(), kev: z.boolean(), epss: z.number().nullable() })
        .parse(row);
      return [signal.cve, { kev: signal.kev, epss: signal.epss }];
    })
  );
}

describe('intel.refresh with a refusing CISA host', () => {
  it('reads the mirror on a 403 or no answer, and still stores EPSS when neither answers', async () => {
    await withRuntimeTestDb(async (db) => {
      await db`
        insert into intel_items (key, identifiers, title, review_state)
        values ('GHSA-test', ${db.json([LISTED])}, 'test', 'matched')`;
      const flagBefore = async (): Promise<void> => {
        await db`
          insert into intel_signals (cve, kev, epss, updated_at)
          values (${FLAGGED_BEFORE}, true, null, ${NOW})
          on conflict (cve) do update set kev = true`;
      };

      mode.cisa = '403';
      mode.mirror = 'ok';
      await flagBefore();
      expect(await refresh(db, feeds(`${base}/cisa/kev.json`))).toMatchObject({
        kev_cves: 1,
        kev_failed: 0,
        kev_mirror: 1,
        kev_source: 'mirror',
        epss_scores: 1,
      });
      expect(requests).toEqual(['/cisa/kev.json', '/mirror/kev.json', '/epss']);
      expect(await signals(db)).toEqual({
        [FLAGGED_BEFORE]: { kev: false, epss: null },
        [LISTED]: { kev: true, epss: 0.5 },
      });

      await flagBefore();
      expect(await refresh(db, feeds('http://127.0.0.1:1/kev.json'))).toMatchObject({
        kev_failed: 0,
        kev_source: 'mirror',
      });

      mode.mirror = '500';
      await flagBefore();
      await db`update intel_signals set epss = null where cve = ${LISTED}`;
      expect(await refresh(db, feeds(`${base}/cisa/kev.json`))).toMatchObject({
        kev_cves: 0,
        kev_failed: 1,
        kev_mirror: 0,
        kev_source: 'none',
        epss_scores: 1,
      });
      expect(await signals(db)).toEqual({
        [FLAGGED_BEFORE]: { kev: true, epss: null },
        [LISTED]: { kev: true, epss: 0.5 },
      });

      mode.cisa = '500';
      mode.mirror = 'ok';
      expect(await refresh(db, feeds(`${base}/cisa/kev.json`))).toMatchObject({
        kev_failed: 1,
        kev_source: 'none',
      });
      expect(requests).toEqual(['/cisa/kev.json', '/epss']);

      mode.cisa = 'ok';
      expect(await refresh(db, feeds(`${base}/cisa/kev.json`))).toMatchObject({
        kev_source: 'cisa',
        kev_mirror: 0,
      });
      expect(requests).toEqual(['/cisa/kev.json', '/epss']);
    });
  });
});
