import { fileFinding } from '@panoptes/capabilities';
import { catalogSnapshotSchema, extraMonitorViewSchema, jobFromRow } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { hostnamesIn, recordDiscoveredHosts } from '../hosts/discover.js';
import { hostsResolve } from '../hosts/resolve.js';
import { driftAssetKey, fileDrift } from './drift.js';
import { identitiesFrom } from './map.js';
import { readAll } from './source.js';

const NOW = new Date('2026-12-19T00:00:00.000Z');

describe('monitor and hosts hardening', () => {
  it('never closes existing drift:* findings when graph_nodes returns 0 rows', () =>
    withRuntimeTestDb(async (db) => {
      const assetKey = driftAssetKey('monitor-staging');
      await db.begin(async (tx) => {
        await tx`
          insert into assets (kind, key, name, first_seen_at, last_seen_at)
          values ('database_object', ${assetKey}, 'monitor-staging', ${NOW}, ${NOW})`;
        await fileFinding(tx, NOW, {
          source: 'posture',
          rule_id: 'drift:rls_off_live',
          asset_key: assetKey,
          anchor: 'public.api_keys',
          title: 'RLS off live',
          severity: 'high',
        });
      });

      const snapshot = catalogSnapshotSchema.parse({
        taken_at: NOW.toISOString(),
        as_role: 'reader',
        server_version: '17.6',
        schemas: [{ name: 'public', usage: null }],
        relations: [],
        policies: [],
        functions: [],
      });
      const res = await db.begin((tx) =>
        fileDrift(tx, NOW, {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot,
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(res).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 0 });
      const [row] = await db<{ status: string }[]>`
        select status from findings where rule_id = 'drift:rls_off_live'`;
      expect(row?.status).toBe('open');
    }));

  it('pages readAll cleanly with NULL key components and duplicate keys across page boundaries for custom extra views', () =>
    withRuntimeTestDb(async (_app, owner) => {
      await owner`create schema if not exists security_monitor`;
      await owner`
        create or replace view security_monitor.custom_share_password_attempts as
        select
          v.share_id,
          v.visitor_address,
          v.attempt_count,
          v.window_start,
          v.locked_until,
          v.updated_at
        from (values
          ('00000000-0000-4000-8000-000000000001'::uuid, null::text, 1, '2026-12-19T00:00:00Z'::timestamptz, null::timestamptz, '2026-12-19T00:00:00Z'::timestamptz),
          ('00000000-0000-4000-8000-000000000001'::uuid, null::text, 2, '2026-12-19T00:00:00Z'::timestamptz, null::timestamptz, '2026-12-19T00:01:00Z'::timestamptz),
          ('00000000-0000-4000-8000-000000000001'::uuid, null::text, 3, '2026-12-19T00:00:00Z'::timestamptz, null::timestamptz, '2026-12-19T00:02:00Z'::timestamptz),
          ('00000000-0000-4000-8000-000000000002'::uuid, '198.51.100.1', 4, '2026-12-19T00:00:00Z'::timestamptz, null::timestamptz, '2026-12-19T00:03:00Z'::timestamptz),
          ('00000000-0000-4000-8000-000000000002'::uuid, '198.51.100.1', 5, '2026-12-19T00:00:00Z'::timestamptz, null::timestamptz, '2026-12-19T00:04:00Z'::timestamptz)
        ) as v(share_id, visitor_address, attempt_count, window_start, locked_until, updated_at)`;
      const extraSpec = extraMonitorViewSchema.parse({
        view: 'custom_share_password_attempts',
        kind: 'counter',
        columns: [
          ['share_id', 'uuid'],
          ['visitor_address', 'text'],
          ['attempt_count', 'integer'],
          ['window_start', 'timestamptz'],
          ['locked_until', 'timestamptz'],
          ['updated_at', 'timestamptz'],
        ],
        key_cols: ['share_id', 'visitor_address', 'window_start'],
        count_col: 'attempt_count',
        window_col: 'window_start',
      });
      // Page size 2 forces multiple pages across duplicate + NULL visitor_address keys!
      const rows = await readAll(owner, extraSpec, 2, 100);
      expect(rows).toHaveLength(5);
      expect(rows.map((r) => Number(r.attempt_count)).sort((a, b) => a - b)).toEqual([
        1, 2, 3, 4, 5,
      ]);
    }));

  it('computes identitiesFrom in linear time via Map indexing', () => {
    const users = Array.from({ length: 2_000 }, (_, i) => ({
      id: `u-${String(i)}`,
      email: `user${String(i)}@example.com`,
      created_at: NOW,
      banned_until: null,
      deleted_at: null,
    }));
    const orgs = Array.from({ length: 500 }, (_, i) => ({
      id: `o-${String(i)}`,
      owner_user_id: `u-${String(i)}`,
      created_at: NOW,
    }));
    const orgMembers = users.map((u, i) => ({
      id: `m-${String(i)}`,
      user_id: u.id,
      organization_id: `o-${String(i % 500)}`,
      role: i % 50 === 0 ? 'admin' : 'member',
      created_at: NOW,
    }));
    const subs = orgs.map((o, i) => ({
      id: `s-${String(i)}`,
      organization_id: o.id,
      user_id: null,
      tier: 'pro',
      status: 'active',
      created_at: NOW,
      updated_at: NOW,
    }));
    const start = performance.now();
    const out = identitiesFrom({
      users,
      organizations: orgs,
      subscriptions: subs,
      admins: [{ user_id: 'u-0', role: 'ops_admin', created_at: NOW }],
      organizationMembers: orgMembers,
      projectMembers: [],
    });
    expect(performance.now() - start).toBeLessThan(500);
    expect(out).toHaveLength(2_500);
    expect(out[0]?.role).toBe('staff_admin');
    expect(out[0]?.plan).toBe('pro');
    const org0 = out.find((x) => x.kind === 'organisation' && x.external_id === 'o-0');
    expect(org0?.attrs?.members).toBe(4);
  });

  it('caps discovered hostnames to 253 chars, strips NUL/surrogates, and honors abort in hostsResolve', async () => {
    const overlong = `${Array.from({ length: 10 }, () => 'a'.repeat(30)).join('.')}.example.com`;
    expect(overlong.length).toBeGreaterThan(253);
    const hosts = await hostnamesIn(
      {
        paths: ['README.md'],
        read: () => Promise.resolve(`Visit ${overlong} and ok.example.com`),
      },
      ['example.com']
    );
    expect(hosts.map((h) => h.name)).toEqual(['ok.example.com']);

    await withRuntimeTestDb(async (db) => {
      await recordDiscoveredHosts(
        db,
        'acme/app',
        'main',
        [
          {
            name: 'ok.example.com',
            parent: 'example.com',
            kind: 'docs',
            path: `docs/\u0000${'x'.repeat(995)}\uD83D\uDE00.md`,
            line: 1,
          },
        ],
        NOW
      );
      const controller = new AbortController();
      controller.abort();
      const handler = hostsResolve({
        on: true,
        resolver: {
          resolve4: () => Promise.resolve(['198.51.100.1']),
          resolve6: () => Promise.resolve([]),
        },
      });
      await expect(
        handler(
          jobFromRow({
            id: '00000000-0000-4000-8000-0000000000f6',
            kind: 'hosts.resolve',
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
          }),
          { db, heartbeat: () => Promise.resolve(), signal: controller.signal }
        )
      ).rejects.toThrow(/stopped/);
    });
  });
});
