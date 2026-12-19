// Drift between the stored graph of a branch and a live catalog snapshot (drift.ts): each kind,
// with an invented snapshot in the catalog job's shape and graph nodes as the extractor writes them,
// plus fileDrift against real Postgres (with and without graph_nodes).

import { catalogSnapshotSchema, fingerprint } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  type DriftNode,
  computeDrift,
  driftAssetKey,
  fileDrift,
  widenedSeverity,
} from './drift.js';

const flags = (anon: boolean, authenticated: boolean) => ({ anon, authenticated });
const grants = (select: boolean, write = false) => ({
  anon: { select, write },
  authenticated: { select, write },
});
const table = (name: string, attrs: Record<string, unknown> = {}): DriftNode => ({
  natural: `table:${name}`,
  kind: 'table',
  attrs: {
    path: 'supabase/migrations/1.sql',
    rls: true,
    grants: grants(true, true),
    policies: [],
    ...attrs,
  },
});
const fn = (name: string, attrs: Record<string, unknown> = {}): DriftNode => ({
  natural: `function:${name}`,
  kind: 'db_function',
  attrs: {
    path: 'supabase/migrations/1.sql',
    definer: true,
    execute: { public: false, anon: false, authenticated: true },
    ...attrs,
  },
});
const relation = (name: string, over: Record<string, unknown> = {}) => ({
  schema: 'public',
  name,
  kind: 'r',
  rls: true,
  rls_forced: false,
  options: '',
  select: flags(true, true),
  write: flags(true, true),
  ...over,
});
const policy = (tableName: string, name: string, over: Record<string, unknown> = {}) => ({
  schema: 'public',
  table: tableName,
  name,
  cmd: 'r',
  permissive: true,
  roles: ['authenticated'],
  using_true: false,
  check_true: null,
  has_using: true,
  has_check: false,
  using_md5: 'a',
  check_md5: 'b',
  ...over,
});
const liveFn = (name: string, over: Record<string, unknown> = {}) => ({
  schema: 'public',
  name,
  args: '',
  kind: 'f',
  definer: true,
  language: 'plpgsql',
  returns_trigger: false,
  execute: { anon: false, authenticated: true, service_role: true },
  public_execute: false,
  body_md5: 'c',
  ...over,
});
const snapshot = (over: Record<string, unknown>) =>
  catalogSnapshotSchema.parse({
    taken_at: '2026-12-11T14:21:05Z',
    as_role: 'login',
    server_version: '17.6',
    schemas: [
      { name: 'public', usage: null },
      { name: 'auth', usage: null },
    ],
    relations: [],
    policies: [],
    functions: [],
    ...over,
  });

describe('drift between the migrations and the live database', () => {
  it('finds nothing when both sides agree', () => {
    expect(
      computeDrift(
        [
          table('public.notes', {
            policies: [
              {
                name: 'own',
                permissive: true,
                roles: ['authenticated'],
                command: 'select',
                using_true: false,
                check_true: false,
              },
            ],
          }),
          fn('public.cleanup'),
        ],
        snapshot({
          relations: [relation('notes')],
          policies: [policy('notes', 'own')],
          functions: [liveFn('cleanup')],
        })
      )
    ).toEqual([]);
  });

  it('lists what is only on one side, leaving out schemas no migration uses and extension functions', () => {
    const items = computeDrift(
      [table('public.notes'), table('public.payments'), fn('public.cleanup')],
      snapshot({
        relations: [
          relation('notes'),
          relation('hand_made'),
          { ...relation('users'), schema: 'auth' },
        ],
        functions: [liveFn('cleanup'), liveFn('citext_eq', { language: 'c' })],
      })
    );
    expect(items.map((item) => [item.kind, item.name])).toEqual([
      ['not_live', 'public.payments'],
      ['not_in_code', 'public.hand_made'],
    ]);
  });

  it('reads row-level security, privileges, policies and owner rights that differ', () => {
    const items = computeDrift(
      [
        table('public.notes', {
          rls: false,
          policies: [
            {
              name: 'own',
              permissive: true,
              roles: ['authenticated'],
              command: 'select',
              using_true: false,
              check_true: false,
            },
            {
              name: 'gone',
              permissive: true,
              roles: ['authenticated'],
              command: 'all',
              using_true: false,
              check_true: false,
            },
          ],
        }),
        fn('public.cleanup', { definer: false }),
      ],
      snapshot({
        relations: [relation('notes', { select: flags(false, true) })],
        policies: [policy('notes', 'own', { roles: ['anon', 'authenticated'] })],
        functions: [liveFn('cleanup')],
      })
    );
    expect(items.map((item) => item.kind)).toEqual([
      'rls_differs',
      'grant_differs',
      'policy_differs',
      'policy_differs',
      'definer_differs',
    ]);
    expect(items[1]?.detail).toBe(
      'public.notes: anon may not select live, and the migrations say it may.'
    );
    expect(items[2]?.detail).toBe('public.notes: policy own differs live (roles).');
  });

  it('names each change that widens access live, one by one, with the target value', () => {
    const items = computeDrift(
      [
        table('public.api_keys', { target: { value: 9, reason: 'keys' } }),
        table('public.notes', {
          policies: [
            {
              name: 'own',
              permissive: true,
              roles: ['authenticated'],
              command: 'select',
              using_true: false,
              check_true: false,
            },
          ],
        }),
        table('public.narrowed'),
        fn('public.cleanup', { target: { value: 6, reason: 'writes' } }),
      ],
      snapshot({
        relations: [relation('api_keys', { rls: false }), relation('notes'), relation('narrowed')],
        policies: [
          policy('notes', 'own', { using_true: true }),
          policy('narrowed', 'everyone', { using_true: true }),
          policy('narrowed', 'platform', { permissive: false }),
        ],
        functions: [liveFn('cleanup', { public_execute: true })],
      })
    );
    const widening = items.filter((item) =>
      ['rls_off_live', 'policy_open_live', 'execute_open_live'].includes(item.kind)
    );
    expect(widening.map((item) => [item.kind, item.name, item.value])).toEqual([
      ['rls_off_live', 'public.api_keys', 9],
      ['policy_open_live', 'public.notes.own', null],
      ['execute_open_live', 'public.cleanup', 6],
    ]);
    expect([9, 6, null, 4].map(widenedSeverity)).toEqual(['high', 'medium', 'low', 'low']);
  });
});

describe('fileDrift', () => {
  it('skips cleanly when graph_nodes is absent and files/closes with repo parent when nodes exist', () =>
    withRuntimeTestDb(async (app) => {
      const at = new Date('2026-12-11T15:00:00.000Z');
      const live = snapshot({
        relations: [relation('api_keys', { rls: false }), relation('hand_made')],
      });
      // Without graph_nodes (before the code-graph lane lands), returns empty without failing.
      const skipped = await app.begin((tx) =>
        fileDrift(tx, at, {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: live,
        })
      );
      expect(skipped).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 0 });

      // With nodes provided, files aggregate + widening findings under the repo parent asset.
      const filed = await app.begin((tx) =>
        fileDrift(tx, at, {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: live,
          readNodes: () =>
            Promise.resolve([table('public.api_keys', { target: { value: 9, reason: 'keys' } })]),
        })
      );
      expect(filed).toEqual({
        kinds: { not_in_code: 1, rls_off_live: 1 },
        findings_filed: 2,
        findings_closed: 0,
      });

      const [asset] = await app<{ key: string; parent_key: string | null }[]>`
        select a.key, p.key as parent_key
        from assets a left join assets p on p.id = a.parent_id
        where a.key = ${driftAssetKey('monitor-staging')}`;
      expect(asset).toEqual({
        key: 'monitor:monitor-staging',
        parent_key: 'repo:acme/app',
      });

      const findings = await app<{ rule_id: string; severity: string; fingerprint: string }[]>`
        select rule_id, severity, fingerprint from findings where rule_id like 'drift:%' order by rule_id`;
      expect(findings).toEqual([
        {
          rule_id: 'drift:not_in_code',
          severity: 'low',
          fingerprint: fingerprint({
            source: 'posture',
            ruleId: 'drift:not_in_code',
            assetKey: 'monitor:monitor-staging',
            anchor: '',
          }),
        },
        {
          rule_id: 'drift:rls_off_live',
          severity: 'high',
          fingerprint: fingerprint({
            source: 'posture',
            ruleId: 'drift:rls_off_live',
            assetKey: 'monitor:monitor-staging',
            anchor: 'public.api_keys',
          }),
        },
      ]);

      // When live matches code on the next run, both drift findings close as fixed.
      const resolved = await app.begin((tx) =>
        fileDrift(tx, new Date(at.getTime() + 60_000), {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: snapshot({ relations: [relation('api_keys', { rls: true })] }),
          readNodes: () =>
            Promise.resolve([table('public.api_keys', { target: { value: 9, reason: 'keys' } })]),
        })
      );
      expect(resolved).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 2 });
    }));

  it('files live catalog posture findings and only auto-closes each kind when its view check is complete', () =>
    withRuntimeTestDb(async (app) => {
      const at = new Date('2026-12-19T12:00:00.000Z');
      const baseline = snapshot({
        rls_disabled_tables: [{ schema: 'public', name: 'leaky_tbl', policy_count: 0 }],
        unpinned_definers: [
          {
            schema: 'public',
            name: 'risky_fn',
            args: 'p_id uuid',
            anon_execute: true,
            authenticated_execute: true,
            public_execute: false,
          },
        ],
        cron_jobs: [{ jobid: '1', jobname: 'nightly', schedule: '0 1 * * *', active: true }],
      });
      const first = await app.begin((tx) =>
        fileDrift(tx, at, {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: baseline,
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(first).toEqual({
        kinds: { rls_disabled_live: 1, definer_unpinned_live: 1 },
        findings_filed: 2,
        findings_closed: 0,
      });

      // Missing views on an older DB snapshot MUST NOT auto-close open live posture findings.
      const incomplete = await app.begin((tx) =>
        fileDrift(tx, new Date(at.getTime() + 60_000), {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: snapshot({}),
          previousSnapshot: baseline,
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(incomplete).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 0 });
      const stillOpen = await app<{ rule_id: string; status: string }[]>`
        select rule_id, status from findings where rule_id like 'drift:%' order by rule_id`;
      expect(stillOpen).toEqual([
        { rule_id: 'drift:definer_unpinned_live', status: 'open' },
        { rule_id: 'drift:rls_disabled_live', status: 'open' },
      ]);

      // Complete check proving RLS remediated + cron modified: closes RLS only, keeps definer open, opens cron_changed.
      const partialFix = snapshot({
        rls_disabled_tables: [],
        unpinned_definers: baseline.unpinned_definers,
        cron_jobs: [{ jobid: '1', jobname: 'nightly', schedule: '*/5 * * * *', active: true }],
      });
      const mid = await app.begin((tx) =>
        fileDrift(tx, new Date(at.getTime() + 120_000), {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: partialFix,
          previousSnapshot: baseline,
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(mid.findings_closed).toBe(1);
      expect(mid.kinds).toEqual({ definer_unpinned_live: 1, cron_changed: 1 });
      const midRows = await app<{ rule_id: string; severity: string; status: string }[]>`
        select rule_id, severity, status from findings where rule_id like 'drift:%' order by rule_id`;
      expect(midRows).toEqual([
        { rule_id: 'drift:cron_changed', severity: 'medium', status: 'open' },
        { rule_id: 'drift:definer_unpinned_live', severity: 'high', status: 'open' },
        { rule_id: 'drift:rls_disabled_live', severity: 'high', status: 'fixed' },
      ]);

      // Reverting cron schedule back to baseline and pinning definer closes both remaining findings.
      const fixedSnap = snapshot({
        rls_disabled_tables: [],
        unpinned_definers: [],
        cron_jobs: [{ jobid: '1', jobname: 'nightly', schedule: '0 1 * * *', active: true }],
      });
      const final = await app.begin((tx) =>
        fileDrift(tx, new Date(at.getTime() + 180_000), {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: fixedSnap,
          previousSnapshot: partialFix,
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(final).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 2 });

      // Truncated cron_jobs slice (`liveComplete.cron === false`) must NEVER file false 'removed' findings.
      const prevTwoCrons = snapshot({
        cron_jobs: [
          { jobid: '1', jobname: 'nightly', schedule: '0 1 * * *', active: true },
          { jobid: '2', jobname: 'hourly', schedule: '0 * * * *', active: true },
        ],
      });
      const truncatedSnap = snapshot({
        cron_jobs: [{ jobid: '1', jobname: 'nightly', schedule: '0 1 * * *', active: true }],
      });
      const truncated = await app.begin((tx) =>
        fileDrift(tx, new Date(at.getTime() + 240_000), {
          source: 'monitor-staging',
          repo: 'acme/app',
          branch: 'staging',
          snapshot: truncatedSnap,
          previousSnapshot: prevTwoCrons,
          liveComplete: { rls: false, definer: false, cron: false },
          readNodes: () => Promise.resolve([]),
        })
      );
      expect(truncated).toEqual({ kinds: {}, findings_filed: 0, findings_closed: 0 });
    }));
});
