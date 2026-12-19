// What a live catalog snapshot says of each kind of chain step (live.ts), with an invented
// snapshot in the shape the catalog job reads: confirmed, absent, contradicted and not checked.

import { describe, expect, it } from 'vitest';
import {
  type CatalogSnapshot,
  catalogSnapshotSchema,
  indexCatalog,
  liveChain,
  liveStep,
} from './live.js';
import type { ChainRecord, ChainStep } from './model.js';

const roles = (anon: boolean, authenticated: boolean) => ({
  anon,
  authenticated,
  service_role: true,
});
const relation = (name: string, rls: boolean, select = roles(true, true)) => ({
  schema: 'public',
  name,
  kind: 'r',
  rls,
  rls_forced: false,
  options: '',
  select,
  write: roles(true, true),
});
const policy = (
  table: string,
  name: string,
  permissive: boolean,
  using: boolean,
  cmd = 'r',
  policyRoles = ['authenticated']
) => ({
  schema: 'public',
  table,
  name,
  cmd,
  permissive,
  roles: policyRoles,
  using_true: using,
  check_true: null,
  has_using: true,
  has_check: false,
  using_md5: 'a',
  check_md5: 'b',
});
const fn = (name: string, anon: boolean) => ({
  schema: 'public',
  name,
  args: 'integer',
  kind: 'f',
  definer: true,
  language: 'plpgsql',
  returns_trigger: false,
  execute: roles(anon, true),
  public_execute: anon,
  body_md5: 'c',
});

const snapshot: CatalogSnapshot = catalogSnapshotSchema.parse({
  taken_at: '2026-12-11T14:21:05Z',
  as_role: 'security_monitor_login',
  server_version: '17.6',
  schemas: [{ name: 'public', usage: roles(true, true) }],
  relations: [
    relation('open_notes', false),
    relation('no_select', false, roles(false, false)),
    relation('timer_shares', true),
    relation('plain_shares', true),
    relation('closed_rows', true),
  ],
  policies: [
    policy('timer_shares', 'everyone', true, true),
    policy('timer_shares', 'platform_select', false, false),
    policy('plain_shares', 'everyone', true, true),
    policy('closed_rows', 'mine', true, false),
  ],
  functions: [fn('cleanup', false), fn('lookup', true)],
});
const catalog = indexCatalog(snapshot);

const step = (over: Partial<ChainStep>): ChainStep => ({
  text: 'x',
  kind: 'may_read',
  from: 'role:authenticated',
  to: 'table:public.open_notes',
  evidence: null,
  edge_id: null,
  strength: 1,
  lowered: null,
  finding_ids: [],
  ...over,
});

describe('a step against the live catalog', () => {
  it('is confirmed when the object exists and the role holds what the step claims', () => {
    expect(liveStep(step({ via: 'no_rls' }), catalog).state).toBe('confirmed');
    expect(
      liveStep(step({ to: 'table:public.plain_shares', via: 'policy_always_true' }), catalog)
    ).toMatchObject({ state: 'confirmed' });
    expect(
      liveStep(
        step({ kind: 'may_execute', from: 'role:anon', to: 'function:public.lookup' }),
        catalog
      ).state
    ).toBe('confirmed');
  });

  it('is absent when the object is not in the live database', () => {
    expect(liveStep(step({ to: 'table:public.budget_payments' }), catalog)).toEqual({
      state: 'absent',
      reason: 'public.budget_payments is not in the live database.',
    });
    expect(
      liveStep(
        step({ kind: 'may_write', from: 'function:public.gone_fn', to: 'table:public.open_notes' }),
        catalog
      ).state
    ).toBe('absent');
  });

  it('is contradicted when the role holds no privilege, no policy lets it in, or a restrictive one narrows it', () => {
    expect(liveStep(step({ to: 'table:public.no_select', via: 'no_rls' }), catalog)).toMatchObject({
      state: 'contradicted',
      reason: 'authenticated holds no SELECT on public.no_select live.',
    });
    expect(
      liveStep(step({ to: 'table:public.timer_shares', via: 'policy_always_true' }), catalog)
    ).toEqual({
      state: 'contradicted',
      reason:
        'Restrictive policy platform_select narrows authenticated on public.timer_shares live.',
    });
    expect(
      liveStep(step({ to: 'table:public.closed_rows', via: 'policy_always_true' }), catalog).state
    ).toBe('contradicted');
    expect(
      liveStep(
        step({ from: 'role:anon', to: 'table:public.plain_shares', via: 'policy_always_true' }),
        catalog
      ).state
    ).toBe('contradicted');
    expect(
      liveStep(
        step({ kind: 'may_execute', from: 'role:anon', to: 'function:public.cleanup' }),
        catalog
      )
    ).toEqual({ state: 'contradicted', reason: 'anon may not execute public.cleanup live.' });
  });

  it('is not checked for what the catalog cannot answer', () => {
    expect(
      liveStep(
        step({ kind: 'may_read', from: 'function:public.lookup', to: 'table:public.open_notes' }),
        catalog
      ).state
    ).toBe('not_checked');
    expect(
      liveStep(
        step({ kind: 'may_call', from: 'entry:anonymous', to: 'edge_function:health' }),
        catalog
      ).state
    ).toBe('not_checked');
  });

  it('gives a chain its worst step, and nothing but not checked with no snapshot', () => {
    const chain: ChainRecord = {
      key: 'k',
      kind: 'path',
      rule: 'path',
      entry: 'entry:signed_in',
      target: 'table:public.timer_shares',
      nodes: [],
      edges: [],
      steps: [
        step({ kind: 'acts_as', from: 'entry:signed_in', to: 'role:authenticated' }),
        step({ to: 'table:public.timer_shares', via: 'policy_always_true' }),
        step({ kind: 'target', from: null, to: 'table:public.timer_shares', strength: null }),
      ],
      score: 8,
      severity: 'critical',
      title: 't',
      lowered: null,
    };
    const judged = liveChain(chain, catalog);
    expect(judged.state).toBe('contradicted');
    expect(judged.reason).toBe(
      'Step 2: Restrictive policy platform_select narrows authenticated on public.timer_shares live.'
    );
    expect(judged.steps.map((s) => s.live.state)).toEqual([
      'not_checked',
      'contradicted',
      'confirmed',
    ]);
    expect(liveChain(chain, null)).toMatchObject({
      state: 'not_checked',
      reason: 'No source is tied to this branch.',
    });
  });
});
