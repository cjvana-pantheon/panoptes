// Nodes and edges read from migration, config, function and workflow fixtures: the default
// privileges and their changes, PUBLIC, row-level security and policies, function bodies, views,
// buckets, exposed schemas, edge functions, workflows, packages, and the evidence on each edge.

import { type GraphEdgeInput, computeChains } from '@panoptes/capabilities';
import { describe, expect, it } from 'vitest';
import { runChecks } from '../code/checks/platform.js';
import type { MigrationModel } from '../code/checks/migrations.js';
import { type ExtractedGraph, type InventoryRow, extractGraph } from './extract.js';

async function graphOf(
  files: Record<string, string>,
  inventory: InventoryRow[] = []
): Promise<ExtractedGraph> {
  const paths = Object.keys(files);
  const read = (file: string): Promise<string | undefined> => Promise.resolve(files[file]);
  const models: MigrationModel[] = [];
  await runChecks({ paths, read, models });
  return extractGraph({ paths, read, models, inventory, domains: [] });
}

const MIGRATION = 'supabase/migrations/20260101000000_init.sql';

function find(
  graph: ExtractedGraph,
  kind: string,
  from: string,
  to: string
): GraphEdgeInput | undefined {
  return graph.edges.find((e) => e.kind === kind && e.from === from && e.to === to);
}

describe('privileges', () => {
  it('follows Supabase and Postgres defaults, ALTER DEFAULT PRIVILEGES, GRANT and REVOKE', async () => {
    const graph = await graphOf({
      [MIGRATION]: [
        'create table public.early (id int);',
        'create function public.f_early() returns int language sql as $$ select 1 $$;',
        'create function public.f_anon_revoked() returns int language sql as $$ select 1 $$;',
        'revoke execute on function public.f_anon_revoked() from anon;',
        'create function public.f_both_revoked() returns int language sql as $$ select 1 $$;',
        'revoke execute on function public.f_both_revoked() from public, anon;',
        'alter default privileges for role postgres in schema public',
        '  revoke all privileges on tables from anon, authenticated, service_role;',
        'alter default privileges for role postgres in schema public',
        '  revoke all privileges on functions from anon, authenticated, service_role;',
        'create table public.late (id int);',
        'create function public.f_late() returns int language sql as $$ select 1 $$;',
        'alter default privileges revoke execute on functions from public;',
        'create function public.f_last() returns int language sql as $$ select 1 $$;',
        'create table public.granted (id int);',
        'grant select on table public.granted to anon;',
        'alter default privileges for role supabase_admin in schema public grant all on tables to anon;',
      ].join('\n'),
    });
    const early = find(graph, 'may_read', 'role:anon', 'table:public.early');
    expect(early).toMatchObject({
      inferred: true,
      strength: 0.8,
      attrs: { via: 'no_rls', granted: 'default' },
    });
    expect(early?.evidence).toMatchObject({
      path: MIGRATION,
      line: 1,
      statement: 'create table public.early (id int)',
    });
    expect(find(graph, 'may_write', 'role:anon', 'table:public.early')).toBeDefined();
    expect(find(graph, 'may_execute', 'role:anon', 'function:public.f_early')).toMatchObject({
      inferred: true,
    });
    // A revoke from anon alone leaves PUBLIC's EXECUTE, which anon holds too.
    expect(find(graph, 'may_execute', 'role:anon', 'function:public.f_anon_revoked')).toBeDefined();
    expect(
      find(graph, 'may_execute', 'role:anon', 'function:public.f_both_revoked')
    ).toBeUndefined();
    // After the schema defaults are revoked: no table access, but PUBLIC still executes functions.
    expect(find(graph, 'may_read', 'role:anon', 'table:public.late')).toBeUndefined();
    expect(find(graph, 'may_execute', 'role:anon', 'function:public.f_late')).toBeDefined();
    // After the global default for PUBLIC is revoked too, nothing.
    expect(find(graph, 'may_execute', 'role:anon', 'function:public.f_last')).toBeUndefined();
    expect(
      find(graph, 'may_execute', 'role:authenticated', 'function:public.f_last')
    ).toBeUndefined();
    // A GRANT is stated, with its own statement as evidence.
    expect(find(graph, 'may_read', 'role:anon', 'table:public.granted')).toMatchObject({
      inferred: false,
      strength: 1,
      evidence: { line: 16, statement: 'grant select on table public.granted to anon' },
    });
    expect(find(graph, 'may_write', 'role:anon', 'table:public.granted')).toBeUndefined();
    // A default change for another role is counted, not followed.
    expect(graph.counts.not_read.default_privileges_for_other_roles).toBe(1);
  });

  it('guards the calls of a function that checks its caller (the dry run followed them)', async () => {
    const graph = await graphOf({
      [MIGRATION]: [
        'create function public.inner_fn() returns void language sql as $$ select 1 $$;',
        'create function public.outer_fn() returns void language plpgsql security definer',
        "  set search_path = '' as $$ begin if auth.uid() is null then return; end if; perform public.inner_fn(); end $$;",
      ].join('\n'),
    });
    expect(
      find(graph, 'calls', 'function:public.outer_fn', 'function:public.inner_fn')
    ).toMatchObject({ strength: 0.3 });
  });

  it('never lets a client call a trigger function (the dry run read them as callable)', async () => {
    const graph = await graphOf({
      [MIGRATION]: [
        'create table public.users (id uuid);',
        'create function public.on_signup() returns trigger language plpgsql security definer',
        "  set search_path = '' as $$ begin insert into public.users (id) values (new.id); return new; end $$;",
      ].join('\n'),
    });
    expect(graph.nodes.find((n) => n.natural === 'function:public.on_signup')?.attrs.trigger).toBe(
      true
    );
    expect(
      graph.edges.some((e) => e.kind === 'may_execute' && e.to === 'function:public.on_signup')
    ).toBe(false);
  });

  it('reads policies: always true is stated, a condition is guarded, none is no edge', async () => {
    const graph = await graphOf({
      [MIGRATION]: [
        'create table public.open_rows (id int);',
        'alter table public.open_rows enable row level security;',
        'create policy anyone on public.open_rows for select to anon using (true);',
        'create table public.own_rows (id int, owner uuid);',
        'alter table public.own_rows enable row level security;',
        'create policy mine on public.own_rows for all to authenticated using (owner = auth.uid());',
        'create table public.closed_rows (id int);',
        'alter table public.closed_rows enable row level security;',
        'create table private.hidden (id int);',
        'grant select on private.hidden to anon;',
      ].join('\n'),
    });
    expect(find(graph, 'may_read', 'role:anon', 'table:public.open_rows')).toMatchObject({
      attrs: { via: 'policy_always_true', policy: 'anyone' },
      evidence: { line: 3 },
    });
    expect(find(graph, 'may_write', 'role:anon', 'table:public.open_rows')).toBeUndefined();
    expect(find(graph, 'may_write', 'role:authenticated', 'table:public.own_rows')).toMatchObject({
      strength: 0.3,
      attrs: { via: 'policy' },
    });
    expect(graph.edges.some((e) => e.to === 'table:public.closed_rows')).toBe(false);
    // Not an exposed schema.
    expect(graph.edges.some((e) => e.to === 'table:private.hidden')).toBe(false);
  });

  it('lets a restrictive policy that is not always true narrow an always-true permissive one', async () => {
    const rls = (name: string): string =>
      `create table public.${name} (id int, owner uuid); alter table public.${name} enable row level security;`;
    const graph = await graphOf({
      [MIGRATION]: [
        // Both kinds: the restrictive one guards the read.
        rls('both_kinds'),
        'create policy everyone on public.both_kinds for select to authenticated using (true);',
        'create policy gate on public.both_kinds as restrictive for select to authenticated using (owner = auth.uid());',
        // Only the permissive one: still exposed.
        rls('only_permissive'),
        'create policy everyone on public.only_permissive for select to authenticated using (true);',
        // A restrictive policy for another role or another command does not narrow.
        rls('other_role'),
        'create policy everyone on public.other_role for select to authenticated using (true);',
        'create policy gate on public.other_role as restrictive for select to anon using (owner = auth.uid());',
        rls('other_command'),
        'create policy everyone on public.other_command for select to authenticated using (true);',
        'create policy gate on public.other_command as restrictive for insert to authenticated with check (owner = auth.uid());',
        // A restrictive using (true) does not narrow.
        rls('restrictive_true'),
        'create policy everyone on public.restrictive_true for select to authenticated using (true);',
        'create policy gate on public.restrictive_true as restrictive for select to authenticated using (true);',
        // A restrictive policy for all commands narrows writes too.
        rls('all_writes'),
        'create policy everyone on public.all_writes for all to authenticated using (true) with check (true);',
        'create policy gate on public.all_writes as restrictive for all to authenticated using (owner = auth.uid());',
        // Permissive to public, restrictive to authenticated: anon is still open.
        rls('public_rows'),
        'create policy everyone on public.public_rows for select using (true);',
        'create policy gate on public.public_rows as restrictive for select to authenticated using (owner = auth.uid());',
      ].join('\n'),
    });
    const read = (role: string, table: string): GraphEdgeInput | undefined =>
      find(graph, 'may_read', `role:${role}`, `table:public.${table}`);
    expect(read('authenticated', 'both_kinds')).toMatchObject({
      strength: 0.3,
      attrs: { via: 'policy_restricted', policy: 'everyone', restrictive: 'gate' },
    });
    expect(read('authenticated', 'both_kinds')?.evidence.note).toContain('gate');
    for (const table of ['only_permissive', 'other_role', 'other_command', 'restrictive_true'])
      expect(read('authenticated', table)).toMatchObject({
        attrs: { via: 'policy_always_true' },
      });
    expect(read('authenticated', 'all_writes')).toMatchObject({ strength: 0.3 });
    expect(find(graph, 'may_write', 'role:authenticated', 'table:public.all_writes')).toMatchObject(
      { strength: 0.3, attrs: { restrictive: 'gate' } }
    );
    expect(read('anon', 'public_rows')).toMatchObject({ attrs: { via: 'policy_always_true' } });
    expect(read('authenticated', 'public_rows')).toMatchObject({
      attrs: { via: 'policy_restricted' },
    });
  });
});

describe('functions, views and buckets', () => {
  it('reads what a body writes, reads and calls, and counts dynamic SQL as not understood', async () => {
    const graph = await graphOf({
      [MIGRATION]: [
        'create table public.ledger (id int);',
        'create table public.audit (id int);',
        'create function public.helper() returns void language sql as $$ select 1 $$;',
        'create function public.post(p int) returns void language plpgsql security definer',
        "  set search_path = '' as $$",
        'begin',
        '  -- update public.audit is a comment, not a write',
        '  insert into public.ledger (id) values (p);',
        '  perform public.helper();',
        '  if exists (select 1 from public.audit) then return; end if;',
        'end;',
        '$$;',
        'create function public.dyn() returns void language plpgsql as $$',
        "begin execute 'delete from public.ledger'; end;",
        '$$;',
        'create view public.ledger_view as select id from public.ledger;',
        'create view public.safe_view with (security_invoker = true) as select id from public.ledger;',
        "insert into storage.buckets (id, name, public) values ('avatars', 'avatars', true), ('docs', 'docs', false);",
      ].join('\n'),
    });
    expect(find(graph, 'may_write', 'function:public.post', 'table:public.ledger')).toMatchObject({
      inferred: true,
      strength: 0.7,
      attrs: { as: 'owner' },
      evidence: { line: 8, statement: 'insert into public.ledger (id) values (p);' },
    });
    expect(find(graph, 'may_write', 'function:public.post', 'table:public.audit')).toBeUndefined();
    expect(find(graph, 'may_read', 'function:public.post', 'table:public.audit')).toMatchObject({
      evidence: { line: 10 },
    });
    expect(find(graph, 'calls', 'function:public.post', 'function:public.helper')).toMatchObject({
      strength: 0.7,
    });
    // The string holding dynamic SQL is not read; the body counts as not understood.
    expect(find(graph, 'may_write', 'function:public.dyn', 'table:public.ledger')).toBeUndefined();
    expect(graph.counts.not_read.function_bodies).toBe(1);
    expect(find(graph, 'may_read', 'view:public.ledger_view', 'table:public.ledger')).toMatchObject(
      { attrs: { as: 'owner' }, strength: 0.7 }
    );
    expect(find(graph, 'may_read', 'view:public.safe_view', 'table:public.ledger')).toMatchObject({
      attrs: { as: 'caller' },
      strength: 0.3,
    });
    expect(find(graph, 'may_read', 'entry:anonymous', 'bucket:avatars')).toBeDefined();
    expect(graph.nodes.find((n) => n.natural === 'bucket:docs')?.attrs.public).toBe(false);
    expect(find(graph, 'may_read', 'entry:anonymous', 'bucket:docs')).toBeUndefined();
  });
});

describe('edge functions, workflows and packages', () => {
  it('reads the gateway setting, the service role and table calls with their lines', async () => {
    const graph = await graphOf({
      'supabase/config.toml': '[functions.hook]\nverify_jwt = false\n',
      'supabase/migrations/20260101000000_init.sql': 'create table public.orders (id int);',
      'supabase/functions/hook/index.ts': [
        "import { db } from './db.ts';",
        "Deno.serve(async () => { await db.from('orders').insert({ id: 1 }); return new Response(''); });",
      ].join('\n'),
      'supabase/functions/hook/db.ts':
        "export const db = make(Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));",
      'supabase/functions/other/index.ts': "Deno.serve(() => new Response(''));",
    });
    expect(find(graph, 'may_call', 'entry:anonymous', 'edge_function:hook')).toMatchObject({
      strength: 1,
      evidence: { path: 'supabase/config.toml', line: 1 },
    });
    expect(find(graph, 'acts_as', 'edge_function:hook', 'role:service_role')).toMatchObject({
      evidence: { path: 'supabase/functions/hook/db.ts', line: 1 },
    });
    expect(find(graph, 'may_write', 'edge_function:hook', 'table:public.orders')).toMatchObject({
      attrs: { as: 'service_role' },
      evidence: { path: 'supabase/functions/hook/index.ts', line: 2 },
    });
    // No section: the gateway checks a JWT, so a signed-in user may call it.
    expect(find(graph, 'may_call', 'entry:signed_in', 'edge_function:other')).toBeDefined();
    expect(find(graph, 'may_call', 'entry:anonymous', 'edge_function:other')).toBeUndefined();
  });

  it('guards the service role of a function that checks its caller (the dry run followed every one)', async () => {
    const graph = await graphOf({
      'supabase/config.toml': '',
      'supabase/migrations/20260101000000_init.sql': 'create table public.orders (id int);',
      'supabase/functions/mine/index.ts': [
        "const admin = make(Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'));",
        "Deno.serve(async (req) => { await admin.auth.getUser(req.headers.get('x')); await admin.from('orders').select('id'); return new Response(''); });",
      ].join('\n'),
    });
    expect(find(graph, 'acts_as', 'edge_function:mine', 'role:service_role')).toMatchObject({
      strength: 0.3,
    });
    expect(find(graph, 'may_read', 'edge_function:mine', 'table:public.orders')).toMatchObject({
      strength: 0.3,
    });
  });

  it('reads an API key lookup as the function checking its caller (the dry run read it as none)', async () => {
    const graph = await graphOf({
      'supabase/config.toml': '[functions.desk]\nverify_jwt = false\n',
      'supabase/functions/desk/index.ts': [
        "import { resolveApiKey } from '../_shared/agent/key-auth.ts';",
        "Deno.serve(async (req) => { await resolveApiKey(req.headers.get('authorization')); return new Response(''); });",
      ].join('\n'),
    });
    expect(find(graph, 'may_call', 'entry:anonymous', 'edge_function:desk')).toMatchObject({
      strength: 0.3,
      attrs: { auth_call: true },
    });
  });

  it('reads a structural caller check as the finding does, so the combination follows the node', async () => {
    const handler = (check: boolean): string =>
      [
        'Deno.serve(async (req) => {',
        "  const ticket = new URL(req.url).searchParams.get('ticket');",
        "  const admin = createClient(url, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? '');",
        check
          ? "  const { data } = await admin.rpc('use_ticket', { p_ticket: ticket });\n  if (!data) return new Response('no', { status: 401 });"
          : "  if (!ticket) return new Response('no', { status: 400 });",
        "  await admin.from('api_keys').select('id');",
        '});',
      ].join('\n');
    const files = {
      [MIGRATION]: 'create table public.api_keys (id int);',
      'supabase/config.toml':
        '[functions.ticketed]\nverify_jwt = false\n[functions.open]\nverify_jwt = false\n',
      'supabase/functions/ticketed/index.ts': handler(true),
      'supabase/functions/open/index.ts': handler(false),
    };
    const graph = await graphOf(files);
    const attrs = (name: string): Record<string, unknown> | undefined =>
      graph.nodes.find((n) => n.natural === `edge_function:${name}`)?.attrs;
    expect(attrs('ticketed')).toMatchObject({ auth_call: true, auth_how: 'query consume' });
    expect(attrs('open')).toMatchObject({ auth_call: false });
    const chains = computeChains({ nodes: graph.nodes, edges: graph.edges, findings: [] });
    const jwtOff = chains.chains
      .filter((c) => c.rule === 'jwt-off-service-role-target')
      .map((c) => c.nodes[1]);
    expect(jwtOff).toEqual(['edge_function:open']);
    // The finding reads it the same way.
    const findings = await runChecks({
      paths: Object.keys(files),
      read: (file) => Promise.resolve(files[file as keyof typeof files]),
    });
    expect(
      findings.filter((f) => f.check === 'supabase-verify-jwt-off').map((f) => f.evidence.function)
    ).toEqual(['open']);
  });

  it('reads triggers, secrets by name with their lines, deploys, and marks', async () => {
    const graph = await graphOf({
      '.github/workflows/preview.yml': [
        'on:',
        '  # nosemgrep: github-pull-request-target -- runs only labelled pull requests',
        '  pull_request_target:',
        'jobs:',
        '  a:',
        '    runs-on: ubuntu-latest',
        '    environment: production',
        '    steps:',
        '      - run: ./x.sh ${{ secrets.STRIPE_SECRET_KEY }} ${{ secrets.GITHUB_TOKEN }}',
        "      - run: ./y.sh ${{ secrets['NETLIFY_AUTH_TOKEN'] }}",
      ].join('\n'),
    });
    expect(
      find(graph, 'can_trigger', 'entry:pull_request', 'workflow:.github/workflows/preview.yml')
    ).toMatchObject({
      evidence: { line: 3 },
      mark: 'runs only labelled pull requests',
    });
    expect(
      find(graph, 'holds', 'workflow:.github/workflows/preview.yml', 'secret:STRIPE_SECRET_KEY')
    ).toMatchObject({ evidence: { line: 9 } });
    expect(
      find(graph, 'holds', 'workflow:.github/workflows/preview.yml', 'secret:NETLIFY_AUTH_TOKEN')
    ).toMatchObject({ evidence: { line: 10 } });
    expect(graph.nodes.some((n) => n.natural === 'secret:GITHUB_TOKEN')).toBe(false);
    expect(graph.nodes.find((n) => n.natural === 'secret:STRIPE_SECRET_KEY')?.attrs.class).toBe(
      'provider'
    );
    expect(graph.nodes.find((n) => n.natural === 'secret:NETLIFY_AUTH_TOKEN')?.attrs.class).toBe(
      'deploy'
    );
    expect(
      find(graph, 'deploys', 'workflow:.github/workflows/preview.yml', 'deploy:production')
    ).toMatchObject({ evidence: { line: 7 } });
  });

  it('links shipped packages to the folders that import them, never a dev-only one', async () => {
    const graph = await graphOf(
      { 'apps/web/src/login.ts': 'await supabase.auth.signInWithOtp({ email });' },
      [
        {
          ecosystem: 'npm',
          kind: 'dependency',
          package: 'a',
          version: '1.0.0',
          scope: 'prod',
          source_path: 'pnpm-lock.yaml',
          attrs: { importers: ['apps/web'] },
        },
        {
          ecosystem: 'npm',
          kind: 'dependency',
          package: 'b',
          version: '1.0.0',
          scope: 'dev',
          source_path: 'pnpm-lock.yaml',
          attrs: { importers: ['apps/web'] },
        },
        {
          ecosystem: 'cargo',
          kind: 'dependency',
          package: 'c',
          version: '1.0.0',
          scope: null,
          source_path: 'native/Cargo.lock',
          attrs: {},
        },
      ]
    );
    expect(find(graph, 'used_by', 'package:npm:a', 'app:apps/web')).toBeDefined();
    expect(graph.nodes.some((n) => n.natural === 'package:npm:b')).toBe(false);
    expect(find(graph, 'used_by', 'package:cargo:c', 'app:native')).toBeDefined();
    expect(graph.nodes.find((n) => n.natural === 'app:apps/web')?.attrs.handles).toEqual([
      'sign_in',
    ]);
  });
});
