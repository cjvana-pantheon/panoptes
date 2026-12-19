// The platform's own checks, each with a tree it passes and a tree it fails, and the SQL reader
// they share. The trees are a few invented files in the shape of a Supabase project. A VITE_ name
// is built from parts here, so this file is not itself reported when the platform scans its own
// repository.

import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import type { AiInventory } from './ai.js';
import { CHECKS, type CheckFinding, type CheckSettings, runChecks } from './platform.js';
import { splitStatements } from './sql.js';

async function check(
  files: Record<string, string>,
  settings?: CheckSettings
): Promise<CheckFinding[]> {
  return runChecks({
    paths: Object.keys(files),
    read: (file) => Promise.resolve(files[file]),
    ...(settings === undefined ? {} : { settings }),
  });
}

const summary = (findings: CheckFinding[]): string[] =>
  findings.map((finding) => `${finding.check} ${finding.anchor}`).sort();

describe('the SQL reader', () => {
  it('splits at semicolons outside strings, comments and dollar-quoted bodies', () => {
    const sql = [
      '-- a comment; with a semicolon',
      "create table t (a text default 'x;y'); /* block; */",
      'create function f() returns void language plpgsql security definer as $body$',
      "begin execute 'grant all on t to anon'; end",
      '$body$;',
      "select E'it\\'s';",
    ].join('\n');
    const statements = splitStatements(sql);
    expect(statements.map(({ text, line }) => ({ text, line }))).toEqual([
      { text: "create table t (a text default '')", line: 2 },
      {
        text: 'create function f() returns void language plpgsql security definer as $$ $$',
        line: 3,
      },
      { text: "select E''", line: 6 },
    ]);
    // The raw text keeps what the blanked text drops, for the one check that reads it.
    expect(statements[0]?.raw).toContain("'x;y'");
  });
});

describe('supabase-rls-missing', () => {
  it('reports a public table no migration enables row-level security on', async () => {
    const found = await check({
      'supabase/migrations/20260101000000_init.sql': [
        'create table public.notes (id uuid primary key);',
        'create table if not exists "Shared" (id int);',
        'create table private.internal (id int);',
        'create temp table scratch (id int);',
        'create function f() returns void language sql as $$ create table public.hidden (id int) $$;',
      ].join('\n'),
    });
    expect(summary(found)).toEqual([
      'supabase-rls-missing supabase:table:public.Shared',
      'supabase-rls-missing supabase:table:public.notes',
    ]);
    expect(found.find((f) => f.anchor.endsWith('notes'))).toMatchObject({
      path: 'supabase/migrations/20260101000000_init.sql',
      line: 1,
    });
  });

  it('passes once a later migration enables it, or drops or renames the table', async () => {
    const found = await check({
      'supabase/migrations/20260101000000_init.sql': [
        'create table public.notes (id uuid primary key);',
        'create table public.old (id int);',
        'create table public.before (id int);',
      ].join('\n'),
      'supabase/migrations/20260102000000_rls.sql': [
        'alter table public.notes enable row level security, force row level security;',
        'drop table if exists public.old;',
        'alter table public.before rename to after;',
        'alter table after enable row level security;',
      ].join('\n'),
    });
    expect(found).toEqual([]);
  });

  it('passes tables a DO block enables by dynamic SQL over a list of names', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create table docs_a (id int);',
        'create table docs_b (id int);',
        'create table left_out (id int);',
        'DO $$',
        'DECLARE t text;',
        "BEGIN FOREACH t IN ARRAY ARRAY['docs_a', 'docs_b'] LOOP",
        "  EXECUTE format('ALTER TABLE %I ENABLE ROW LEVEL SECURITY', t);",
        'END LOOP; END $$;',
      ].join('\n'),
    });
    expect(summary(found)).toEqual(['supabase-rls-missing supabase:table:public.left_out']);
  });

  it('reports a table whose row-level security a later migration turns off, and nothing without supabase/', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql':
        'create table t (id int); alter table t enable row level security;',
      'supabase/migrations/2_b.sql': 'alter table only public.t disable row level security;',
    });
    expect(summary(found)).toEqual(['supabase-rls-missing supabase:table:public.t']);
    expect(await check({ 'db/migrations/1_a.sql': 'create table t (id int);' })).toEqual([]);
  });
});

describe('supabase-permissive-policy', () => {
  const table = 'create table t (id int); alter table t enable row level security;';

  it('reports a permissive using (true) policy for anon or public', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        table,
        'create policy "read all" on public.t for select to anon using (true);',
        'create policy everyone on t using ((true));',
      ].join('\n'),
    });
    expect(summary(found)).toEqual([
      'supabase-permissive-policy supabase:policy:public.t#everyone',
      'supabase-permissive-policy supabase:policy:public.t#read all',
    ]);
  });

  it('passes restrictive, conditional, authenticated-only, dropped and allowed policies', async () => {
    const found = await check(
      {
        'supabase/migrations/1_a.sql': [
          table,
          'create table open_data (id int); alter table open_data enable row level security;',
          'create policy r on t as restrictive for select to anon using (true);',
          'create policy c on t for select to anon using (owner_id = auth.uid());',
          'create policy a on t for select to authenticated using (true);',
          'create policy d on t for select to anon using (true);',
          'create policy o on open_data for select to anon using (true);',
        ].join('\n'),
        'supabase/migrations/2_b.sql': 'drop policy if exists d on public.t;',
      },
      { permissivePolicyTables: ['public.open_data'], clientGrantObjects: [], publicFunctions: [] }
    );
    expect(found).toEqual([]);
  });

  it('passes a policy a restrictive one narrows for every role it opens, and no other', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        table,
        'create table u (id int); alter table u enable row level security;',
        'create table v (id int); alter table v enable row level security;',
        'create table w (id int); alter table w enable row level security;',
        // Narrowed for anon on select: passes.
        'create policy narrowed on t for select to anon using (true);',
        'create policy gate on t as restrictive for select to anon using (owner_id = auth.uid());',
        // Restrictive to authenticated only: anon (through public) is still open.
        'create policy everyone on u for select using (true);',
        'create policy gate on u as restrictive for select to authenticated using (owner_id = auth.uid());',
        // Restrictive for another command: still open.
        'create policy reads on v for select to anon using (true);',
        'create policy gate on v as restrictive for insert to anon with check (owner_id = auth.uid());',
        // Restrictive using (true): still open.
        'create policy reads on w for select to anon using (true);',
        'create policy gate on w as restrictive for select to anon using (true);',
      ].join('\n'),
    });
    expect(summary(found)).toEqual([
      'supabase-permissive-policy supabase:policy:public.u#everyone',
      'supabase-permissive-policy supabase:policy:public.v#reads',
      'supabase-permissive-policy supabase:policy:public.w#reads',
    ]);
  });
});

describe('supabase-grant-anon, supabase-grant-authenticated and supabase-function-grant-anon', () => {
  const grantChecks = (findings: CheckFinding[]): string[] =>
    summary(findings.filter((finding) => finding.check !== 'supabase-rls-missing'));

  it('grades the three checks high, medium and low', () => {
    expect([
      CHECKS['supabase-grant-anon'].severity,
      CHECKS['supabase-grant-authenticated'].severity,
      CHECKS['supabase-function-grant-anon'].severity,
    ]).toEqual(['high', 'medium', 'low']);
  });

  it('reports a table granted to anon or authenticated only while it has no row-level security, once per table', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create table open_both (id int);',
        'create table open_auth (id int);',
        'create table api.elsewhere (id int);',
        'create table guarded (id int); alter table guarded enable row level security;',
        'grant select, insert on table public.open_both to anon, authenticated;',
        'grant select on public.open_both to anon;',
        'grant update on open_both to anon;',
        'grant select on open_auth to authenticated;',
        'grant select on api.elsewhere to anon;',
        'grant all on guarded to anon, authenticated;',
        'grant usage on schema public to anon;',
      ].join('\n'),
    });
    expect(grantChecks(found)).toEqual([
      'supabase-grant-anon supabase:grant:table:api.elsewhere',
      'supabase-grant-anon supabase:grant:table:public.open_both',
      'supabase-grant-authenticated supabase:grant:table:public.open_auth',
    ]);
    // The table with no row-level security is also reported by its own check, as before.
    expect(summary(found).filter((line) => line.startsWith('supabase-rls-missing'))).toEqual([
      'supabase-rls-missing supabase:table:public.open_auth',
      'supabase-rls-missing supabase:table:public.open_both',
    ]);
    expect(found.find((f) => f.anchor.endsWith('grant:table:public.open_both'))).toMatchObject({
      line: 5,
      evidence: { object: 'table:public.open_both', roles: 'anon,authenticated' },
    });
  });

  it('expands a grant on all tables in a schema to the tables it then has, and follows RLS, revokes, drops, renames and the allow list', async () => {
    const notJudged: string[] = [];
    const found = await runChecks({
      paths: ['supabase/migrations/1_a.sql', 'supabase/migrations/2_b.sql'],
      read: (file) =>
        Promise.resolve(
          {
            'supabase/migrations/1_a.sql': [
              'create table early (id int);',
              'create table later_rls (id int);',
              'create table revoked (id int);',
              'create table dropped (id int);',
              'create table renamed (id int);',
              'create table allowed (id int);',
              'grant select on all tables in schema public to anon;',
              'create table after_grant (id int);',
              'grant select on some_view to anon;',
              'grant select on storage.objects to authenticated;',
            ].join('\n'),
            'supabase/migrations/2_b.sql': [
              'alter table later_rls enable row level security;',
              'revoke select on revoked from anon;',
              'drop table dropped;',
              'alter table renamed rename to moved;',
            ].join('\n'),
          }[file]
        ),
      settings: {
        permissivePolicyTables: [],
        clientGrantObjects: ['table:public.allowed'],
        publicFunctions: [],
      },
      notJudged,
    });
    expect(grantChecks(found)).toEqual([
      'supabase-grant-anon supabase:grant:table:public.early',
      'supabase-grant-anon supabase:grant:table:public.moved',
    ]);
    // A relation no migration creates as a table (a view, a table made elsewhere) is not judged.
    expect(notJudged.sort()).toEqual(['table:public.some_view', 'table:storage.objects']);
  });

  it('clears expanded grants with a revoke on all tables in the schema', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create table a (id int);',
        'create table b (id int);',
        'grant select on all tables in schema public to anon, authenticated;',
        'revoke all on all tables in schema public from anon;',
      ].join('\n'),
    });
    expect(grantChecks(found)).toEqual([
      'supabase-grant-authenticated supabase:grant:table:public.a',
      'supabase-grant-authenticated supabase:grant:table:public.b',
    ]);
  });

  it('lists each function granted to anon once, and none granted only to authenticated', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create function public.do_it(a uuid, b text) returns void language sql as $$ $$;',
        'create function public.do_it(a uuid) returns void language sql as $$ $$;',
        'create function public.members_only() returns void language sql as $$ $$;',
        'create function public.by_schema() returns void language sql as $$ $$;',
        'create function public.ok() returns void language sql as $$ $$;',
        'create function public.revoked() returns void language sql as $$ $$;',
        'grant execute on function public.do_it(uuid, text) to anon;',
        'grant execute on function public.do_it(uuid) to anon, authenticated;',
        'grant execute on function public.members_only() to authenticated;',
        'grant execute on all functions in schema public to anon;',
        'revoke execute on function public.revoked() from anon;',
        'revoke execute on function public.members_only() from anon;',
      ].join('\n'),
    });
    expect(
      grantChecks(found).filter((line) => line.startsWith('supabase-function-grant-anon'))
    ).toEqual([
      'supabase-function-grant-anon supabase:grant:function:public.by_schema',
      'supabase-function-grant-anon supabase:grant:function:public.do_it',
      'supabase-function-grant-anon supabase:grant:function:public.ok',
    ]);
    expect(grantChecks(found).filter((line) => line.includes('authenticated'))).toEqual([]);
    const allowed = await check(
      {
        'supabase/migrations/1_a.sql': [
          'create function public.ok() returns void language sql as $$ $$;',
          'create function public.gone() returns void language sql as $$ $$;',
          'grant execute on function public.ok() to anon;',
          'grant execute on function public.gone() to anon;',
          'drop function public.gone();',
        ].join('\n'),
      },
      {
        permissivePolicyTables: [],
        clientGrantObjects: ['function:public.ok'],
        publicFunctions: [],
      }
    );
    expect(allowed).toEqual([]);
  });

  it('passes sequences, schemas and a table granted after row-level security is on', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create table t (id int); alter table t enable row level security;',
        'grant select on t to anon;',
        'grant usage, select on all sequences in schema public to authenticated;',
        'grant usage on schema public to anon, authenticated;',
      ].join('\n'),
    });
    expect(found).toEqual([]);
  });
});

describe('supabase-definer-search-path', () => {
  it('reports a security definer function with no set search_path in its statement', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        'create or replace function public.unsafe(id uuid) returns void language plpgsql',
        'security definer as $$ begin set search_path = public; end $$;',
      ].join('\n'),
    });
    expect(summary(found)).toEqual([
      'supabase-definer-search-path supabase:function:public.unsafe(id uuid)',
    ]);
  });

  it('passes a pinned, invoker, replaced, altered or dropped function', async () => {
    const found = await check({
      'supabase/migrations/1_a.sql': [
        "create function a() returns int language sql security definer set search_path = '' as $$ select 1 $$;",
        'create function b() returns int language sql as $$ select 1 $$;',
        'create function c() returns int language sql security definer as $$ select 1 $$;',
        'create function d() returns int language sql security definer as $$ select 1 $$;',
        'create function e(x int) returns int language sql security definer as $$ select 1 $$;',
      ].join('\n'),
      'supabase/migrations/2_b.sql': [
        'create or replace function c() returns int language sql security definer set search_path = public as $$ select 1 $$;',
        'alter function d() set search_path = public;',
        'drop function e(x int);',
      ].join('\n'),
    });
    expect(found).toEqual([]);
  });
});

describe('supabase-verify-jwt-off', () => {
  const config = [
    '[functions.open-hook]',
    'verify_jwt = false',
    '',
    '[functions.webhook]',
    'verify_jwt = false',
    '',
    '[functions."shared-share"]',
    'verify_jwt = false',
    'entrypoint = "./functions/shared-share/main.ts"',
    '',
    '[functions.normal]',
    'verify_jwt = true',
  ].join('\n');

  it('reports a verify_jwt = false function whose entry file shows no authentication call', async () => {
    const found = await check({
      'supabase/config.toml': config,
      'supabase/functions/open-hook/index.ts': "Deno.serve(() => new Response('ok'));",
      'supabase/functions/webhook/index.ts':
        "import { handle } from './handler.ts';\nDeno.serve(handle);",
      'supabase/functions/webhook/handler.ts':
        'export const handle = (r: Request) => stripe.webhooks.constructEventAsync(r);',
      'supabase/functions/shared-share/main.ts':
        'const ok = await bcrypt.compare(password, share.password_hash);',
      'supabase/functions/normal/index.ts': "Deno.serve(() => new Response('ok'));",
    });
    expect(found).toEqual([
      {
        check: 'supabase-verify-jwt-off',
        title: 'Edge function open-hook has verify_jwt = false and no authentication call',
        path: 'supabase/config.toml',
        line: 1,
        anchor: 'supabase:function:open-hook',
        evidence: { function: 'open-hook', entry: 'supabase/functions/open-hook/index.ts' },
      },
    ]);
  });

  it('passes a function on the allow list, or one whose entry file is not in the tree', async () => {
    const found = await check(
      {
        'supabase/config.toml': config,
        'supabase/functions/open-hook/index.ts': "Deno.serve(() => new Response('ok'));",
      },
      { permissivePolicyTables: [], clientGrantObjects: [], publicFunctions: ['open-hook'] }
    );
    expect(found).toEqual([]);
  });

  it('passes a function that checks its caller by structure or by an API key lookup (D13)', async () => {
    const found = await check({
      'supabase/config.toml': config,
      'supabase/functions/open-hook/index.ts': [
        'Deno.serve(async (req) => {',
        "  const ticket = new URL(req.url).searchParams.get('ticket');",
        "  const { data } = await admin.rpc('use_ticket', { p_ticket: ticket });",
        "  if (!data) return new Response('no', { status: 401 });",
        '});',
      ].join('\n'),
      'supabase/functions/webhook/index.ts':
        'Deno.serve(async (req) => { const key = await resolveApiKey(req); return go(key); });',
    });
    expect(summary(found)).toEqual([]);
  });

  it('reports a request credential compared with === or !== as supabase-secret-compare (low)', async () => {
    expect(CHECKS['supabase-secret-compare'].severity).toBe('low');
    const found = await check({
      'supabase/config.toml': config,
      'supabase/functions/open-hook/index.ts': [
        'Deno.serve(async (req) => {',
        "  const token = req.headers.get('x-hook-token');",
        "  if (token !== Deno.env.get('HOOK_TOKEN')) return new Response('no', { status: 401 });",
        '});',
      ].join('\n'),
      'supabase/functions/normal/index.ts': [
        'Deno.serve(async (req) => {',
        "  const token = req.headers.get('x-other-token');",
        "  if (token != Deno.env.get('OTHER')) return new Response('no', { status: 403 });",
        '});',
      ].join('\n'),
    });
    expect(found.filter((f) => f.check === 'supabase-secret-compare')).toEqual([
      {
        check: 'supabase-secret-compare',
        title: 'Edge function normal compares a request credential with ==, !=, === or !==',
        path: 'supabase/functions/normal/index.ts',
        line: 3,
        anchor: 'supabase:function:normal:compare',
        evidence: { function: 'normal', entry: 'supabase/functions/normal/index.ts' },
      },
      {
        check: 'supabase-secret-compare',
        title: 'Edge function open-hook compares a request credential with ==, !=, === or !==',
        path: 'supabase/functions/open-hook/index.ts',
        line: 3,
        anchor: 'supabase:function:open-hook:compare',
        evidence: { function: 'open-hook', entry: 'supabase/functions/open-hook/index.ts' },
      },
    ]);
    expect(found.some((f) => f.check === 'supabase-verify-jwt-off')).toBe(false);
  });
});

describe('vite-secret-name', () => {
  const secretName = ['VITE', 'SUPABASE', 'SERVICE', 'ROLE', 'KEY'].join('_');
  const privateName = ['VITE', 'STRIPE', 'PRIVATE', 'KEY'].join('_');

  it('reports a VITE_ name that says secret, service role, private or password', async () => {
    const found = await check({
      'apps/web/.env.example': `${secretName}=\nVITE_PUBLIC_URL=\n`,
      // permissions: {} so the workflow checks report nothing of their own here.
      '.github/workflows/build.yml': `permissions: {}\nenv:\n  ${privateName}: \${{ secrets.X }}\n`,
      'apps/web/src/client.ts': `const a = import.meta.env.${secretName};\nconst b = import.meta.env.${secretName};`,
      'README.md': `${secretName}`,
    });
    expect(summary(found)).toEqual([
      `vite-secret-name .github/workflows/build.yml#${privateName}`,
      `vite-secret-name apps/web/.env.example#${secretName}`,
      `vite-secret-name apps/web/src/client.ts#${secretName}`,
    ]);
    expect(found.find((f) => f.path === '.github/workflows/build.yml')?.line).toBe(3);
  });

  it('passes VITE_ names that say nothing secret, and secret names without VITE_', async () => {
    const found = await check({
      'apps/web/.env.example': 'VITE_SUPABASE_URL=\nVITE_SUPABASE_ANON_KEY=\nSERVICE_ROLE_KEY=\n',
      'apps/web/src/client.ts': 'const url = import.meta.env.VITE_SUPABASE_URL;',
    });
    expect(found).toEqual([]);
  });

  it('does not report its own source (the live scan of this repository once did)', async () => {
    const own = 'apps/worker/src/code/checks/platform.ts';
    const found = await check({
      [own]: await readFile(path.join(import.meta.dirname, 'platform.ts'), 'utf8'),
    });
    expect(found).toEqual([]);
  });
});

describe('the AI posture in the run (phase 6E)', () => {
  it('runs with the other checks, at most medium, and hands the inventory to the scan', async () => {
    // A Supabase project is known by its config.toml or migrations (supabaseRoots).
    const files: Record<string, string> = {
      'supabase/config.toml': '',
      'supabase/functions/ask/index.ts': [
        "const key = Deno.env.get('GEMINI_API_KEY');",
        "await fetch('https://generativelanguage.googleapis.com/v1beta/models/x:generateContent');",
      ].join(String.fromCharCode(10)),
    };
    const ai: AiInventory[] = [];
    const found = await runChecks({
      paths: Object.keys(files),
      read: (file) => Promise.resolve(files[file]),
      ai,
    });
    expect(found.map((finding) => finding.check).sort()).toEqual([
      'ai-model-no-caller-check',
      'ai-model-no-user-limit',
      'ai-no-kill-switch',
    ]);
    expect(
      found.every((finding) => ['medium', 'low'].includes(CHECKS[finding.check].severity))
    ).toBe(true);
    expect(ai.map((one) => one.functions.map((fn) => fn.name))).toEqual([['ask']]);
  });
});
