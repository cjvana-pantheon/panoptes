// DO blocks the migration reader follows into the model (dynamic.ts), in the shapes acme
// writes them, and the ones it counts as unresolved instead. The fixtures are invented: a few
// tables, policies and functions in the shape of a Supabase project.

import { computeChains } from '@panoptes/capabilities';
import { describe, expect, it } from 'vitest';
import { extractGraph } from '../../graph/extract.js';
import { type MigrationModel, readMigrations } from './migrations.js';

async function modelOf(files: Record<string, string>): Promise<MigrationModel> {
  return readMigrations('supabase', {
    paths: Object.keys(files),
    read: (file) => Promise.resolve(files[file]),
  });
}

const rls = (name: string): string =>
  `create table public.${name} (id int, parent_id int); alter table public.${name} enable row level security;`;

describe('dynamic SQL in DO blocks', () => {
  it('creates the restrictive policies of a loop over VALUES, skipping a table to_regclass misses', async () => {
    const model = await modelOf({
      'supabase/migrations/1_a.sql': [
        rls('doc_shares'),
        rls('sheet_shares'),
        'create policy "anyone reads" on public.doc_shares for select to authenticated using (true);',
        'DO $$',
        'DECLARE',
        '  v_entry RECORD;',
        '  v_expr TEXT;',
        'BEGIN',
        '  FOR v_entry IN',
        '    SELECT * FROM (',
        '      VALUES',
        "        -- a comment between the rows ('not_a_row', 'x')",
        "        ('doc_shares', 'docs'),",
        "        ('sheet_shares', 'sheets'),",
        "        ('gone_shares', 'gone')",
        '    ) AS m (table_name, parent_table)',
        '  LOOP',
        "    IF to_regclass(format('public.%I', v_entry.table_name)) IS NULL THEN",
        '      CONTINUE;',
        '    END IF;',
        "    v_expr := format('EXISTS (SELECT 1 FROM %I p WHERE p.id = parent_id)', v_entry.parent_table);",
        "    EXECUTE format('CREATE POLICY gate_select ON %I AS RESTRICTIVE FOR SELECT TO authenticated USING (%s)', v_entry.table_name, v_expr);",
        '  END LOOP;',
        'END;',
        '$$;',
      ].join('\n'),
    });
    const gate = model.policies.get('public.doc_shares#gate_select');
    expect(gate).toMatchObject({
      permissive: false,
      roles: ['authenticated'],
      command: 'select',
      usingTrue: false,
      path: 'supabase/migrations/1_a.sql',
      line: 22,
    });
    expect(model.policies.has('public.sheet_shares#gate_select')).toBe(true);
    expect(model.policies.has('public.gone_shares#gate_select')).toBe(false);
    expect(model.dynamic.unresolved).toEqual([]);
    expect(model.dynamic).toMatchObject({ blocks: 1, resolved: 1 });
    // The graph reads it: the always-true read is narrowed, so the table is not exposed.
    const graph = await extractGraph({
      paths: [],
      read: () => Promise.resolve(undefined),
      models: [model],
      inventory: [],
      domains: [],
    });
    expect(
      graph.edges.find((e) => e.kind === 'may_read' && e.to === 'table:public.doc_shares')
    ).toMatchObject({ strength: 0.3, attrs: { restrictive: 'gate_select' } });
    const chains = computeChains({ nodes: graph.nodes, edges: graph.edges, findings: [] });
    expect(chains.chains.filter((c) => c.rule === 'target-table-exposed')).toEqual([]);
  });

  it('drops tables, their views and functions by a catalog loop on the model as it stands then', async () => {
    const model = await modelOf({
      'supabase/migrations/1_a.sql': [
        'create table public.oldbill_items (id int);',
        'create table public.oldbill_runs (id int);',
        'create table public.qbo_links (id int);',
        'create table public.oldbilling (id int);',
        'create view public.qbo_links_safe as select id from public.qbo_links;',
        'create function public.oldbill_total(p_id uuid) returns int language sql as $$ select 1 $$;',
        'create function public.oldbill_total(p_id uuid, p_n int) returns int language sql as $$ select 1 $$;',
        'create function public.oldbill_keep() returns int language sql as $$ select 1 $$;',
        'create function public.get_bill_share(p text) returns int language sql as $$ select 1 $$;',
        'create function public.unrelated() returns int language sql as $$ select 1 $$;',
      ].join('\n'),
      'supabase/migrations/2_reset.sql': [
        'DO $$',
        'DECLARE',
        '  v_table text;',
        'BEGIN',
        '  FOR v_table IN',
        '    SELECT tablename FROM pg_tables',
        "    WHERE schemaname = 'public'",
        "      AND (tablename LIKE 'oldbill\\_%' OR tablename LIKE 'qbo\\_%')",
        '  LOOP',
        "    EXECUTE format('DROP TABLE IF EXISTS public.%I CASCADE', v_table);",
        '  END LOOP;',
        'END $$;',
        'DO $$',
        'DECLARE v_fn record;',
        'BEGIN',
        '  FOR v_fn IN',
        '    SELECT p.oid::regprocedure AS signature',
        '    FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace',
        "    WHERE n.nspname = 'public'",
        '      AND (',
        "        (p.proname LIKE '%oldbill%' AND p.proname <> 'oldbill_keep')",
        "        OR p.proname IN ('get_bill_share', 'not_there')",
        '      )',
        '  LOOP',
        "    EXECUTE format('DROP FUNCTION IF EXISTS %s CASCADE', v_fn.signature);",
        '  END LOOP;',
        'END $$;',
      ].join('\n'),
      'supabase/migrations/3_again.sql': 'create table public.oldbill_items (id int);',
    });
    expect([...model.tables.keys()].sort()).toEqual(['public.oldbill_items', 'public.oldbilling']);
    expect(model.views.has('public.qbo_links_safe')).toBe(false);
    expect([...new Set([...model.functions.values()].map((fn) => fn.name))].sort()).toEqual([
      'public.oldbill_keep',
      'public.unrelated',
    ]);
    expect(model.dynamic).toMatchObject({ blocks: 2, resolved: 2, unresolved: [] });
  });

  it('closes functions to anon and PUBLIC by a FOREACH over literal signatures', async () => {
    const model = await modelOf({
      'supabase/migrations/1_a.sql': [
        'create table public.invites (id int);',
        'create function public.expire_invites() returns void language sql security definer',
        "  set search_path = '' as $$ delete from public.invites $$;",
        'create function public.cleanup(p_age integer) returns void language sql security definer',
        "  set search_path = '' as $$ delete from public.invites $$;",
        'revoke execute on function public.expire_invites() from anon;',
        'DO $$',
        'DECLARE v_function TEXT;',
        'BEGIN',
        '  FOREACH v_function IN ARRAY ARRAY[',
        "    'public.expire_invites()',",
        "    'public.cleanup(integer)'",
        '  ]',
        '  LOOP',
        "    EXECUTE format('REVOKE ALL ON FUNCTION %s FROM PUBLIC, anon', v_function);",
        "    EXECUTE format('GRANT EXECUTE ON FUNCTION %s TO authenticated, service_role', v_function);",
        '  END LOOP;',
        'END;',
        '$$;',
      ].join('\n'),
    });
    for (const name of ['public.expire_invites', 'public.cleanup']) {
      const access = model.functionAccess.get(name);
      expect(access?.has('anon')).toBe(false);
      expect(access?.has('public')).toBe(false);
      expect(access?.get('authenticated')?.privileges.has('execute')).toBe(true);
    }
  });

  it('applies static statements under a condition the model answers, and only those', async () => {
    const model = await modelOf({
      'supabase/migrations/1_a.sql': [
        rls('invites'),
        'create policy "admins create" on public.invites for insert to authenticated with check (true);',
        'DO $$',
        'BEGIN',
        "  IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'invites') THEN",
        '    DROP POLICY IF EXISTS "admins create" ON invites;',
        '    CREATE POLICY "admins create" ON invites FOR INSERT TO authenticated WITH CHECK (is_admin());',
        '  END IF;',
        "  IF EXISTS (SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = 'missing') THEN",
        '    CREATE POLICY "never" ON missing FOR SELECT TO anon USING (true);',
        '  END IF;',
        "  IF NOT EXISTS (SELECT 1 FROM pg_policies WHERE tablename = 'invites' AND policyname = 'admins create') THEN",
        '    CREATE POLICY "twice" ON invites FOR SELECT TO anon USING (true);',
        '  END IF;',
        '  EXECUTE $p$ CREATE POLICY "listen" ON public.invites FOR SELECT TO anon USING (false) $p$;',
        'END $$;',
      ].join('\n'),
    });
    expect(model.policies.get('public.invites#listen')).toMatchObject({ usingTrue: false });
    expect(model.policies.get('public.invites#admins create')).toMatchObject({ checkTrue: false });
    expect(model.policies.has('public.missing#never')).toBe(false);
    expect(model.policies.has('public.invites#twice')).toBe(false);
    expect(model.dynamic.unresolved).toEqual([]);
  });

  it('counts what it cannot follow, applies none of it, and marks what it may touch', async () => {
    const files = {
      'supabase/migrations/1_a.sql': [
        rls('caption_shares'),
        'create policy "anon listens" on public.caption_shares for select to anon using (true);',
        // A loop over pg_policy with a role subquery: not answered from the model.
        'DO $$',
        'DECLARE',
        '  v_policy RECORD;',
        "  v_tables TEXT[] := ARRAY['caption_shares'];",
        'BEGIN',
        '  FOR v_policy IN',
        '    SELECT c.relname AS table_name, p.polname AS policy_name',
        '    FROM pg_policy p JOIN pg_class c ON c.oid = p.polrelid',
        "    WHERE c.relname = ANY (v_tables) AND 'anon' = ANY (SELECT rolname FROM pg_roles WHERE oid = ANY (p.polroles))",
        '  LOOP',
        "    EXECUTE format('DROP POLICY IF EXISTS %I ON public.%I', v_policy.policy_name, v_policy.table_name);",
        '  END LOOP;',
        'END;',
        '$$;',
        // A restrictive policy under a condition the model cannot answer.
        'DO $$ BEGIN',
        "  IF current_setting('app.mode', true) = 'strict' THEN",
        '    CREATE POLICY gate ON public.caption_shares AS RESTRICTIVE FOR SELECT TO anon USING (false);',
        '  END IF;',
        'END $$;',
        // A name built at run time.
        'DO $$',
        'DECLARE v_name text;',
        'BEGIN',
        "  v_name := lower('CAPTION_SHARES');",
        "  EXECUTE format('ALTER TABLE %I DISABLE ROW LEVEL SECURITY', v_name);",
        'END $$;',
      ].join('\n'),
    };
    const model = await modelOf(files);
    expect(model.policies.has('public.caption_shares#anon listens')).toBe(true);
    expect(model.policies.has('public.caption_shares#gate')).toBe(false);
    expect(model.tables.get('public.caption_shares')?.rls).toBe(true);
    expect(model.dynamic.unresolved).toEqual([
      {
        path: 'supabase/migrations/1_a.sql',
        line: 3,
        reason: 'loop_source',
        kinds: ['drop policy'],
        touches: ['table:public.caption_shares'],
      },
      {
        path: 'supabase/migrations/1_a.sql',
        line: 17,
        reason: 'condition',
        kinds: ['create policy'],
        touches: ['table:public.caption_shares'],
      },
      {
        path: 'supabase/migrations/1_a.sql',
        line: 22,
        reason: 'name_unknown',
        kinds: ['alter table'],
        touches: ['table:public.caption_shares'],
      },
    ]);
    const graph = await extractGraph({
      paths: Object.keys(files),
      read: (file) => Promise.resolve(files[file as keyof typeof files]),
      models: [model],
      inventory: [],
      domains: [],
    });
    expect(graph.counts.not_read.dynamic_sql_blocks).toBe(3);
    expect(
      graph.nodes.find((n) => n.natural === 'table:public.caption_shares')?.attrs
        .unresolved_migration
    ).toEqual([
      'supabase/migrations/1_a.sql:3',
      'supabase/migrations/1_a.sql:17',
      'supabase/migrations/1_a.sql:22',
    ]);
    const chains = computeChains({ nodes: graph.nodes, edges: graph.edges, findings: [] });
    const step = chains.chains
      .flatMap((chain) => chain.steps)
      .find((s) => s.to === 'table:public.caption_shares' && s.kind === 'may_read');
    expect(step?.text).toContain(
      'a migration the reader could not follow may have changed this step'
    );
  });

  it('matches a drop to a create by argument types, and follows a rename', async () => {
    const model = await modelOf({
      'supabase/migrations/1_a.sql': [
        'create function public.f(p_id uuid, p_at timestamptz, p_n int default 1) returns int language sql as $$ select 1 $$;',
        'create function public.g(p_id uuid) returns int language sql as $$ select 1 $$;',
        'grant execute on function public.g(uuid) to anon;',
        'drop function public.f(uuid, timestamp with time zone, integer);',
        'alter function public.g(uuid) rename to g_before_v2;',
      ].join('\n'),
    });
    expect([...model.functions.values()].map((fn) => fn.name)).toEqual(['public.g_before_v2']);
    expect(model.functionAccess.has('public.g')).toBe(false);
    expect(model.functionAccess.get('public.g_before_v2')?.has('anon')).toBe(true);
  });

  it('cuts a name to the 63 bytes Postgres keeps', async () => {
    const long = `f_${'x'.repeat(70)}`;
    const model = await modelOf({
      'supabase/migrations/1_a.sql': `create function public.${long}() returns int language sql as $$ select 1 $$;`,
    });
    expect([...model.functions.values()].map((fn) => fn.name)).toEqual([
      `public.${long.slice(0, 63)}`,
    ]);
  });

  it('guards against LIKE ReDoS, step bombs, string-growth OOM, deep nesting, and prototype lookups', async () => {
    const evilPattern = `${'%a'.repeat(25)}%b`;
    const evilTable = 'a'.repeat(50);
    const start = performance.now();
    const likeModel = await modelOf({
      'supabase/migrations/1_like.sql': [
        `create table public.${evilTable} (id int);`,
        'do $$',
        'declare r record;',
        'begin',
        `  for r in select tablename from pg_tables where schemaname = 'public' and tablename like '${evilPattern}' loop`,
        "    execute format('alter table public.%I enable row level security', r.tablename);",
        '  end loop;',
        'end $$;',
      ].join('\n'),
    });
    expect(performance.now() - start).toBeLessThan(250);
    expect(likeModel.tables.get(`public.${evilTable}`)?.rls).toBe(false);

    // Step-limit bomb: 6 nested loops over 10 elements = 1,000,000 iterations -> capped at 50k steps.
    const arr = "ARRAY['a','b','c','d','e','f','g','h','i','j']";
    const stepStart = performance.now();
    const stepModel = await modelOf({
      'supabase/migrations/2_steps.sql': [
        'create table public.target (id int);',
        'do $$',
        'declare a text; b text; c text; d text; e text; f text;',
        'begin',
        `  foreach a in array ${arr} loop`,
        `    foreach b in array ${arr} loop`,
        `      foreach c in array ${arr} loop`,
        `        foreach d in array ${arr} loop`,
        `          foreach e in array ${arr} loop`,
        `            foreach f in array ${arr} loop`,
        '              alter table public.target enable row level security;',
        '            end loop;',
        '          end loop;',
        '        end loop;',
        '      end loop;',
        '    end loop;',
        '  end loop;',
        'end $$;',
      ].join('\n'),
    });
    expect(performance.now() - stepStart).toBeLessThan(1_000);
    expect(stepModel.dynamic.unresolved.some((u) => u.reason === 'budget')).toBe(true);

    // String doubling bomb: 25x s := s || s would allocate >300 MB without cap.
    const doublings = Array.from({ length: 25 }, () => '  s := s || s;').join('\n');
    const strModel = await modelOf({
      'supabase/migrations/3_oom.sql': [
        'create table public.target (id int);',
        'do $$',
        "declare s text := '0123456789';",
        'begin',
        doublings,
        "  execute format('alter table public.%I enable row level security', s);",
        'end $$;',
      ].join('\n'),
    });
    expect(strModel.dynamic.unresolved.some((u) => u.reason === 'budget')).toBe(true);

    // Prototype field lookup (`r.constructor`) must not resolve to Object.prototype.constructor.
    const protoModel = await modelOf({
      'supabase/migrations/4_proto.sql': [
        'create table public.t (id int);',
        'do $$',
        'declare r record;',
        'begin',
        "  for r in select tablename from pg_tables where schemaname = 'public' loop",
        "    if r.constructor = 'x' then",
        '      alter table public.t enable row level security;',
        '    end if;',
        '  end loop;',
        'end $$;',
      ].join('\n'),
    });
    expect(protoModel.tables.get('public.t')?.rls).toBe(false);
  });
});
