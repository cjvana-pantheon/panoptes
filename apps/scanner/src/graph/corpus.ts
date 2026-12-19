// The seeded code corpus for the graph: a small invented repository in the shape of a Supabase web app
// project, with one case each toxic combination must find and one it must not (the names say
// which: `found` and `not found`), and the findings a scan of it would have filed. Everything here
// is invented; no value in it is a secret.

import type { ChainFinding } from '@panoptes/capabilities';
import type { InventoryRow } from './extract.js';

const MIGRATION = [
  '-- Billing: a target by name, row-level security on with a conditional policy.',
  'create table public.billing_accounts (id uuid primary key, org_id uuid, credit int);',
  'alter table public.billing_accounts enable row level security;',
  'create policy billing_read on public.billing_accounts for select to authenticated',
  '  using (org_id = auth.uid());',
  '',
  '-- found (target table exposed): RLS off, granted by default privileges.',
  'create table public.api_keys (id uuid primary key, key_hash text);',
  '',
  '-- not found (target table exposed): RLS on, conditional policy only.',
  'create table public.user_tokens (id uuid primary key, owner uuid, token_hash text);',
  'alter table public.user_tokens enable row level security;',
  'create policy own_tokens on public.user_tokens for select to authenticated',
  '  using (owner = auth.uid());',
  '',
  '-- Not a target.',
  'create table public.notes (id uuid primary key, body text);',
  '',
  '-- A target that a marked grant exposes: share links.',
  'create table public.share_links (id uuid primary key, token_hash text);',
  'alter table public.share_links enable row level security;',
  '',
  '-- found (anonymous definer writes a target).',
  'create function public.add_credit(p_org uuid) returns void language plpgsql',
  "  security definer set search_path = '' as $$",
  'begin',
  '  update public.billing_accounts set credit = credit + 1 where org_id = p_org;',
  'end;',
  '$$;',
  'grant execute on function public.add_credit(uuid) to anon;',
  '',
  '-- not found: the same, with a caller check.',
  'create function public.add_credit_checked(p_org uuid) returns void language plpgsql',
  "  security definer set search_path = '' as $$",
  'begin',
  "  if auth.uid() is null then raise exception 'signed in only'; end if;",
  '  update public.billing_accounts set credit = credit + 1 where org_id = p_org;',
  'end;',
  '$$;',
  'grant execute on function public.add_credit_checked(uuid) to anon;',
  '',
  '-- not found: revoked from public and anon.',
  'create function public.close_account(p_org uuid) returns void language sql security definer',
  "  set search_path = '' as $$ delete from public.billing_accounts where org_id = p_org $$;",
  'revoke execute on function public.close_account(uuid) from public, anon;',
  '',
  '-- found, lowered by a reviewed mark on the grant.',
  'create function public.open_share(p_token text) returns void language sql security definer',
  "  set search_path = '' as $$ update public.share_links set token_hash = p_token $$;",
  '-- nosemgrep: supabase-function-grant-anon -- share links open without signing in',
  'grant execute on function public.open_share(text) to anon;',
  '',
].join('\n');

const CONFIG = [
  '[api]',
  'schemas = ["public"]',
  '',
  '[functions.open-hook]',
  'verify_jwt = false',
  '',
  '[functions.stripe-hook]',
  'verify_jwt = false',
  '',
].join('\n');

const OPEN_HOOK = [
  "import { createClient } from 'npm:@supabase/supabase-js@2';",
  '',
  "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
  '',
  'Deno.serve(async (req) => {',
  '  const body = await req.json();',
  "  await admin.from('billing_accounts').update({ credit: body.credit }).eq('id', body.id);",
  "  return new Response('ok');",
  '});',
  '',
].join('\n');

const STRIPE_HOOK = [
  "import Stripe from 'npm:stripe';",
  "import { createClient } from 'npm:@supabase/supabase-js@2';",
  '',
  "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
  'const stripe = new Stripe(Deno.env.get("STRIPE_KEY")!);',
  '',
  'Deno.serve(async (req) => {',
  "  const event = await stripe.webhooks.constructEventAsync(await req.text(), req.headers.get('stripe-signature')!, 'whsec');",
  "  await admin.from('billing_accounts').update({ credit: 0 }).eq('id', event.id);",
  "  return new Response('ok');",
  '});',
  '',
].join('\n');

const SIGNED_IN = [
  "import { createClient } from 'npm:@supabase/supabase-js@2';",
  "const admin = createClient(Deno.env.get('SUPABASE_URL')!, Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!);",
  "Deno.serve(async () => new Response(JSON.stringify(await admin.from('api_keys').select('id'))));",
  '',
].join('\n');

const PR_TARGET = [
  'name: preview',
  'on:',
  '  pull_request_target:',
  'permissions: {}',
  'jobs:',
  '  preview:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: ./preview.sh',
  '        env:',
  '          NETLIFY_AUTH_TOKEN: ${{ secrets.NETLIFY_AUTH_TOKEN }}',
  '',
].join('\n');

const PR = [
  'name: checks',
  'on:',
  '  pull_request:',
  'permissions: {}',
  'jobs:',
  '  checks:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: ./check.sh',
  '        env:',
  '          NETLIFY_AUTH_TOKEN: ${{ secrets.NETLIFY_AUTH_TOKEN }}',
  '',
].join('\n');

const RUN = [
  'name: label',
  'on:',
  '  workflow_run:',
  '    workflows: [checks]',
  'permissions: {}',
  'jobs:',
  '  label:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: ./label.sh',
  '        env:',
  '          LABEL_NAME: ${{ secrets.LABEL_NAME }}',
  '',
].join('\n');

const DEPLOY = [
  'name: deploy',
  'on:',
  '  push:',
  '    branches: [main]',
  'permissions: {}',
  'jobs:',
  '  deploy:',
  '    runs-on: ubuntu-latest',
  '    steps:',
  '      - run: netlify deploy --prod',
  '        env:',
  '          NETLIFY_AUTH_TOKEN: ${{ secrets.NETLIFY_AUTH_TOKEN }}',
  '',
].join('\n');

export const GRAPH_CORPUS_FILES: Readonly<Record<string, string>> = Object.freeze({
  'supabase/migrations/20260101000000_init.sql': MIGRATION,
  'supabase/config.toml': CONFIG,
  'supabase/functions/open-hook/index.ts': OPEN_HOOK,
  'supabase/functions/stripe-hook/index.ts': STRIPE_HOOK,
  'supabase/functions/signed-in/index.ts': SIGNED_IN,
  '.github/workflows/pr-target.yml': PR_TARGET,
  '.github/workflows/pr.yml': PR,
  '.github/workflows/run.yml': RUN,
  '.github/workflows/deploy.yml': DEPLOY,
  'apps/pay/src/checkout.ts': "import Stripe from 'stripe';\nexport const pay = new Stripe('x');\n",
  'apps/docs/src/index.ts': 'export const docs = true;\n',
  '.env.example': 'NETLIFY_AUTH_TOKEN=\nLOCAL_ONLY_KEY=\n',
});

/** The inventory a sync of the corpus would hold (pnpm, one lockfile at the root). */
export const GRAPH_CORPUS_INVENTORY: readonly InventoryRow[] = [
  // found (exploited dependency in an app that handles payment): malicious, shipped by apps/pay.
  row('evil-pkg', '1.0.0', 'prod', ['apps/pay']),
  // not found: exploited, but shipped only by apps/docs, which handles neither.
  row('kev-lib', '2.0.0', 'prod', ['apps/docs']),
  // not found: malicious, but a development dependency.
  row('bad-dev', '1.0.0', 'dev', ['apps/pay']),
  row('stripe', '18.0.0', 'prod', ['apps/pay']),
];

function row(name: string, version: string, scope: string, importers: string[]): InventoryRow {
  return {
    ecosystem: 'npm',
    kind: 'dependency',
    package: name,
    version,
    scope,
    source_path: 'pnpm-lock.yaml',
    attrs: { importers },
  };
}

/** Findings a scan and a match of the corpus would have filed, as the graph reads them. */
export const GRAPH_CORPUS_FINDINGS: readonly ChainFinding[] = [
  {
    id: '00000000-0000-4000-8000-0000000000a1',
    source: 'intel',
    rule_id: 'MAL-2026-1',
    status: 'open',
    severity: 'critical',
    title: 'evil-pkg is affected by MAL-2026-1',
    evidence: { ecosystem: 'npm', package: 'evil-pkg', kev: false, aliases: [] },
    location: { ecosystem: 'npm', package: 'evil-pkg' },
  },
  {
    id: '00000000-0000-4000-8000-0000000000a2',
    source: 'intel',
    rule_id: 'GHSA-aaaa-bbbb-cccc',
    status: 'open',
    severity: 'critical',
    title: 'kev-lib is affected by GHSA-aaaa-bbbb-cccc',
    evidence: { ecosystem: 'npm', package: 'kev-lib', kev: true, aliases: ['CVE-2026-0001'] },
    location: { ecosystem: 'npm', package: 'kev-lib' },
  },
  {
    id: '00000000-0000-4000-8000-0000000000a3',
    source: 'intel',
    rule_id: 'MAL-2026-2',
    status: 'open',
    severity: 'low',
    title: 'bad-dev is affected by MAL-2026-2',
    evidence: { ecosystem: 'npm', package: 'bad-dev', kev: false, aliases: [] },
    location: { ecosystem: 'npm', package: 'bad-dev' },
  },
  // found (tree secret is a workflow secret).
  {
    id: '00000000-0000-4000-8000-0000000000a4',
    source: 'scanner',
    rule_id: 'gitleaks:generic-api-key',
    status: 'open',
    severity: 'high',
    title: 'A generic-api-key secret is in scripts/deploy.env',
    evidence: {
      rule: 'generic-api-key',
      path: 'scripts/deploy.env',
      start_line: 3,
      variable: 'NETLIFY_AUTH_TOKEN',
    },
    location: { path: 'scripts/deploy.env', start_line: 3 },
  },
  // not found: its name is no workflow's secret.
  {
    id: '00000000-0000-4000-8000-0000000000a5',
    source: 'scanner',
    rule_id: 'gitleaks:generic-api-key',
    status: 'open',
    severity: 'high',
    title: 'A generic-api-key secret is in scripts/local.env',
    evidence: {
      rule: 'generic-api-key',
      path: 'scripts/local.env',
      start_line: 1,
      variable: 'LOCAL_ONLY_KEY',
    },
    location: { path: 'scripts/local.env', start_line: 1 },
  },
  // not found: the same name, but a person marked it a false positive.
  {
    id: '00000000-0000-4000-8000-0000000000a6',
    source: 'scanner',
    rule_id: 'gitleaks:generic-api-key',
    status: 'false_positive',
    severity: 'high',
    title: 'A generic-api-key secret is in docs/example.env',
    evidence: {
      rule: 'generic-api-key',
      path: 'docs/example.env',
      start_line: 1,
      variable: 'NETLIFY_AUTH_TOKEN',
    },
    location: { path: 'docs/example.env', start_line: 1 },
  },
  // A check finding on a node: the verify_jwt check on open-hook.
  {
    id: '00000000-0000-4000-8000-0000000000a7',
    source: 'scanner',
    rule_id: 'panoptes:supabase-verify-jwt-off',
    status: 'open',
    severity: 'high',
    title: 'Edge function open-hook has verify_jwt = false and no authentication call',
    evidence: { check: 'supabase-verify-jwt-off', function: 'open-hook' },
    location: { path: 'supabase/config.toml', start_line: 4 },
  },
];
