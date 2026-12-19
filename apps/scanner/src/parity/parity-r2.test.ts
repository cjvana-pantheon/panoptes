import type { CatalogSnapshot } from '@panoptes/core';
import { jobFromRow } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it, vi } from 'vitest';
import type { JobContext } from '../loop.js';
import { analyzeCiemFiles, ciemScan } from './ciem.js';
import { crawlSite } from './crawl.js';
import { classifyDspmFiles, classifyIdentifier, dspmScan } from './dspm.js';
import { hostedDriftCheck } from './hosted-drift.js';
import { verifySecretLiveness } from './liveness.js';
import { probeOneFunction } from './probe.js';

const NOW = new Date('2026-12-19T06:00:00Z');
const PUBLIC_DNS = () => Promise.resolve(['93.184.216.34']);

function urlOf(input: string | URL | Request): string {
  if (typeof input === 'string') return input;
  if (input instanceof URL) return input.toString();
  return input.url;
}

function fakeJob(kind: string, payload: Record<string, unknown> = {}) {
  return jobFromRow({
    id: '00000000-0000-4000-8000-000000000099',
    kind,
    payload,
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 900,
    claimed_by: 'scanner-r2',
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  });
}

function makeCtx(db: Sql): JobContext {
  return {
    db,
    signal: new AbortController().signal,
    heartbeat: () => Promise.resolve(),
  };
}

describe('hosted-drift Round 2 false-positive and parser fixes', () => {
  it('returns not_run on Cloudflare Access 302, Cloudflare 403 challenge, and unexpected status; parses quoted HSTS and CF result.value', () =>
    withRuntimeTestDb(async (app) => {
      await app`
        insert into hosted_baselines (provider, target_key, target_url, expected) values
          ('netlify_headers', 'ops.example.test', 'https://ops.example.test/',
            '{"require_csp":true,"require_hsts":true}'::jsonb),
          ('netlify_headers', 'challenge.example.test', 'https://challenge.example.test/',
            '{"require_csp":true,"require_hsts":true}'::jsonb),
          ('netlify_headers', 'outage.example.test', 'https://outage.example.test/',
            '{"require_csp":true}'::jsonb),
          ('netlify_headers', 'quoted-hsts.example.test', 'https://quoted-hsts.example.test/',
            '{"require_csp":true,"require_hsts":true,"require_hsts_subdomains":true}'::jsonb),
          ('netlify_headers', 'expected-404.example.test', 'https://expected-404.example.test/missing',
            '{"expected_status":404,"require_csp":true}'::jsonb),
          ('cloudflare_access', 'cf-tls-drift', 'https://api.cloudflare.com/client/v4/zones/z1/settings/min_tls_version',
            '{"min_tls_version":"1.2"}'::jsonb)`;

      const fetchMock = vi.fn<typeof fetch>((input) => {
        const url = urlOf(input);
        const parsed = new URL(url);
        if (parsed.origin === 'https://ops.example.test') {
          return Promise.resolve(
            new Response('', {
              status: 302,
              headers: {
                location: 'https://acme.cloudflareaccess.com/cdn-cgi/access/login/ops',
              },
            })
          );
        }
        if (parsed.origin === 'https://challenge.example.test') {
          return Promise.resolve(
            new Response('<html><title>Just a moment...</title></html>', {
              status: 403,
              headers: {
                server: 'cloudflare',
                'cf-mitigated': 'challenge',
                'content-security-policy': "script-src 'self' challenges.cloudflare.com",
              },
            })
          );
        }
        if (parsed.origin === 'https://outage.example.test') {
          return Promise.resolve(new Response('unavailable', { status: 503 }));
        }
        if (parsed.origin === 'https://quoted-hsts.example.test') {
          return Promise.resolve(
            new Response('<html>ok</html>', {
              status: 200,
              headers: {
                'content-security-policy': "default-src 'self'",
                'strict-transport-security': 'max-age="31536000"; includeSubDomains',
              },
            })
          );
        }
        if (parsed.origin === 'https://expected-404.example.test') {
          return Promise.resolve(
            new Response('not found', {
              status: 404,
              headers: { 'content-security-policy': "default-src 'self'" },
            })
          );
        }
        if (parsed.hostname === 'api.cloudflare.com') {
          return Promise.resolve(
            new Response(
              JSON.stringify({ success: true, result: { id: 'min_tls_version', value: '1.0' } }),
              { status: 200 }
            )
          );
        }
        throw new Error(`unexpected fetch to ${url}`);
      });

      const handler = hostedDriftCheck({
        enabled: true,
        allowlist: [
          'ops.example.test',
          'challenge.example.test',
          'outage.example.test',
          'quoted-hsts.example.test',
          'expected-404.example.test',
          'api.cloudflare.com',
        ],
        tokenFor: () => Promise.resolve('cf-readonly-token'),
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });

      const res = await handler(fakeJob('drift.hosted'), makeCtx(app));
      expect(res).toMatchObject({
        baselines_checked: 6,
        passed: 2,
        drifted: 1,
        not_run: 3,
        findings_created: 1,
      });

      const openRules = (
        await app<{ rule_id: string }[]>`
          select rule_id from findings where source = 'posture' and status = 'open'`
      ).map((r) => r.rule_id);
      // ONLY Cloudflare TLS drift fired; ZERO false positives on 302 Access / 403 challenge / 503 / quoted HSTS!
      expect(openRules).toEqual(['hosted_drift:cloudflare_access']);

      const checks = await app<
        { target_key: string; status: string; observed: Record<string, unknown> }[]
      >`
        select target_key, status, observed from hosted_drift_checks order by target_key`;
      const byTarget = new Map(checks.map((c) => [c.target_key, c]));
      expect(byTarget.get('ops.example.test')?.status).toBe('not_run');
      expect(byTarget.get('ops.example.test')?.observed.reason).toBe('access_gate');
      expect(byTarget.get('challenge.example.test')?.status).toBe('not_run');
      expect(byTarget.get('challenge.example.test')?.observed.reason).toBe('challenge');
      expect(byTarget.get('outage.example.test')?.status).toBe('not_run');
      expect(byTarget.get('outage.example.test')?.observed.reason).toBe('unexpected_status');
      expect(byTarget.get('quoted-hsts.example.test')?.status).toBe('passed');
      expect(byTarget.get('expected-404.example.test')?.status).toBe('passed');
      expect(byTarget.get('cf-tls-drift')?.observed.min_tls_version).toBe('1.0');
    }));
});

describe('CIEM Round 2 SQL accuracy, live catalog cross-check, and partial-scan safety', () => {
  it('excludes service_role and AS RESTRICTIVE policies, tracks REVOKE/DROP POLICY/overloads, deduplicates grants, and ignores SQL string traps', () => {
    const analysis = analyzeCiemFiles([
      {
        path: 'supabase/migrations/001_init.sql',
        text: `
          create table public.items (id uuid primary key, note text default '/* not a comment');
          create table public.secret_tbl (id uuid primary key, hint text default 'ALTER TABLE public.secret_tbl ENABLE ROW LEVEL SECURITY');
          alter table public.items enable row level security;
          create policy "service_all" on public.items for all to service_role using (true) with check (true);
          create policy "restrictive_gate" on public.items as restrictive for all to authenticated using (true);
          create policy "temp_open" on public.items for all to anon using (true);
          grant execute on function get_public_app_config() to anon;
          grant execute on function public.get_public_app_config() to anon;
          grant all on table public.items to anon;
          create function public.overloaded(p_id uuid) returns void language plpgsql security definer as $$ begin end; $$;
          create function public.overloaded(p_name text) returns void language plpgsql security invoker as $$ begin end; $$;
        `,
      },
      {
        path: 'supabase/migrations/002_harden.sql',
        text: `
          drop policy "temp_open" on public.items;
          revoke all on table public.items from anon;
          grant execute on function public.get_public_app_config() to anon;
        `,
      },
    ]);

    // service_role, restrictive, and dropped policies must produce ZERO permissive_rls_policy findings!
    expect(analysis.findingsByRule.get('permissive_rls_policy')).toBeUndefined();
    // secret_tbl string literal must NOT suppress table_missing_rls!
    expect(
      (analysis.findingsByRule.get('table_missing_rls') ?? []).map((e) => e.resource_name)
    ).toEqual(['public.secret_tbl']);
    // Revoked grant on items is gone; repeated get_public_app_config grant normalized & deduplicated to 1 entry!
    const grants = analysis.findingsByRule.get('overly_permissive_grant') ?? [];
    expect(grants.map((g) => `${g.principal}:${g.resource_name}`)).toEqual([
      'anon:public.get_public_app_config',
    ]);
    // SECURITY INVOKER overload (text) must NOT erase SECURITY DEFINER overload (uuid)!
    const definers = analysis.findingsByRule.get('definer_missing_search_path') ?? [];
    expect(definers.map((d) => d.resource_name)).toEqual(['public.overloaded(uuid)']);
  });

  it('cross-checks against live activity_sources.catalog and never closes findings on truncated runs', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into repos (name, url, branches) values ('example.com', '/srv/git/ev.git', ${['staging']})`;
      const catalog: CatalogSnapshot = {
        taken_at: NOW.toISOString(),
        as_role: 'security_monitor_read',
        server_version: '17.0',
        schemas: [
          { name: 'public', usage: { anon: true, authenticated: true, service_role: true } },
        ],
        relations: [
          {
            schema: 'public',
            name: 'fixed_live_tbl',
            kind: 'r',
            rls: true,
            rls_forced: false,
            options: '',
            select: { anon: false, authenticated: true, service_role: true },
            write: { anon: false, authenticated: true, service_role: true },
          },
          {
            schema: 'public',
            name: 'still_open_tbl',
            kind: 'r',
            rls: false,
            rls_forced: false,
            options: '',
            select: { anon: true, authenticated: true, service_role: true },
            write: { anon: true, authenticated: true, service_role: true },
          },
        ],
        policies: [],
        functions: [],
      };
      await app`
        insert into activity_sources (source, configured, catalog_repo, catalog_branch, catalog_outcome, catalog_taken_at, catalog)
        values ('monitor-staging', true, 'example.com', 'staging', 'read', ${NOW}, ${app.json(catalog)}::jsonb)`;

      const files = [
        {
          path: 'supabase/migrations/001.sql',
          text: `
            create table public.fixed_live_tbl (id uuid);
            create table public.still_open_tbl (id uuid);
            grant all on table public.fixed_live_tbl to anon;
          `,
        },
      ];
      let truncated = false;
      const handler = ciemScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () =>
          Promise.resolve({
            commit: '1'.repeat(40),
            files: truncated ? [] : files,
            truncated,
          }),
        now: () => NOW,
      });

      const r1 = await handler(
        fakeJob('ciem.scan', { repo: 'example.com', branch: 'staging' }),
        makeCtx(app)
      );
      expect(r1).toMatchObject({ findings_created: 1, complete: 1 });
      const entries = await app<{ resource_name: string }[]>`
        select resource_name from ciem_access_entries where overly_permissive`;
      // fixed_live_tbl RLS & grant were superseded in live catalog -> only still_open_tbl flagged!
      expect(entries.map((e) => e.resource_name)).toEqual(['public.still_open_tbl']);

      // Truncated rescan with 0 files must NOT close the open finding or wipe entries!
      truncated = true;
      const r2 = await handler(
        fakeJob('ciem.scan', { repo: 'example.com', branch: 'staging' }),
        makeCtx(app)
      );
      expect(r2).toMatchObject({ findings_closed: 0, complete: 0 });
      expect(
        await app`select id from findings where rule_id = 'ciem:table_missing_rls' and status = 'open'`
      ).toHaveLength(1);
      expect(await app`select id from ciem_access_entries`).not.toHaveLength(0);
    }));
});

describe('DSPM Round 2 false-positive suppression, SQL tracking, live catalog, and partial-scan safety', () => {
  it("excludes non-credential tokens, hashed passwords, and quota config limits; handles DEFAULT ')' and REVOKE/GRANT/DO $$ accurately", () => {
    // Non-credential tokens & pricing config classification
    for (const [col, table] of [
      ['lease_token', 'public.worker_leases'],
      ['claim_token', 'public.scan_jobs'],
      ['audit_claim_token', 'public.deep_audit_runs'],
      ['qbo_sync_token', 'public.qbo_invoices'],
      ['sync_token', 'public.sync_cursors'],
      ['feedback_attachment_quota_key', 'public.feedback_items'],
      ['share_token', 'public.rundown_shares'],
      ['token', 'public.prodtools_flowsheet_shares'],
      ['max_monthly_cost_cents', 'public.usage_quota_config'],
    ] as const) {
      expect(classifyIdentifier(col, 'text', table).data_class, `${table}.${col}`).toBe('internal');
    }

    const analysis = classifyDspmFiles([
      {
        path: 'supabase/migrations/001.sql',
        text: `
          create table public.prodtools_flowsheet_shares (
            id uuid primary key,
            token text,
            password_hash text,
            note text default ')'
          );
          alter table public.prodtools_flowsheet_shares enable row level security;
          create policy "anon_share" on public.prodtools_flowsheet_shares for select to anon using (true);

          create table public.usage_quota_config (
            id uuid primary key,
            max_monthly_cost_cents integer
          );

          create table public.regranted_secrets (
            id uuid primary key,
            marker text default ')',
            api_key text
          );
          revoke all on table public.regranted_secrets from anon;
        `,
      },
      {
        path: 'supabase/migrations/002.sql',
        text: `
          drop policy "anon_share" on public.prodtools_flowsheet_shares;
          do $$
          begin
            execute format('revoke select on table public.%I from anon', 'prodtools_flowsheet_shares');
          end $$;
          grant select on table public.regranted_secrets to anon;
        `,
      },
    ]);

    // prodtools_flowsheet_shares (hashed + revoked + dropped policy) and usage_quota_config must NOT trigger!
    // regranted_secrets (DEFAULT ')' did not hide api_key; later GRANT cleared earlier REVOKE) MUST trigger!
    const exposedCreds = (analysis.violations.get('exposed_credentials') ?? []).map(
      (i) => i.resource_key
    );
    expect(exposedCreds).toEqual(['public.regranted_secrets.api_key']);
    expect(analysis.violations.get('exposed_financial')).toBeUndefined();
  });

  it('cross-checks live activity_sources.catalog RLS and never wipes/closes on empty or truncated scans', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into repos (name, url, branches) values ('example.com', '/srv/git/ev.git', ${['staging']})`;
      const catalog: CatalogSnapshot = {
        taken_at: NOW.toISOString(),
        as_role: 'security_monitor_read',
        server_version: '17.0',
        schemas: [
          { name: 'public', usage: { anon: true, authenticated: true, service_role: true } },
        ],
        relations: [
          {
            schema: 'public',
            name: 'protected_live',
            kind: 'r',
            rls: true,
            rls_forced: false,
            options: '',
            select: { anon: false, authenticated: true, service_role: true },
            write: { anon: false, authenticated: true, service_role: true },
          },
          {
            schema: 'public',
            name: 'exposed_live',
            kind: 'r',
            rls: false,
            rls_forced: false,
            options: '',
            select: { anon: true, authenticated: true, service_role: true },
            write: { anon: false, authenticated: true, service_role: true },
          },
        ],
        policies: [],
        functions: [],
      };
      await app`
        insert into activity_sources (source, configured, catalog_repo, catalog_branch, catalog_outcome, catalog_taken_at, catalog)
        values ('monitor-staging', true, 'example.com', 'staging', 'read', ${NOW}, ${app.json(catalog)}::jsonb)`;

      const sqlFiles = [
        {
          path: 'supabase/migrations/001.sql',
          text: `
            create table public.protected_live (id uuid, email text);
            create table public.exposed_live (id uuid, email text);
          `,
        },
      ];
      let mode: 'full' | 'empty' = 'full';
      const handler = dspmScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () =>
          Promise.resolve({
            commit: '2'.repeat(40),
            files: mode === 'full' ? sqlFiles : [],
          }),
        now: () => NOW,
      });

      const r1 = await handler(
        fakeJob('dspm.scan', { repo: 'example.com', branch: 'staging' }),
        makeCtx(app)
      );
      expect(r1).toMatchObject({ findings_created: 1, complete: 1 });
      const rows = await app<{ resource_key: string; exposure: string }[]>`
        select resource_key, exposure from data_classifications order by resource_key`;
      expect(rows).toEqual([
        { resource_key: 'example.com:public.exposed_live.email', exposure: 'public' },
        { resource_key: 'example.com:public.protected_live.email', exposure: 'authenticated' },
      ]);

      // 0-SQL-file scan must NOT delete data_classifications or close open dspm:exposed_pii!
      mode = 'empty';
      const r2 = await handler(
        fakeJob('dspm.scan', { repo: 'example.com', branch: 'staging' }),
        makeCtx(app)
      );
      expect(r2).toMatchObject({ findings_closed: 0 });
      expect(await app`select id from data_classifications`).toHaveLength(2);
      expect(
        await app`select id from findings where rule_id = 'dspm:exposed_pii' and status = 'open'`
      ).toHaveLength(1);
    }));
});

describe('probe, crawl, and liveness Round 2 fixes', () => {
  it('probe detects reflected untrusted Origin with Allow-Credentials: true', async () => {
    const fetchMock = vi.fn<typeof fetch>((_input, init) => {
      if (init?.method === 'OPTIONS') {
        const origin = new Headers(init.headers).get('origin') ?? '';
        return Promise.resolve(
          new Response(null, {
            status: 204,
            headers: {
              'access-control-allow-origin': origin,
              'access-control-allow-credentials': 'true',
            },
          })
        );
      }
      return Promise.resolve(new Response('{"error":"unauthorized"}', { status: 401 }));
    });
    const outcome = await probeOneFunction(
      { name: 'reflected-cors', url: 'https://fn.example.test/reflected-cors' },
      {
        allowlist: ['fn.example.test'],
        signal: new AbortController().signal,
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      }
    );
    expect(outcome.violations.map((v) => v.rule)).toEqual(['permissive_cors_credentials']);
  });

  it('crawl aggregates multiple baselines on the same host without closing earlier findings', () =>
    withRuntimeTestDb(async (app) => {
      await app`
        insert into hosted_baselines (provider, target_key, target_url, expected) values
          ('netlify_headers', 'ops-root', 'https://ops.example.test/', '{}'::jsonb),
          ('netlify_headers', 'ops-ok', 'https://ops.example.test/ok', '{}'::jsonb)`;

      const fetchMock = vi.fn<typeof fetch>((input) => {
        const url = urlOf(input);
        if (url === 'https://ops.example.test/') {
          return Promise.resolve(
            new Response('<html>missing csp</html>', {
              status: 200,
              headers: {
                'content-type': 'text/html',
                'strict-transport-security': 'max-age=31536000',
                'x-content-type-options': 'nosniff',
                'x-frame-options': 'DENY',
              },
            })
          );
        }
        return Promise.resolve(
          new Response('<html>with csp</html>', {
            status: 200,
            headers: {
              'content-type': 'text/html',
              'content-security-policy': "default-src 'self'",
              'strict-transport-security': 'max-age=31536000',
              'x-content-type-options': 'nosniff',
              'x-frame-options': 'DENY',
            },
          })
        );
      });

      const handler = crawlSite({
        enabled: true,
        allowlist: ['ops.example.test'],
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });
      const res = await handler(fakeJob('crawl.site', { max_depth: 0 }), makeCtx(app));
      expect(res).toMatchObject({ sites_crawled: 2, findings_created: 1, findings_closed: 0 });
      const open = await app<{ rule_id: string }[]>`
        select rule_id from findings where source = 'posture' and status = 'open'`;
      expect(open.map((r) => r.rule_id)).toEqual(['crawl:missing_csp']);
    }));

  it('liveness checks Cloudflare JSON result.status instead of treating HTTP 200 disabled/expired tokens as active', async () => {
    const secret = 'cf-fixture-token-value-123456';
    const disabled = await verifySecretLiveness({
      enabled: true,
      provider: 'cloudflare',
      secret,
      allowlist: ['api.cloudflare.com'],
      signal: new AbortController().signal,
      fetch: () =>
        Promise.resolve(
          new Response(JSON.stringify({ success: true, result: { status: 'disabled' } }), {
            status: 200,
          })
        ),
      resolve: PUBLIC_DNS,
    });
    expect(disabled.status).toBe('revoked');

    const active = await verifySecretLiveness({
      enabled: true,
      provider: 'cloudflare',
      secret,
      allowlist: ['api.cloudflare.com'],
      signal: new AbortController().signal,
      fetch: () =>
        Promise.resolve(
          new Response(JSON.stringify({ success: true, result: { status: 'active' } }), {
            status: 200,
          })
        ),
      resolve: PUBLIC_DNS,
    });
    expect(active.status).toBe('active');
  });
});
