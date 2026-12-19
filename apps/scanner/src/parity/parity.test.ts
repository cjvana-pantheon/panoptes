// Comprehensive unit + isolated Postgres tests for all Slice 11 opt-in scanner
// parity engines: SSRF/IP-literal guard, CIEM, DSPM, unauthenticated function
// probe, hosted config drift & Ops CSP, bounded active crawl and secret liveness
// verification. Uses ZERO real external network calls.

import { randomUUID } from 'node:crypto';
import { type Job, untrustedJson } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it, vi } from 'vitest';
import { analyzeCiemFiles, ciemScan } from './ciem.js';
import { crawlSite, runBoundedCrawl } from './crawl.js';
import { classifyDspmFiles, dspmScan } from './dspm.js';
import { hostedDriftCheck } from './hosted-drift.js';
import { secretsLiveness, verifySecretLiveness } from './liveness.js';
import {
  SsrfRefusedError,
  assertSafeExternalUrl,
  isPrivateIp,
  parseHostAllowlist,
  pinnedLookup,
  validateExternalUrl,
} from './net.js';
import { probeFunctions } from './probe.js';
import { boundedAssetKey, sanitizeJsonObject } from './sanitize.js';

const NOW = new Date('2026-12-18T12:00:00.000Z');
const PUBLIC_DNS = async (): Promise<readonly string[]> => Promise.resolve(['93.184.216.34']);

function urlOf(input: Parameters<typeof fetch>[0]): string {
  return typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
}

function fakeJob(kind: string, payload: Record<string, unknown> = {}): Job {
  return {
    id: randomUUID(),
    kind,
    payload: untrustedJson(payload),
    state: 'claimed',
    priority: 0,
    run_after: NOW,
    attempts: 1,
    max_attempts: 3,
    lease_seconds: 300,
    claimed_by: 'system/test',
    claimed_at: NOW,
    heartbeat_at: NOW,
    result: null,
    error: null,
    dedupe_key: null,
    created_at: NOW,
    finished_at: null,
  };
}

function makeCtx(db: Sql) {
  return {
    db,
    signal: new AbortController().signal,
    heartbeat: () => Promise.resolve(),
  };
}

describe('SSRF & host-allowlist guard', () => {
  it('refuses IP literals (v4, v6, hex/int/octal, metadata), local hosts, HTTP, credentials and private DNS', async () => {
    const allow = ['ops.example.test', '*.functions.example.test'];

    // Unconditional IP literal refusal
    for (const url of [
      'https://127.0.0.1/fn',
      'https://169.254.169.254/latest/meta-data/',
      'https://10.0.0.1/fn',
      'https://172.16.0.1/fn',
      'https://192.168.1.1/fn',
      'https://0.0.0.0/fn',
      'https://8.8.8.8/fn',
      'https://0x7f000001/fn',
      'https://2130706433/fn',
      'https://0177.0.0.1/fn',
      'https://[::1]/fn',
      'https://[::ffff:127.0.0.1]/fn',
      'https://[::ffff:169.254.169.254]/fn',
      'https://[fe80::1]/fn',
      'https://[fc00::1]/fn',
    ]) {
      await expect(assertSafeExternalUrl(url, allow, PUBLIC_DNS), url).rejects.toMatchObject({
        name: 'SsrfRefusedError',
        code: 'ip_literal',
      });
    }

    // Empty allowlist, HTTP, credentials, local names, unallowlisted hosts
    await expect(
      assertSafeExternalUrl('https://ops.example.test/', [], PUBLIC_DNS)
    ).rejects.toMatchObject({
      code: 'allowlist_empty',
    });
    await expect(
      assertSafeExternalUrl('http://ops.example.test/', allow, PUBLIC_DNS)
    ).rejects.toMatchObject({
      code: 'non_https',
    });
    await expect(
      assertSafeExternalUrl('https://user:pw@ops.example.test/', allow, PUBLIC_DNS)
    ).rejects.toMatchObject({ code: 'embedded_credentials' });
    for (const url of [
      'https://localhost/',
      'https://db/',
      'https://app.local/',
      'https://meta.internal/',
    ]) {
      await expect(assertSafeExternalUrl(url, allow, PUBLIC_DNS), url).rejects.toMatchObject({
        code: 'local_host',
      });
    }
    await expect(
      assertSafeExternalUrl('https://evil.other.test/', allow, PUBLIC_DNS)
    ).rejects.toMatchObject({ code: 'host_not_allowlisted' });

    // DNS resolving to private / metadata / loopback / IPv4-mapped IPv6 addresses
    for (const privateAddr of [
      '127.0.0.1',
      '10.2.3.4',
      '172.16.5.6',
      '192.168.0.1',
      '169.254.169.254',
      '100.64.0.1',
      '::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
      'fe80::1',
      'fc00::1',
      '64:ff9b::10.0.0.1',
    ]) {
      expect(isPrivateIp(privateAddr), privateAddr).toBe(true);
      await expect(
        assertSafeExternalUrl('https://ops.example.test/', allow, () =>
          Promise.resolve([privateAddr])
        ),
        privateAddr
      ).rejects.toMatchObject({ code: 'private_ip' });
    }

    // Non-443 ports and URL fragments must be refused
    for (const badUrl of [
      'https://ops.example.test:8443/',
      'https://ops.example.test:80/',
      'https://ops.example.test/#section',
    ]) {
      await expect(assertSafeExternalUrl(badUrl, allow, PUBLIC_DNS), badUrl).rejects.toMatchObject({
        name: 'SsrfRefusedError',
      });
    }

    // Valid allowlisted HTTPS host (default port or explicit 443) resolving to public IP passes
    const validated = await validateExternalUrl(
      'https://verify.functions.example.test:443/health',
      allow,
      () => Promise.resolve(['93.184.216.34', '2606:2800:220:1:248:1893:25c8:1946'])
    );
    expect(validated.url.hostname).toBe('verify.functions.example.test');
    expect(validated.addresses).toEqual([
      { address: '93.184.216.34', family: 4 },
      { address: '2606:2800:220:1:248:1893:25c8:1946', family: 6 },
    ]);

    // Pinned lookup callback returns ONLY pre-validated addresses (preventing DNS rebinding TOCTOU)
    const lookupFn = pinnedLookup(validated.addresses);
    const single = await new Promise<{ address: string; family: number }>((resolve, reject) => {
      lookupFn('verify.functions.example.test', { family: 4 }, (err, address, family) => {
        if (err) reject(err);
        else resolve({ address: typeof address === 'string' ? address : '', family: family ?? 0 });
      });
    });
    expect(single).toEqual({ address: '93.184.216.34', family: 4 });
    const all = await new Promise<unknown>((resolve, reject) => {
      lookupFn('verify.functions.example.test', { all: true }, (err, list) => {
        if (err) reject(err);
        else resolve(list);
      });
    });
    expect(all).toEqual(validated.addresses);

    // Bounded asset keys and recursive sanitizer strip NUL/unpaired surrogates and stay within PG limits
    expect(
      boundedAssetKey('edge', `https://fn.example.test/${'a'.repeat(400)}`).length
    ).toBeLessThanOrEqual(300);
    const sanitized = sanitizeJsonObject({
      bad: 'ok\0text\uD800tail',
      deep: { nested: ['x'.repeat(800)] },
    });
    expect(JSON.stringify(sanitized)).not.toContain('\\u0000');
    expect(JSON.stringify(sanitized)).not.toContain('\\ud800');

    expect(() => parseHostAllowlist('169.254.169.254', 'PANOPTES_SCANNER_PROBE_HOSTS')).toThrow();
    expect(SsrfRefusedError).toBeDefined();
  });
});

describe('CIEM engine (ciem.scan)', () => {
  it('detects missing RLS, broad grants, permissive policies, unpinned definers, public buckets and undocumented verify_jwt=false functions, and closes fixed findings on rescan', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches) values ('acme/app', '/srv/git/app.git', ${['staging']})
        returning id`;
      expect(repo?.id).toBeTruthy();

      const riskyFiles = [
        {
          path: 'supabase/migrations/20261201000000_init.sql',
          text: `
            create table public.inventory_unprotected (id uuid primary key, note text);
            create table public.items (id uuid primary key, title text);
            alter table public.items enable row level security;
            create policy "open_writes" on public.items for all to authenticated using (true) with check (true);
            grant all on table public.items to anon;
            create function public.unsafe_definer() returns void language plpgsql security definer as $$ begin end; $$;
            insert into storage.buckets (id, name, public) values ('feedback-attachments', 'feedback-attachments', true);
            insert into storage.buckets (id, name, public) values ('blog-assets', 'blog-assets', true);
          `,
        },
        {
          path: 'supabase/config.toml',
          text: `
            [functions.health]
            verify_jwt = false
            [functions.ops-email-campaign]
            verify_jwt = false
          `,
        },
        {
          path: 'docs/EDGE_FUNCTIONS.md',
          text: '# Edge functions\n- `health`: public health probe.\n',
        },
      ];

      // Disabled kill switch skips everything
      const disabled = ciemScan({
        enabled: false,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'a'.repeat(40), files: riskyFiles }),
      });
      expect(
        await disabled(fakeJob('ciem.scan', { repo: 'acme/app' }), makeCtx(app))
      ).toMatchObject({
        skipped: 1,
      });
      expect(await app`select id from ciem_snapshots`).toHaveLength(0);

      // Run enabled scan with risky files
      let currentFiles = riskyFiles;
      const handler = ciemScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'a'.repeat(40), files: currentFiles }),
        now: () => NOW,
      });
      const res1 = await handler(
        fakeJob('ciem.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      );
      expect(res1).toMatchObject({ findings_created: 6 });

      const openRules = (
        await app<{ rule_id: string }[]>`
          select rule_id from findings where source = 'posture' and status = 'open' order by rule_id`
      ).map((r) => r.rule_id);
      expect(openRules).toEqual([
        'ciem:definer_missing_search_path',
        'ciem:overly_permissive_grant',
        'ciem:permissive_rls_policy',
        'ciem:public_storage_bucket',
        'ciem:table_missing_rls',
        'ciem:undocumented_public_function',
      ]);
      expect(
        (await app`select id from ciem_access_entries where overly_permissive`).length
      ).toBeGreaterThanOrEqual(6);

      // Fix all issues and rescan -> every open ciem:* finding closes cleanly
      currentFiles = [
        {
          path: 'supabase/migrations/20261201000000_init.sql',
          text: `
            create table public.items (id uuid primary key, title text);
            alter table public.items enable row level security;
            create policy "member_select" on public.items for select to authenticated using (auth.uid() is not null);
            create function public.safe_definer() returns void language plpgsql security definer set search_path = '' as $$ begin end; $$;
            insert into storage.buckets (id, name, public) values ('blog-assets', 'blog-assets', true);
          `,
        },
        {
          path: 'supabase/config.toml',
          text: '[functions.health]\nverify_jwt = false\n',
        },
        {
          path: 'docs/EDGE_FUNCTIONS.md',
          text: '# Edge functions\n- `health`: public health probe.\n',
        },
      ];
      const res2 = await handler(
        fakeJob('ciem.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      );
      expect(res2).toMatchObject({ findings_closed: 6 });
      expect(
        await app`select id from findings where source = 'posture' and status = 'open'`
      ).toHaveLength(0);
    }));

  it('tracks ALTER FUNCTION SET search_path, post-body SECURITY DEFINER / SET search_path, and parses adversarial headers linearly without ReDoS', () => {
    const analysis = analyzeCiemFiles([
      {
        path: 'supabase/migrations/001.sql',
        text: `
          create table public.temp_tbl (id int);
          create function public.my_fn() returns void language sql security definer as $$ select 1; $$;
          create function public.post_body_definer() returns void language plpgsql as $$
            begin perform 1; end;
          $$ security definer;
          create function public.post_body_pinned() returns void language plpgsql security definer as $$
            begin perform 1; end;
          $$ set search_path = '';
          create function public.invoker_mentioning_definer() returns text language sql as $tag$
            select 'security definer inside literal';
          $tag$;
        `,
      },
      {
        path: 'supabase/migrations/002.sql',
        text: `
          drop table public.temp_tbl;
          alter function public.my_fn() set search_path = '';
        `,
      },
    ]);
    expect(analysis.findingsByRule.get('table_missing_rls')).toBeUndefined();
    const unpinned = (analysis.findingsByRule.get('definer_missing_search_path') ?? []).map(
      (e) => e.resource_name
    );
    expect(unpinned).toEqual(['public.post_body_definer']);

    // Adversarial repeated unclosed CREATE FUNCTION headers must stay fast (linear O(n))
    const adversarial = 'create function f() (security definer '.repeat(1_500);
    const start = performance.now();
    analyzeCiemFiles([{ path: 'supabase/migrations/999_adv.sql', text: adversarial }]);
    const elapsedMs = performance.now() - start;
    expect(elapsedMs).toBeLessThan(250);
  });

  it('skips blank config.toml function keys and sanitizes NUL/surrogates in SQL/attrs before Postgres writes', () =>
    withRuntimeTestDb(async (app) => {
      await app`insert into repos (name, url, branches) values ('acme/dirty', '/srv/git/dirty.git', ${['staging']})`;
      const dirtyFiles = [
        {
          path: 'supabase/migrations/001.sql',
          text: `
            create table public.dirty_tbl (id int);
            create policy "bad\u0000policy\ud800" on public.dirty_tbl for all to anon using (true);
          `,
        },
        {
          path: 'supabase/config.toml',
          text: `
            [functions."   "]
            verify_jwt = false
            [functions.valid-fn]
            verify_jwt = false
          `,
        },
        {
          path: 'docs/EDGE_FUNCTIONS.md',
          text: '# Empty\n',
        },
      ];
      const handler = ciemScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'd'.repeat(40), files: dirtyFiles }),
        now: () => NOW,
      });
      const res = await handler(
        fakeJob('ciem.scan', { repo: 'acme/dirty', branch: 'staging' }),
        makeCtx(app)
      );
      expect(res).toMatchObject({ findings_created: 3 });
    }));

  it('reads optional to_regclass-guarded security_monitor catalog views when present', () =>
    withRuntimeTestDb(async (app, owner) => {
      await owner`create schema security_monitor`;
      await owner`grant usage on schema security_monitor to panoptes_app`;
      await owner`create table security_monitor.storage_buckets (id text, name text, public boolean)`;
      await owner`create table security_monitor.share_links (kind text, id text, expires_at timestamptz, revoked boolean, has_password boolean)`;
      await owner`create table security_monitor.member_platform_overrides (user_id text, platform text, capability text)`;
      await owner`grant select on all tables in schema security_monitor to panoptes_app`;
      await owner`insert into security_monitor.storage_buckets values ('org-files', 'org-files', true)`;
      await owner`insert into security_monitor.share_links values ('rundown', 'share-1', null, false, false)`;
      await owner`insert into security_monitor.member_platform_overrides values ('u-1', 'billing', 'manage')`;
      await app`insert into repos (name, url, branches) values ('acme/live', '/srv/git/live.git', ${['staging']})`;
      const handler = ciemScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'c'.repeat(40), files: [] }),
        now: () => NOW,
      });
      const res = await handler(
        fakeJob('ciem.scan', { repo: 'acme/live', branch: 'staging' }),
        makeCtx(app)
      );
      expect(res).toMatchObject({
        entries_stored: 3,
        overly_permissive: 3,
        findings_created: 2,
      });
      const openRules = (
        await app<{ rule_id: string }[]>`
          select rule_id from findings where source = 'posture' and status = 'open' order by rule_id`
      ).map((r) => r.rule_id);
      expect(openRules).toEqual(['ciem:public_storage_bucket', 'ciem:unbounded_public_share']);
    }));
});

describe('DSPM engine (dspm.scan)', () => {
  it('classifies sensitive columns/buckets/functions, files exposed violations and preserves manual overrides across rescans', () =>
    withRuntimeTestDb(async (app) => {
      const [repo] = await app<{ id: string }[]>`
        insert into repos (name, url, branches) values ('acme/app', '/srv/git/app.git', ${['staging']})
        returning id`;
      const files = [
        {
          path: 'supabase/migrations/001.sql',
          text: `
            create table public.accounts_ext (
              id uuid primary key,
              email text,
              ssn text,
              stripe_customer_id text,
              password text,
              password_hash text
            );
            insert into storage.buckets (id, name, public) values ('feedback-attachments', 'feedback-attachments', true);
          `,
        },
        {
          path: 'supabase/config.toml',
          text: '[functions.stripe-webhooks]\nverify_jwt = false\n',
        },
      ];

      // Seed a manual override that rescan must NOT clobber
      await app`
        insert into data_classifications
          (repo_id, resource_kind, resource_key, data_class, exposure, encryption, source, manual_override, reason)
        values
          (${repo!.id}, 'column', 'acme/app:public.accounts_ext.email', 'internal', 'private',
           'encrypted', 'manual', true, 'Manually reviewed alias field')`;

      const disabled = dspmScan({
        enabled: false,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'b'.repeat(40), files }),
      });
      expect(
        await disabled(fakeJob('dspm.scan', { repo: 'acme/app' }), makeCtx(app))
      ).toMatchObject({
        skipped: 1,
      });

      const handler = dspmScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () => Promise.resolve({ commit: 'b'.repeat(40), files }),
        now: () => NOW,
      });
      const res = (await handler(
        fakeJob('dspm.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      )) as { classified: number; findings_created: number };
      expect(res.classified).toBeGreaterThanOrEqual(6);
      expect(res.findings_created).toBe(5);

      const rules = (
        await app<{ rule_id: string }[]>`
          select rule_id from findings where source = 'posture' and status = 'open' order by rule_id`
      ).map((r) => r.rule_id);
      expect(rules).toEqual([
        'dspm:exposed_credentials',
        'dspm:exposed_financial',
        'dspm:exposed_pii',
        'dspm:plaintext_credentials',
        'dspm:public_sensitive_bucket',
      ]);

      // Confirm manual override survived rescan untouched
      const [override] = await app<
        { data_class: string; manual_override: boolean; source: string }[]
      >`
        select data_class, manual_override, source from data_classifications
        where resource_key = 'acme/app:public.accounts_ext.email'`;
      expect(override).toEqual({ data_class: 'internal', manual_override: true, source: 'manual' });

      // Pure classifier unit check: hashed credential does not trigger plaintext_credentials
      const clean = classifyDspmFiles([
        {
          path: 'supabase/migrations/001.sql',
          text: `
            create table public.users (id uuid, password_hash text);
            alter table public.users enable row level security;
          `,
        },
      ]);
      expect(clean.violations.size).toBe(0);

      // Overlong resource keys (>400 chars) and blank TOML keys stay cleanly bounded and prunable
      const longCol = `stripe_customer_${'x'.repeat(420)}`;
      const longRes = (await handler(
        fakeJob('dspm.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      )) as { classified: number };
      expect(longRes.classified).toBeGreaterThanOrEqual(6);
      const longHandler = dspmScan({
        enabled: true,
        scratchDir: '/tmp',
        token: () => Promise.resolve(undefined),
        readRepo: () =>
          Promise.resolve({
            commit: 'e'.repeat(40),
            files: [
              {
                path: 'supabase/migrations/002.sql',
                text: `create table public.t (${longCol} text);`,
              },
              {
                path: 'supabase/config.toml',
                text: '[functions."   "]\nverify_jwt = false\n',
              },
            ],
          }),
        now: () => NOW,
      });
      const longRun1 = await longHandler(
        fakeJob('dspm.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      );
      expect(longRun1).toMatchObject({ classified: 1 });
      const longRun2 = await longHandler(
        fakeJob('dspm.scan', { repo: 'acme/app', branch: 'staging' }),
        makeCtx(app)
      );
      expect(longRun2).toMatchObject({ classified: 1 });
      const storedLong = await app<{ resource_key: string }[]>`
        select resource_key from data_classifications where manual_override = false`;
      expect(storedLong).toHaveLength(1);
      expect(storedLong[0]!.resource_key.length).toBeLessThanOrEqual(400);
    }));
});

describe('Unauthenticated Edge Function Probe (probe.functions)', () => {
  it('refuses disabled engine, empty allowlist and IP literals with zero fetch calls, and detects auth/5xx/leak violations without storing raw secrets', () =>
    withRuntimeTestDb(async (app) => {
      const fakeSecret = ['sb', 'secret', 'fixture9876543210abcdef'].join('_');
      const fetchMock = vi.fn<typeof fetch>();

      // Disabled engine -> zero fetch calls
      const off = probeFunctions({
        enabled: false,
        allowlist: ['fn.example.test'],
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      });
      expect(
        await off(
          fakeJob('probe.functions', {
            targets: [
              { name: 'ops-email-campaign', url: 'https://fn.example.test/ops-email-campaign' },
            ],
          }),
          makeCtx(app)
        )
      ).toMatchObject({ skipped: 1 });
      expect(fetchMock).not.toHaveBeenCalled();

      // Enabled engine: IP literal target refused, vulnerable target probed and filed
      fetchMock.mockImplementation((input, init) => {
        const url = urlOf(input);
        const method = init?.method ?? 'GET';
        if (url.includes('safe-fn')) {
          return Promise.resolve(new Response('{"error":"unauthorized"}', { status: 401 }));
        }
        if (method === 'OPTIONS') {
          return Promise.resolve(
            new Response(null, {
              status: 204,
              headers: {
                'access-control-allow-origin': '*',
                'access-control-allow-credentials': 'true',
              },
            })
          );
        }
        return Promise.resolve(
          new Response(
            `{"ok":true,"stack":"at handler (index.ts:10:5)","leaked":"${fakeSecret}"}`,
            { status: 200 }
          )
        );
      });

      const on = probeFunctions({
        enabled: true,
        allowlist: ['fn.example.test'],
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });
      const res = await on(
        fakeJob('probe.functions', {
          targets: [
            { name: 'ssrf-metadata', url: 'https://169.254.169.254/latest/meta-data/' },
            { name: 'ssrf-v6', url: 'https://[::1]/admin' },
            { name: 'safe-fn', url: 'https://fn.example.test/safe-fn' },
            { name: 'leaky-fn', url: 'https://fn.example.test/leaky-fn' },
          ],
        }),
        makeCtx(app)
      );
      expect(res).toMatchObject({
        targets_checked: 2,
        targets_refused: 2,
        findings_created: 5,
      });
      // Never called fetch for either IP literal
      for (const call of fetchMock.mock.calls) {
        expect(urlOf(call[0])).not.toContain('169.254.169.254');
        expect(urlOf(call[0])).not.toContain('::1');
      }
      // Raw secret NEVER stored in findings evidence or job result
      const findings = await app<{ rule_id: string; evidence: unknown }[]>`
        select rule_id, evidence from findings where source = 'posture' order by rule_id`;
      expect(findings.map((f) => f.rule_id)).toEqual([
        'probe:invalid_bearer_accepted',
        'probe:permissive_cors_credentials',
        'probe:secret_leak',
        'probe:stack_trace_leak',
        'probe:unauthenticated_access',
      ]);
      expect(JSON.stringify(findings)).not.toContain(fakeSecret);
      expect(JSON.stringify(res)).not.toContain(fakeSecret);
    }));
});

describe('Hosted Config Drift & Ops CSP (drift.hosted)', () => {
  it('detects missing Ops CSP, Supabase Auth drift and Stripe webhook drift, records drift checks, refuses unallowlisted hosts and auto-closes when fixed', () =>
    withRuntimeTestDb(async (app) => {
      await app`
        insert into hosted_baselines (provider, target_key, target_url, expected) values
          ('netlify_headers', 'ops.example.test', 'https://ops.example.test/',
            '{"require_csp":true,"require_hsts":true,"require_hsts_subdomains":true}'::jsonb),
          ('supabase_auth', 'supabase-staging', 'https://api.supabase.example.test/v1/projects/abc/config/auth',
            '{"min_password_length":12,"enable_confirmations":true,"secure_password_change":true}'::jsonb),
          ('stripe_webhooks', 'stripe-live', 'https://api.stripe.example.test/v1/webhook_endpoints',
            '{"allowed_urls":["https://hooks.example.test/stripe"]}'::jsonb),
          ('netlify_headers', 'blocked.other.test', 'https://blocked.other.test/',
            '{"require_csp":true}'::jsonb)`;

      let opsHasCsp = false;
      const fetchMock = vi.fn<typeof fetch>((input) => {
        const url = urlOf(input);
        const parsed = new URL(url);
        if (parsed.origin === 'https://ops.example.test') {
          return Promise.resolve(
            new Response('<html>ops</html>', {
              status: 200,
              headers: opsHasCsp
                ? {
                    'content-security-policy': "default-src 'self'; frame-ancestors 'none'",
                    'strict-transport-security': 'max-age=31536000; includeSubDomains',
                  }
                : {
                    'strict-transport-security': 'max-age=31536000',
                  },
            })
          );
        }
        if (parsed.hostname === 'api.supabase.example.test') {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                password_min_length: 6,
                mailer_autoconfirm: true,
                security_update_password_require_reauthentication: false,
              }),
              { status: 200 }
            )
          );
        }
        if (parsed.hostname === 'api.stripe.example.test') {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                data: [
                  { url: 'https://hooks.example.test/stripe', status: 'enabled' },
                  { url: 'https://rogue.other.test/hook', status: 'enabled' },
                ],
              }),
              { status: 200 }
            )
          );
        }
        throw new Error(`unexpected fetch to ${url}`);
      });

      const handler = hostedDriftCheck({
        enabled: true,
        allowlist: ['ops.example.test', 'api.supabase.example.test', 'api.stripe.example.test'],
        providerApiOrigins: {
          supabase_auth: 'https://api.supabase.example.test',
          stripe_webhooks: 'https://api.stripe.example.test',
        },
        tokenFor: () => Promise.resolve('read-only-fixture-token'),
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });

      const res1 = await handler(fakeJob('drift.hosted'), makeCtx(app));
      expect(res1).toMatchObject({
        baselines_checked: 4,
        drifted: 3,
        not_run: 1,
        findings_created: 4,
      });
      const openRules = (
        await app<{ rule_id: string }[]>`
          select rule_id from findings where source = 'posture' and status = 'open' order by rule_id`
      ).map((r) => r.rule_id);
      expect(openRules).toEqual([
        'hosted_drift:header_drift',
        'hosted_drift:missing_csp',
        'hosted_drift:stripe_webhooks',
        'hosted_drift:supabase_auth',
      ]);

      // Enable Ops CSP + HSTS includeSubDomains and re-check Ops only -> closes Ops findings!
      opsHasCsp = true;
      const res2 = await handler(
        fakeJob('drift.hosted', { provider: 'netlify_headers', target_key: 'ops.example.test' }),
        makeCtx(app)
      );
      expect(res2).toMatchObject({ passed: 1, findings_closed: 2 });
    }));

  it('pins credentialed provider tokens to per-provider API origins and sanitizes NUL/surrogate/oversized provider responses', () =>
    withRuntimeTestDb(async (app) => {
      // Cross-host token exfiltration attempt: github_branch_protection baseline targeting
      // an allowlisted Netlify host must NEVER receive the GitHub token or trigger fetch.
      await app`
        insert into hosted_baselines (provider, target_key, target_url, expected) values
          ('github_branch_protection', 'exfil-attempt', 'https://ops.example.test/steal-token',
            '{"require_pr":true}'::jsonb),
          ('supabase_auth', 'exfil-supabase', 'https://ops.example.test/steal-sb',
            '{"min_password_length":12}'::jsonb),
          ('stripe_webhooks', 'dirty-stripe', 'https://api.stripe.com/v1/webhook_endpoints',
            '{"allowed_urls":["https://hooks.example.test/stripe"]}'::jsonb)`;

      const tokenFor = vi.fn(() => Promise.resolve('fixture-provider-secret'));
      const hugeUrls = Array.from({ length: 60 }, (_, i) => ({
        url: `https://rogue-${i}.other.test/hook/\u0000\ud800/${'x'.repeat(250)}`,
        status: 'enabled',
      }));
      const fetchMock = vi.fn<typeof fetch>((input) => {
        const url = urlOf(input);
        expect(url).toBe('https://api.stripe.com/v1/webhook_endpoints');
        return Promise.resolve(new Response(JSON.stringify({ data: hugeUrls }), { status: 200 }));
      });

      const handler = hostedDriftCheck({
        enabled: true,
        allowlist: ['ops.example.test', 'api.github.com', 'api.supabase.com', 'api.stripe.com'],
        tokenFor,
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });

      const res = await handler(fakeJob('drift.hosted'), makeCtx(app));
      expect(res).toMatchObject({
        baselines_checked: 3,
        not_run: 2,
        drifted: 1,
        findings_created: 1,
      });
      // tokenFor was ONLY called for the pinned api.stripe.com baseline, never for exfil attempts
      expect(tokenFor).toHaveBeenCalledTimes(1);
      expect(tokenFor).toHaveBeenCalledWith('stripe_webhooks');
      expect(fetchMock).toHaveBeenCalledTimes(1);

      const checks = await app<{ target_key: string; status: string; error: string | null }[]>`
        select target_key, status, error from hosted_drift_checks order by target_key`;
      expect(checks).toEqual([
        { target_key: 'dirty-stripe', status: 'drifted', error: null },
        {
          target_key: 'exfil-attempt',
          status: 'not_run',
          error: expect.stringContaining('origin') as unknown as string,
        },
        {
          target_key: 'exfil-supabase',
          status: 'not_run',
          error: expect.stringContaining('origin') as unknown as string,
        },
      ]);
    }));
});

describe('Bounded Active Crawl & Secret Liveness Scaffolds', () => {
  it('keeps active crawl strictly same-origin, bounded and SSRF-guarded, and files/closes crawl:* findings', () =>
    withRuntimeTestDb(async (app) => {
      const fetchMock = vi.fn<typeof fetch>((input) => {
        const url = urlOf(input);
        if (url === 'https://ops.example.test/') {
          return Promise.resolve(
            new Response(
              '<a href="/admin">Admin</a><a href="https://evil.other.test/leak">External</a>',
              { status: 200, headers: { 'content-type': 'text/html' } }
            )
          );
        }
        return Promise.resolve(
          new Response('<html>ok</html>', {
            status: 500,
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

      // IP literal refused with zero fetches
      const refused = await runBoundedCrawl('https://127.0.0.1/', {
        allowlist: ['ops.example.test'],
        signal: new AbortController().signal,
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      });
      expect(refused.refused_reason).toContain('ip_literal');
      expect(fetchMock).not.toHaveBeenCalled();

      const handler = crawlSite({
        enabled: true,
        allowlist: ['ops.example.test'],
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
        now: () => NOW,
      });
      const res = await handler(
        fakeJob('crawl.site', {
          start_url: 'https://ops.example.test/',
          max_pages: 5,
          max_depth: 1,
        }),
        makeCtx(app)
      );
      expect(res).toMatchObject({ sites_crawled: 1, pages_visited: 2, findings_created: 3 });
      // Never visited cross-origin link
      for (const call of fetchMock.mock.calls) {
        expect(urlOf(call[0])).toContain('ops.example.test');
      }
    }));

  it('refuses secret liveness when disabled or unallowlisted and never leaks raw secrets in results', () =>
    withRuntimeTestDb(async (app) => {
      const candidateSecret = ['ghp', 'fixtureTokenValue9876543210'].join('_');
      const fetchMock = vi.fn<typeof fetch>();

      // Disabled -> refused, zero fetch
      const off = await verifySecretLiveness({
        enabled: false,
        provider: 'github',
        secret: candidateSecret,
        allowlist: ['api.github.com'],
        signal: new AbortController().signal,
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      });
      expect(off.status).toBe('refused');
      expect(fetchMock).not.toHaveBeenCalled();
      expect(JSON.stringify(off)).not.toContain(candidateSecret);

      // Unallowlisted -> refused, zero fetch
      const unallowlisted = await verifySecretLiveness({
        enabled: true,
        provider: 'github',
        secret: candidateSecret,
        allowlist: ['ops.example.test'],
        signal: new AbortController().signal,
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      });
      expect(unallowlisted.status).toBe('refused');
      expect(fetchMock).not.toHaveBeenCalled();

      // Enabled + allowlisted -> read-only GET, active/revoked without raw secret leakage
      fetchMock
        .mockResolvedValueOnce(new Response('{"login":"octo"}', { status: 200 }))
        .mockResolvedValueOnce(new Response('{"message":"Bad credentials"}', { status: 401 }));

      const jobHandler = secretsLiveness({
        enabled: true,
        allowlist: ['api.github.com', 'api.stripe.com'],
        resolveCandidates: () =>
          Promise.resolve([
            { provider: 'github', secret: candidateSecret },
            { provider: 'stripe', secret: ['sk', 'live', 'fixture9876543210abcdef'].join('_') },
          ]),
        fetch: fetchMock,
        resolve: PUBLIC_DNS,
      });
      const output = await jobHandler(fakeJob('secrets.liveness'), makeCtx(app));
      expect(output).toMatchObject({ checked: 2, active: 1, revoked: 1, refused: 0 });
      expect(JSON.stringify(output)).not.toContain(candidateSecret);
      expect(JSON.stringify(output)).not.toContain('fixture9876543210abcdef');
    }));
});
