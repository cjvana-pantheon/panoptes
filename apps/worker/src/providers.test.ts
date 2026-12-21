import { randomUUID } from 'node:crypto';
import { providerSignals, recordedSignals, detectionSource } from '@panoptes/capabilities';
import { PROVIDER_NAMES, PROVIDER_SOURCE_PATTERN } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { collectProviders } from './providers.js';
import { activity } from './providers/activity.js';
import { reader } from './providers/read.js';
import { configuredFeeds, digest } from './providers/settings.js';

const base = new Date('2026-01-08T10:00:00.000Z');
const offset = (minutes: number) => new Date(base.getTime() + 60_000 * minutes);
const observed = offset(-5);
const site = randomUUID();
const project = digest(randomUUID()).slice(0, 20);
const account = digest(randomUUID()).slice(0, 32);
const user = randomUUID();
const marker = 'omit-' + randomUUID();
const temporary = () => ['rk', 'test', digest(randomUUID())].join('_');
const supabase = {
  PANOPTES_PROVIDER_SUPABASE_REFS: project,
  PANOPTES_PROVIDER_SUPABASE_TOKEN: marker,
};
const github = {
  PANOPTES_PROVIDER_GITHUB_REPOS: 'sample/web',
  PANOPTES_PROVIDER_GITHUB_TOKEN: marker,
};
const netlify = {
  PANOPTES_PROVIDER_NETLIFY_SITES: 'Website=' + site,
  PANOPTES_PROVIDER_NETLIFY_TOKEN: marker,
};
const cloudflare = {
  PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT: account,
  PANOPTES_PROVIDER_CLOUDFLARE_TOKEN: marker,
};
const stripe = {
  PANOPTES_PROVIDER_STRIPE_KEY: temporary(),
  PANOPTES_PROVIDER_STRIPE_SCOPE: 'Sandbox',
};
const env = { ...supabase, ...github, ...netlify, ...cloudflare, ...stripe };
const billing = {
  id: 'evt_fixture',
  type: 'invoice.payment_failed',
  created: observed.getTime() / 1000,
  livemode: false,
  data: { object: { name: marker } },
};
const audit = {
  id: marker,
  account: { id: account },
  action: { time: observed.toISOString(), type: 'update', result: 'success' },
  actor: { type: 'user', id: marker },
  resource: { id: marker, product: 'dns' },
};
const auth = {
  source_id: marker,
  auth_id: user,
  at_ms: observed.getTime(),
  address: '192.0.2.11',
  email: marker,
};
const deploy = (commit: string) => ({
  site_id: site,
  id: 'site-build-' + commit[0],
  user_id: marker,
  state: 'ready',
  published_at: observed.toISOString(),
  commit_ref: commit,
  context: 'production',
});
const reply =
  (body: unknown): typeof fetch =>
  () =>
    Promise.resolve(Response.json(body));
const gh = {
  id: 101,
  created_at: observed.toISOString(),
  sha: 'C'.repeat(40),
  environment: 'preview',
  statuses_url: marker,
};
const addressOf = (input: Parameters<typeof fetch>[0]) =>
  new URL(input instanceof Request ? input.url : input);

// Stable IDs across retries and overlap. The service pages forward in the
// audit feed and backward in the billing feed, at twenty records per minute.
const startingTime = offset(-2).getTime();
function activityPages(pageSize = 100) {
  let count = 0;
  const page = (input: Parameters<typeof fetch>[0]) => {
    count++;
    const p = addressOf(input).searchParams;
    const forward = p.has('since');
    const lower = forward ? Date.parse(p.get('since')!) : Number(p.get('created[gte]')) * 1000;
    const upper = forward ? Date.parse(p.get('before')!) : Number(p.get('created[lt]')) * 1000;
    const start = Math.max(0, (lower - startingTime) / 3000);
    const stop = (upper - startingTime) / 3000;
    const index = Number(p.get('cursor') ?? p.get('starting_after')?.slice(4) ?? '0');
    const position = forward ? start + index : p.has('starting_after') ? index : stop;
    const remaining = forward ? stop - position : position - start;
    const ids = Array.from({ length: Math.min(pageSize, remaining) }, (_, i) =>
      forward ? position + i : position - 1 - i
    );
    const more = remaining > ids.length;
    if (forward)
      return Response.json({
        success: true,
        result: ids.map((i) => ({
          ...audit,
          id: 'change_' + i,
          action: { ...audit.action, time: new Date(startingTime + i * 3000).toISOString() },
        })),
        result_info: { cursor: more ? String(index + ids.length) : null },
      });
    return Response.json({
      object: 'list',
      has_more: more,
      data: ids.map((i) => ({ ...billing, id: 'evt_' + i, created: startingTime / 1000 + i * 3 })),
    });
  };
  const request: typeof fetch = (input) => Promise.resolve(page(input));
  return { request, count: () => count };
}

describe('provider configuration', () => {
  it('requires explicit, bounded and distinct targets and portable labels', () => {
    expect(configuredFeeds({})).toHaveLength(5);
    for (const provider of PROVIDER_NAMES)
      expect(PROVIDER_SOURCE_PATTERN.test('provider-' + provider)).toBe(true);
    for (const input of [
      { PANOPTES_PROVIDER_SUPABASE_REFS: project },
      { ...supabase, PANOPTES_PROVIDER_SUPABASE_REFS: project + ',' + project },
      { ...github, PANOPTES_PROVIDER_GITHUB_REPOS: 'bad/path/extra' },
      { ...github, PANOPTES_PROVIDER_GITHUB_REPOS: 'one=sample/web,One=sample/app' },
      { ...netlify, PANOPTES_PROVIDER_NETLIFY_SITES: marker + '=' + site },
      { ...cloudflare, PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT: account + ',' + account },
      { ...stripe, PANOPTES_PROVIDER_STRIPE_KEY: 'disabled' },
      { ...stripe, PANOPTES_PROVIDER_STRIPE_SCOPE: 'invalid value' },
    ]) {
      const all = configuredFeeds(input);
      expect(all.some((f) => f.configured)).toBe(false);
      expect(all.some((f) => !f.configured && f.error === 'invalid_setting')).toBe(true);
    }
    const excessive = configuredFeeds({
      ...env,
      PANOPTES_PROVIDER_GITHUB_REPOS: Array.from(
        { length: 10 },
        (_, i) => 'sample/repo' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_NETLIFY_SITES: Array.from({ length: 10 }, () => randomUUID()).join(','),
      PANOPTES_PROVIDER_SUPABASE_REFS: Array.from({ length: 10 }, (_, i) =>
        digest('supa' + String(i)).slice(0, 20)
      ).join(','),
      PANOPTES_PROVIDER_AWS_ACCOUNTS: Array.from(
        { length: 10 },
        (_, i) => `12345678901${String(i)}:us-east-1`
      ).join(','),
      PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID: 'AKIAIOSFODNN7EXAMPLE',
      PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY: marker,
      PANOPTES_PROVIDER_GCP_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => `acme-proj-00${String(i)}`
      ).join(','),
      PANOPTES_PROVIDER_GCP_TOKEN: marker,
      PANOPTES_PROVIDER_GITLAB_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => `acme/svc-${String(i)}`
      ).join(','),
      PANOPTES_PROVIDER_GITLAB_TOKEN: marker,
      PANOPTES_PROVIDER_VERCEL_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => `prj_acme_${String(i)}`
      ).join(','),
      PANOPTES_PROVIDER_VERCEL_TOKEN: marker,
    });
    expect(excessive.every((f) => !f.configured && f.error === 'invalid_setting')).toBe(true);
    const source = (key: string, scope: string) =>
      configuredFeeds({
        PANOPTES_PROVIDER_STRIPE_KEY: key,
        PANOPTES_PROVIDER_STRIPE_SCOPE: scope,
      }).find((f) => f.provider === 'stripe')?.source;
    expect(source(temporary(), 'payments')).toBe(source(temporary(), 'Payments'));
    expect(source(temporary(), 'payments')).not.toBe(source(temporary(), 'orders'));
  });
});

describe('managed activity imports using local responses', () => {
  it('starts off and records incomplete settings without issuing any request', () =>
    withRuntimeTestDb(async (db) => {
      let calls = 0;
      const stub: typeof fetch = () => {
        calls++;
        return Promise.reject(new Error(marker));
      };
      await collectProviders(db, base, {}, stub);
      expect(
        await db`select * from provider_feeds where not configured and last_error is null`
      ).toHaveLength(5);
      await collectProviders(db, base, { PANOPTES_PROVIDER_GITHUB_REPOS: 'sample/web' }, stub);
      expect(
        await db`select * from provider_feeds where last_error='invalid_setting'`
      ).toHaveLength(1);
      expect(calls).toBe(0);
    }));

  it('reads only expected endpoints, strips upstream text, deduplicates replays and separates user context by feed', () =>
    withRuntimeTestDb(async (db) => {
      const requests: URL[] = [];
      let unexpected = 0;
      const stub: typeof fetch = (input, options) => {
        const url = addressOf(input);
        requests.push(url);
        if (
          options?.method !== 'GET' ||
          options.redirect !== 'manual' ||
          !options.signal ||
          url.protocol !== 'https:'
        )
          unexpected++;
        const result = () => {
          switch (url.hostname + url.pathname) {
            case 'api.github.com/repos/sample/web/deployments':
              return [gh];
            case 'api.github.com/repos/sample/web/deployments/101/statuses':
              return [
                { id: 3, state: 'in_progress', created_at: gh.created_at, description: marker },
              ];
            case 'api.netlify.com/api/v1/sites/' + site:
              return { id: site, published_deploy: deploy('b'.repeat(40)), name: marker };
            case 'api.supabase.com/v1/projects/' + project + '/analytics/endpoints/logs':
              return { error: null, result: [auth] };
            case 'api.cloudflare.com/client/v4/accounts/' + account + '/logs/audit':
              return url.searchParams.get('cursor') === 'more'
                ? { success: true, result: [{ ...audit, raw: { method: 'GET' }, id: 'skipped' }] }
                : { success: true, result_info: { cursor: 'more' }, result: [audit] };
            case 'api.stripe.com/v1/events':
              return { object: 'list', has_more: false, data: [billing] };
            default:
              unexpected++;
              return null;
          }
        };
        return Promise.resolve(Response.json(result()));
      };
      await collectProviders(db, base, env, stub);
      expect(unexpected).toBe(0);
      expect(requests).toHaveLength(7);
      expect(
        requests.find((u) => u.hostname === 'api.stripe.com')?.searchParams.getAll('types[]')
      ).toContain(billing.type);
      const sql = requests.find((u) => u.hostname === 'api.supabase.com')?.searchParams.get('sql');
      expect(sql).toContain("source = 'auth_logs'");
      expect(sql).toContain('limit 901');
      const rows = await db`select * from provider_feeds where configured order by provider`;
      expect(rows).toHaveLength(5);
      expect(
        rows.every((r) => r.last_error === null && r.last_inserted === 1 && r.lease_id === null)
      ).toBe(true);
      expect(rows.find((r) => r.provider === 'github')).toMatchObject({
        deployment_state: 'pending',
        deployment_environment: 'preview',
        commit_sha: gh.sha.toLowerCase(),
      });
      expect(rows.find((r) => r.provider === 'netlify')).toMatchObject({
        deployment_state: 'published',
        label: 'Website',
        last_usable_at: base,
      });
      const events = await db`select *,host(ip) as address from events`;
      expect(events).toHaveLength(5);
      expect(events.find((r) => r.action === 'sign_in_failed')).toMatchObject({
        address: auth.address,
        target_id: user,
        outcome: 'failure',
        actor_kind: 'anonymous',
      });
      expect(events.find((r) => r.action === 'billing_event')).toMatchObject({
        target_kind: billing.type,
        outcome: 'failure',
        attrs: { live: false },
      });
      const owners = events.filter((r) => r.actor_kind === 'user').map((r) => String(r.actor_id));
      expect(new Set(owners).size).toBe(2);
      expect(owners.every((id) => /^[a-f0-9]{64}$/.test(id))).toBe(true);
      const auditTrail = await db`select * from audit_log where capability='providers.collect'`;
      expect(auditTrail).toHaveLength(5);
      const serialized = JSON.stringify([events, rows, auditTrail]);
      for (const forbidden of [
        marker,
        site,
        project,
        account,
        github.PANOPTES_PROVIDER_GITHUB_REPOS,
        stripe.PANOPTES_PROVIDER_STRIPE_KEY,
      ])
        expect(serialized.includes(forbidden)).toBe(false);
      const current = await providerSignals(db, base);
      const application = await recordedSignals(db, base);
      expect(application.size).toBe(0);
      for (const key of [
        'network:sign_in_failed',
        'identity:provider_change',
        'identity:deployment_published',
        'deployment_recorded',
        'billing_event',
      ])
        expect(current.has(key)).toBe(true);
      expect(
        detectionSource(
          {
            key: 'deployment_frequency',
            actions: ['deployment_published'],
            document: { alert: { subject: ['identity'] } },
          },
          application,
          current
        )
      ).toEqual({ state: 'live', views: ['Netlify published deploys'] });
      await collectProviders(db, offset(4), env, stub);
      expect(requests).toHaveLength(7);
      await collectProviders(db, offset(5), env, stub);
      expect(requests).toHaveLength(14);
      expect(await db`select * from events`).toHaveLength(5);
      expect(await db`select * from audit_log where capability='providers.collect'`).toHaveLength(
        5
      );
      expect(
        await db`select * from provider_feeds where last_inserted=0 and inserted_total=1`
      ).toHaveLength(5);
      await collectProviders(db, offset(6), {}, stub);
      expect(
        await db`select * from provider_feeds where current_scope and not configured`
      ).toHaveLength(5);
      expect((await providerSignals(db, offset(6))).size).toBe(0);
      expect((await recordedSignals(db, offset(6))).size).toBe(0);
    }));

  it('preserves the last deployment on failures and records a rollback and removal exactly once', () =>
    withRuntimeTestDb(async (db) => {
      const first = 'a'.repeat(40);
      const next = 'e'.repeat(64);
      const poll = (minute: number, commit: string | null) =>
        collectProviders(
          db,
          offset(minute),
          netlify,
          reply({ id: site, published_deploy: commit === null ? null : deploy(commit) })
        );
      await poll(0, first);
      await poll(5, next);
      await collectProviders(
        db,
        offset(10),
        netlify,
        reply({ id: randomUUID(), published_deploy: null })
      );
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        last_error: 'malformed',
        last_ok_at: offset(5),
        commit_sha: next,
        previous_sha: first,
      });
      await poll(15, first);
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        last_error: null,
        last_ok_at: offset(15),
        commit_sha: first,
        previous_sha: next,
      });
      await poll(20, null);
      await poll(25, null);
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        deployment_state: 'unpublished',
        commit_sha: null,
        previous_sha: first,
      });
      expect(await db`select * from events where action='deployment_published'`).toHaveLength(3);
      expect(await db`select * from events where attrs->>'state'='unpublished'`).toHaveLength(1);
    }));

  it('rolls back a partial page and restarts from the original first window after rate limiting', () =>
    withRuntimeTestDb(async (db) => {
      const pages: URL[] = [];
      const stub: typeof fetch = (input) => {
        const url = addressOf(input);
        pages.push(url);
        if (!url.searchParams.has('starting_after'))
          return Promise.resolve(
            Response.json({ object: 'list', has_more: true, data: [billing] })
          );
        if (pages.length === 2)
          return Promise.resolve(
            new Response(marker, { status: 429, headers: { 'Retry-After': '600' } })
          );
        return Promise.resolve(
          Response.json({
            object: 'list',
            has_more: false,
            data: [{ ...billing, id: 'evt_second', type: 'charge.refunded' }],
          })
        );
      };
      await collectProviders(db, base, stripe, stub);
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        last_error: 'rate_limited',
        last_ok_at: null,
        collected_through: null,
        next_attempt_at: offset(10),
      });
      expect(await db`select * from events`).toHaveLength(0);
      await collectProviders(db, offset(9), stripe, stub);
      expect(pages).toHaveLength(2);
      await collectProviders(db, offset(10), stripe, stub);
      expect(pages).toHaveLength(4);
      expect(pages[1]?.searchParams.get('starting_after')).toBe(billing.id);
      expect(pages[2]?.searchParams.get('created[gte]')).toBe(String(offset(-62).getTime() / 1000));
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        last_error: null,
        collected_through: offset(8),
        last_inserted: 2,
      });
      await collectProviders(
        db,
        offset(15),
        stripe,
        reply({
          object: 'list',
          has_more: false,
          data: [{ ...billing, livemode: true, created: offset(10).getTime() / 1000 }],
        })
      );
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        last_error: 'malformed',
        collected_through: offset(8),
      });
      expect(await db`select * from events`).toHaveLength(2);
      expect(JSON.stringify(await db`select * from audit_log`)).not.toContain(marker);
    }));

  it.each(['stripe', 'cloudflare'] as const)(
    'closes a six-hour %s backlog despite new arrivals, short overlaps and a fixed read budget',
    async (provider) => {
      const feed = configuredFeeds(provider === 'stripe' ? stripe : cloudflare).find(
        (f) => f.provider === provider
      );
      if (!feed?.configured || !('credential' in feed)) throw new Error('Missing synthetic feed');
      let through = offset(-2);
      const times = new Set<string>();
      let cycles = 0;
      for (; cycles < 32; cycles++) {
        const now = offset(360 + cycles);
        const { request, count } = activityPages();
        const next = await activity(feed, reader(feed, now, request), now, through, base);
        expect(count()).toBeLessThanOrEqual(12);
        expect(next.through.getTime() - through.getTime()).toBeGreaterThan(60000);
        for (const row of next.events) times.add(row.at);
        through = next.through;
        if (through.getTime() === now.getTime() - 120000) break;
      }
      expect(cycles).toBeLessThan(32);
      const expected = (through.getTime() - startingTime) / 3000;
      expect(times.size).toBe(expected);
      expect([...times].sort()).toEqual(
        Array.from({ length: expected }, (_, i) => new Date(startingTime + i * 3000).toISOString())
      );
    }
  );
  it('stores contiguous catch-up checkpoints, never a partial attempt, and retries a denied read without skipping history', () =>
    withRuntimeTestDb(async (db) => {
      await collectProviders(
        db,
        base,
        stripe,
        reply({ object: 'list', has_more: false, data: [] })
      );
      const feed = async () =>
        (
          await db`select collected_through,last_received,inserted_total,last_error,next_attempt_at from provider_feeds where configured`
        )[0];
      for (let pass = 0; pass < 3; pass++) {
        const { request, count } = activityPages();
        await collectProviders(db, offset(360 + pass), stripe, request);
        expect(count()).toBeLessThanOrEqual(12);
        expect(await feed()).toMatchObject({
          collected_through: offset(-2 + 15 * (pass + 1)),
          last_received: 300,
          inserted_total: String(300 * (pass + 1)),
          next_attempt_at: offset(361 + pass),
          last_error: null,
        });
      }
      expect(
        await db`select count(distinct at)::int as n, min(at) as first, max(at) as last from events`
      ).toEqual([{ n: 900, first: offset(-2), last: new Date(offset(43).getTime() - 3000) }]);
      const interrupted = activityPages();
      await collectProviders(db, offset(363), stripe, (i, opts) =>
        interrupted.count() === 5
          ? Promise.resolve(new Response('', { status: 403 }))
          : interrupted.request(i, opts)
      );
      expect(await feed()).toMatchObject({
        collected_through: offset(43),
        last_error: 'not_permitted',
        inserted_total: '900',
      });
      await collectProviders(db, offset(368), stripe, activityPages().request);
      expect(await feed()).toMatchObject({
        collected_through: offset(58),
        last_error: null,
        inserted_total: '1200',
      });
    }));
  it('reserves the final four requests for a complete minute, and rejects even that window if full', async () => {
    const feed = configuredFeeds(stripe).find((f) => f.provider === 'stripe');
    if (!feed?.configured || !('credential' in feed)) throw new Error('Missing billing feed');
    const now = offset(360);
    const narrow = activityPages(5);
    const minimal = await activity(feed, reader(feed, now, narrow.request), now, offset(-2), base);
    expect(minimal.through).toEqual(offset(-1));
    expect(minimal.events).toHaveLength(20);
    expect(narrow.count()).toBe(12);
    const full = activityPages(4);
    await expect(
      activity(feed, reader(feed, now, full.request), now, offset(-2), base)
    ).rejects.toMatchObject({ kind: 'window_full' });
    expect(full.count()).toBe(12);
  });
  it('narrows full windows and keeps incomplete auth observations out of contextual signals', () =>
    withRuntimeTestDb(async (db) => {
      let calls = 0;
      const stub: typeof fetch = () =>
        Promise.resolve(
          Response.json({
            result:
              ++calls === 1
                ? Array.from({ length: 901 }, () => auth)
                : [
                    {
                      ...auth,
                      at_ms: offset(-60).getTime(),
                      auth_id: 'unknown',
                      address: 'unknown',
                    },
                  ],
          })
        );
      await collectProviders(db, base, supabase, stub);
      expect(calls).toBe(2);
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        collected_through: offset(-47),
        next_attempt_at: offset(1),
        last_usable_at: null,
      });
      expect((await db`select * from events`)[0]).toMatchObject({ ip: null, target_id: null });
      await collectProviders(db, offset(1), supabase, reply({ result: [] }));
      expect((await providerSignals(db, offset(1))).size).toBe(0);
      await collectProviders(db, offset(6), supabase, reply({ result: [auth] }));
      expect((await providerSignals(db, offset(6))).has('network:sign_in_failed')).toBe(true);
    }));

  it('prevents late responses from a retired feed and avoids concurrent duplicate requests', () =>
    withRuntimeTestDb(async (db) => {
      const started = Promise.withResolvers<void>();
      const request = Promise.withResolvers<Response>();
      let calls = 0;
      const stub: typeof fetch = () => {
        started.resolve();
        calls++;
        return request.promise;
      };
      const first = collectProviders(db, base, cloudflare, stub);
      await started.promise;
      await collectProviders(db, base, cloudflare, stub);
      expect(calls).toBe(1);
      await collectProviders(db, base, {}, stub);
      request.resolve(Response.json({ success: true, result: [audit] }));
      await first;
      expect(await db`select * from events`).toHaveLength(0);
      expect(await db`select * from audit_log where capability='providers.collect'`).toHaveLength(
        0
      );
      expect(
        await db`select * from provider_feeds where configured or lease_id is not null`
      ).toHaveLength(0);
    }));

  it('stores only stable failure codes for rejected, unreadable or oversized responses', () =>
    withRuntimeTestDb(async (db) => {
      const cases: [string, typeof fetch][] = [
        ['not_permitted', () => Promise.resolve(new Response(marker, { status: 403 }))],
        ['plan_required', () => Promise.resolve(new Response(marker, { status: 402 }))],
        ['not_found', () => Promise.resolve(new Response(marker, { status: 404 }))],
        [
          'http_error',
          () =>
            Promise.resolve(new Response(marker, { status: 302, headers: { Location: marker } })),
        ],
        ['malformed', () => Promise.resolve(new Response(marker))],
        ['unreachable', () => Promise.reject(new Error(marker))],
        [
          'too_large',
          () => Promise.resolve(new Response('[]', { headers: { 'Content-Length': '4194305' } })),
        ],
        ['too_large', () => Promise.resolve(new Response(new Uint8Array(4194305)))],
      ];
      for (const [index, [code, stub]] of cases.entries()) {
        await collectProviders(db, offset(5 * index), github, stub);
        expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
          last_error: code,
          last_ok_at: null,
          inserted_total: '0',
        });
      }
      const trail = await db`select * from audit_log where capability='providers.collect'`;
      expect(trail).toHaveLength(cases.length - 1);
      expect(JSON.stringify(trail)).not.toContain(marker);
    }));

  it('upserts deployed_commits and queues deduped drift.hosted after 60s on staging/production deploys', () =>
    withRuntimeTestDb(async (db) => {
      const sha1 = '1'.repeat(40);
      const sha2 = '2'.repeat(40);
      const ghProdSha = '3'.repeat(40);
      await db`
        insert into repos(name, url, branches, sync_state)
        values (
          'example.com',
          'https://github.com/sample/web',
          array['main', 'staging'],
          ${db.json({ staging: { commit: sha1, complete: true, files_skipped: 0 } })}
        )`;

      // Netlify staging publish -> resolves repo via sync_state, writes deployed_commits, queues drift.hosted +60s.
      const netlifyStagingStub: typeof fetch = () =>
        Promise.resolve(
          Response.json({
            id: site,
            published_deploy: { ...deploy(sha1), context: 'staging' },
          })
        );
      await collectProviders(db, base, netlify, netlifyStagingStub);
      const stagingCommits = await db`
        select repo_name, environment, commit_sha, provider from deployed_commits`;
      expect(stagingCommits).toEqual([
        {
          repo_name: 'example.com',
          environment: 'staging',
          commit_sha: sha1,
          provider: 'netlify',
        },
      ]);
      const jobs1 = await db<
        { kind: string; dedupe_key: string; run_after: Date; payload: unknown }[]
      >`
        select kind, dedupe_key, run_after, payload from scan_jobs order by created_at`;
      expect(jobs1).toHaveLength(1);
      expect(jobs1[0]).toMatchObject({
        kind: 'drift.hosted',
        dedupe_key: 'drift.hosted:deploy:staging',
        run_after: new Date(base.getTime() + 60_000),
        payload: { trigger: 'deployment', repo: 'example.com', environment: 'staging' },
      });

      // Unchanged repeat poll does NOT queue another drift.hosted job.
      await db`update scan_jobs set state = 'done'`;
      await collectProviders(db, offset(5), netlify, netlifyStagingStub);
      expect(await db`select 1 from scan_jobs where state = 'queued'`).toHaveLength(0);

      // New deploy advances commit_sha, updates deployed_commits, and queues a single deduped job.
      const netlifyStagingNext: typeof fetch = () =>
        Promise.resolve(
          Response.json({
            id: site,
            published_deploy: {
              ...deploy(sha2),
              id: 'site-build-next',
              context: 'staging',
              published_at: offset(10).toISOString(),
            },
          })
        );
      await collectProviders(db, offset(10), netlify, netlifyStagingNext);
      expect(
        await db`select commit_sha from deployed_commits where repo_name = 'example.com' and environment = 'staging'`
      ).toEqual([{ commit_sha: sha2 }]);
      expect(await db`select 1 from scan_jobs where state = 'queued'`).toHaveLength(1);

      // GitHub production success deploy maps repos.url -> 'example.com' and queues production drift.hosted +60s.
      const ghStub: typeof fetch = (input) => {
        const url = addressOf(input);
        if (url.pathname.endsWith('/deployments')) {
          return Promise.resolve(
            Response.json([
              {
                id: 505,
                created_at: offset(15).toISOString(),
                sha: ghProdSha,
                environment: 'production',
                production_environment: true,
              },
            ])
          );
        }
        return Promise.resolve(
          Response.json([{ id: 9, state: 'success', created_at: offset(15).toISOString() }])
        );
      };
      await collectProviders(db, offset(15), github, ghStub);
      const prodRows = await db`
        select repo_name, environment, commit_sha, provider
        from deployed_commits where environment = 'production'`;
      expect(prodRows).toEqual([
        {
          repo_name: 'example.com',
          environment: 'production',
          commit_sha: ghProdSha,
          provider: 'github',
        },
      ]);
      const prodJobs = await db<{ dedupe_key: string; run_after: Date }[]>`
        select dedupe_key, run_after from scan_jobs where dedupe_key = 'drift.hosted:deploy:production'`;
      expect(prodJobs).toEqual([
        {
          dedupe_key: 'drift.hosted:deploy:production',
          run_after: new Date(offset(15).getTime() + 60_000),
        },
      ]);

      // Preview or pending GitHub deploys do NOT touch deployed_commits or queue drift.hosted.
      const ghPreviewStub: typeof fetch = (input) => {
        const url = addressOf(input);
        if (url.pathname.endsWith('/deployments')) {
          return Promise.resolve(
            Response.json([
              {
                id: 606,
                created_at: offset(25).toISOString(),
                sha: '4'.repeat(40),
                environment: 'preview',
                transient_environment: true,
              },
            ])
          );
        }
        return Promise.resolve(
          Response.json([{ id: 10, state: 'success', created_at: offset(25).toISOString() }])
        );
      };
      await collectProviders(db, offset(25), github, ghPreviewStub);
      expect(
        await db`select 1 from deployed_commits where commit_sha = ${'4'.repeat(40)}`
      ).toHaveLength(0);
    }));

  it('prevents older concurrent deploys from clobbering newer deployed_commits, clears stale deployment_url, and prefers repos.sync_state over uncanonical intake_reports', () =>
    withRuntimeTestDb(async (db) => {
      const shaNew = 'a'.repeat(40);
      const shaOld = 'b'.repeat(40);
      const siteTwo = '99999999-9999-4999-8999-999999999999';
      await db`
        insert into repos(name, url, branches, sync_state)
        values (
          'example.com',
          'https://github.com/sample/web',
          array['main', 'staging'],
          ${db.json({
            main: { commit: shaNew, complete: true, files_skipped: 0 },
            staging: { commit: shaOld, complete: true, files_skipped: 0 },
          })}
        )`;
      // Insert a spoofed/non-canonical intake_report for shaNew; repos.sync_state MUST win.
      await db`
        insert into intake_reports(
          digest, repository, workspace, branch, commit_sha, channel, format,
          count, duplicates, skipped, actor_kind, created_at
        )
        values (
          ${'f'.repeat(64)}, 'spoofed/other-repo', 'root', 'main', ${shaNew},
          'ci', 'sarif', 0, 0, 0, 'system', ${base}
        )`;
      // Seed an older manual deployed_commits row with a manual deployment_url.
      await db`
        insert into deployed_commits(repo_name, environment, commit_sha, provider, deployment_url, deployed_at, updated_at)
        values ('example.com', 'production', ${'0'.repeat(40)}, 'manual', 'https://old.example', ${base}, ${base})`;

      // Newer deploy on site 1 finishes first, older deploy on site 2 finishes later:
      // site 1 clears stale deployment_url and site 2 MUST NOT clobber shaNew with shaOld!
      const envBoth = {
        PANOPTES_PROVIDER_NETLIFY_TOKEN: 'nfp_test',
        PANOPTES_PROVIDER_NETLIFY_SITES: `Hub=${site},Ops=${siteTwo}`,
      };
      const stub: typeof fetch = async (input) => {
        const url = addressOf(input);
        if (url.pathname.endsWith(`/${site}`)) {
          return Response.json({
            id: site,
            published_deploy: {
              ...deploy(shaNew),
              site_id: site,
              id: 'deploy-new',
              context: 'production',
              published_at: offset(20).toISOString(),
            },
          });
        }
        await new Promise((resolve) => setTimeout(resolve, 30));
        return Response.json({
          id: siteTwo,
          published_deploy: {
            ...deploy(shaOld),
            site_id: siteTwo,
            id: 'deploy-old',
            context: 'production',
            published_at: offset(5).toISOString(),
          },
        });
      };
      await collectProviders(db, offset(20), envBoth, stub);

      const [row] = await db<
        {
          repo_name: string;
          commit_sha: string;
          deployment_url: string | null;
          deployed_at: Date;
        }[]
      >`
        select repo_name, commit_sha, deployment_url, deployed_at
        from deployed_commits where environment = 'production'`;
      expect(row).toEqual({
        repo_name: 'example.com',
        commit_sha: shaNew,
        deployment_url: null,
        deployed_at: offset(20),
      });
    }));

  it('sends panoptes/1 User-Agent header on remote provider reads', async () => {
    let seenUserAgent: string | null = null;
    const stub: typeof fetch = (_input, init) => {
      const headers = new Headers(init?.headers);
      seenUserAgent = headers.get('user-agent');
      return Promise.resolve(Response.json({ ok: true }));
    };
    const feed = configuredFeeds(github).find((item) => item.configured && 'credential' in item);
    if (!feed) throw new Error('Expected remote github feed fixture');
    const read = reader(feed, base, stub);
    await read(
      '/repos/sample/web/deployments',
      new URLSearchParams(),
      z.object({ ok: z.boolean() })
    );
    expect(seenUserAgent).toBe('panoptes/1');
  });
});
