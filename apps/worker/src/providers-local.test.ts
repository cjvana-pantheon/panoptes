import { randomUUID } from 'node:crypto';
import { mkdir, mkdtemp, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { invoke, providerSignals } from '@panoptes/capabilities';
import { PROVIDER_SNAPSHOT_LIMIT, type DependabotAlert } from '@panoptes/core';
import { createDb, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it, onTestFinished, vi } from 'vitest';
import { collectProviders } from './providers.js';
import { localSnapshot } from './providers/local.js';
import { configuredFeeds, digest } from './providers/settings.js';

const at = (minute: number) => new Date(Date.UTC(2026, 3, 1, 12, minute));
const siteId = randomUUID();
const repo = 'sample/client';
const netlify = { PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: 'Demo=' + siteId };
const dependabot = { PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'Client=' + repo };
const repoSource = 'provider-dependabot-' + digest(repo).slice(0, 16);
const siteSource = 'provider-netlify-' + digest(siteId).slice(0, 16);

const alert: DependabotAlert = {
  number: 1,
  state: 'open',
  package_name: 'desk-example',
  ecosystem: 'npm',
  manifest_path: 'package.json',
  severity: 'high',
  created_at: at(-100).toISOString(),
  updated_at: at(-50).toISOString(),
};
const reports = (minute: number, alerts: DependabotAlert[] = []) => ({
  version: 1,
  source: repoSource,
  provider: 'dependabot',
  repository: repo,
  observed_at: at(minute).toISOString(),
  alerts,
});
const publication = (minute: number, commit: string | null, published = -120) => ({
  version: 1,
  source: siteSource,
  provider: 'netlify',
  observed_at: at(minute).toISOString(),
  site: {
    id: siteId,
    published_deploy:
      commit === null
        ? null
        : {
            id: 'build-' + String(published),
            site_id: siteId,
            state: 'ready',
            commit_ref: commit,
            published_at: at(published).toISOString(),
            context: 'staging',
          },
  },
});

async function inbox() {
  const directory = await mkdtemp(join(tmpdir(), 'desk-providers-'));
  onTestFinished(() => rm(directory, { recursive: true, force: true }));
  const path = (source: string) => join(directory, source + '.json');
  const put = <T extends { source: string }>(value: T) =>
    writeFile(path(value.source), JSON.stringify(value));
  const noHttp = vi.fn<typeof fetch>(() => Promise.reject(new Error('unexpected request')));
  onTestFinished(() => {
    expect(noHttp).not.toHaveBeenCalled();
  });
  return { directory, path, put, noHttp };
}

describe('local snapshot configuration and files', () => {
  it('opts in by scope without a credential and preserves direct Netlify source IDs', () => {
    expect(configuredFeeds({ PANOPTES_PROVIDER_DEPENDABOT_REPOS: '' })).toHaveLength(5);
    const feeds = configuredFeeds({
      ...netlify,
      PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'Client=' + repo.toUpperCase(),
    }).filter((f) => f.configured);
    expect(feeds).toEqual([
      {
        provider: 'netlify',
        local: true,
        label: 'Demo',
        resource: siteId,
        source: siteSource,
        configured: true,
      },
      {
        provider: 'dependabot',
        local: true,
        label: 'Client',
        resource: repo,
        source: repoSource,
        configured: true,
      },
    ]);
    const direct = configuredFeeds({
      PANOPTES_PROVIDER_NETLIFY_SITES: siteId,
      PANOPTES_PROVIDER_NETLIFY_TOKEN: randomUUID(),
    });
    expect(direct.find((f) => f.configured)?.source).toBe(siteSource);
  });

  it('disables mixed modes, malformed targets, duplicates and excess scopes', () => {
    for (const env of [
      { ...netlify, PANOPTES_PROVIDER_NETLIFY_TOKEN: randomUUID() },
      { ...netlify, PANOPTES_PROVIDER_NETLIFY_SITES: siteId },
      { PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: 'not-a-site' },
      { PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'Client=../project' },
      { PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'a=sample/web,A=sample/app' },
      { PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'sample/web,Sample/WEB' },
      {
        PANOPTES_PROVIDER_DEPENDABOT_REPOS: Array.from(
          { length: 11 },
          (_, i) => 'sample/app' + String(i)
        ).join(','),
      },
    ]) {
      const feeds = configuredFeeds(env);
      expect(feeds.some((f) => f.configured)).toBe(false);
      expect(feeds.filter((f) => !f.configured && f.error === 'invalid_setting')).toHaveLength(1);
    }
    const excess = configuredFeeds({
      PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: Array.from({ length: 10 }, () => randomUUID()).join(
        ','
      ),
      PANOPTES_PROVIDER_DEPENDABOT_REPOS: Array.from(
        { length: 10 },
        (_, i) => 'sample/app' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_GITHUB_REPOS: Array.from(
        { length: 10 },
        (_, i) => 'sample/gh' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_GITHUB_TOKEN: randomUUID(),
      PANOPTES_PROVIDER_SUPABASE_REFS: Array.from({ length: 10 }, (_, i) =>
        digest('local-supa-' + String(i)).slice(0, 20)
      ).join(','),
      PANOPTES_PROVIDER_SUPABASE_TOKEN: randomUUID(),
      PANOPTES_PROVIDER_GITLAB_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => 'acme/gl-' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_GITLAB_TOKEN: randomUUID(),
      PANOPTES_PROVIDER_VERCEL_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => 'prj_v_' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_VERCEL_TOKEN: randomUUID(),
      PANOPTES_PROVIDER_GCP_PROJECTS: Array.from(
        { length: 10 },
        (_, i) => 'acme-gcp-0' + String(i)
      ).join(','),
      PANOPTES_PROVIDER_GCP_TOKEN: randomUUID(),
    });
    expect(excess.some((f) => f.configured)).toBe(false);
    expect(excess.filter((f) => !f.configured && f.error === 'invalid_setting')).toHaveLength(7);
  });

  it('accepts only regular, complete, bounded UTF-8 files for the selected feed', async () => {
    const { directory, path } = await inbox();
    const feed = configuredFeeds(dependabot).find((f) => f.configured);
    if (!feed || !('local' in feed)) throw new Error('Missing fixture feed');
    const read = () => localSnapshot(feed, directory, at(0));
    const file = path(repoSource);
    await expect(read()).rejects.toMatchObject({ kind: 'not_found' });
    const text = JSON.stringify(reports(0));
    const valid = path('fixture');
    await writeFile(valid, text);
    await symlink(valid, file);
    await expect(read()).rejects.toMatchObject({ kind: 'malformed' });
    await rm(file);
    await mkdir(file);
    await expect(read()).rejects.toMatchObject({ kind: 'malformed' });
    await rm(file, { recursive: true });
    await writeFile(file, text.padEnd(PROVIDER_SNAPSHOT_LIMIT));
    await expect(read()).resolves.toMatchObject({ through: at(0) });
    await writeFile(file, text.padEnd(PROVIDER_SNAPSHOT_LIMIT + 1));
    await expect(read()).rejects.toMatchObject({ kind: 'too_large' });
    const invalidUtf8 = Buffer.from(JSON.stringify(reports(0, [alert])));
    invalidUtf8[invalidUtf8.indexOf(alert.package_name)] = 0xff;
    await writeFile(file, invalidUtf8);
    await expect(read()).rejects.toMatchObject({ kind: 'malformed' });
    await writeFile(file, text.slice(0, -1));
    await expect(read()).rejects.toMatchObject({ kind: 'malformed' });
  });

  it('checks version, scope, strict projection and freshness', async () => {
    const { directory, path, put } = await inbox();
    const feed = configuredFeeds(dependabot).find((f) => f.configured);
    if (!feed || !('local' in feed)) throw new Error('Missing fixture feed');
    const read = () => localSnapshot(feed, directory, at(0));
    for (const bad of [
      { ...reports(0), version: 2 },
      { ...reports(0), source: 'provider-dependabot-' + 'a'.repeat(16) },
      { ...reports(0), repository: 'sample/other' },
      { ...reports(0), extra: 'omitted' },
      publication(0, null),
      reports(0, [alert, alert]),
      reports(-16),
      reports(2),
    ]) {
      await writeFile(path(repoSource), JSON.stringify(bad));
      await expect(read()).rejects.toMatchObject({ kind: 'malformed' });
    }
    await put(reports(-15));
    await expect(read()).resolves.toMatchObject({ through: at(-15) });
    await put(reports(1));
    await expect(read()).resolves.toMatchObject({ through: at(1) });
  });
});

describe('claimed local snapshots with the application database role', () => {
  it('records the two site tiers, republish, rollback and removal at observation time', () =>
    withRuntimeTestDb(async (db) => {
      const { directory, put, noHttp } = await inbox();
      const live = randomUUID();
      const liveSource = 'provider-netlify-' + digest(live).slice(0, 16);
      const env = { PANOPTES_PROVIDER_NETLIFY_LOCAL_SITES: 'Demo=' + siteId + ',Live=' + live };
      const first = 'a'.repeat(40);
      const next = 'b'.repeat(64);
      const feed = async () =>
        (await db`select * from provider_feeds where source=${siteSource}`)[0];
      const poll = async (minute: number, commit: string | null, published = -120) => {
        await put(publication(minute - 1, commit, published));
        const result = publication(minute - 1, first);
        await put({
          ...result,
          source: liveSource,
          site: {
            id: live,
            published_deploy: {
              ...result.site.published_deploy,
              site_id: live,
              context: 'production',
            },
          },
        });
        await collectProviders(db, at(minute), env, noHttp, directory);
      };
      await poll(0, first);
      expect(await feed()).toMatchObject({
        deployment_state: 'published',
        deployment_environment: 'staging',
        deployment_at: at(-120),
        last_ok_at: at(-1),
        collected_through: at(-1),
        last_usable_at: null,
        last_attempt_at: at(0),
        commit_sha: first,
        last_inserted: 1,
      });
      expect((await db`select * from provider_feeds where source=${liveSource}`)[0]).toMatchObject({
        deployment_environment: 'production',
        last_ok_at: at(-1),
      });
      expect((await providerSignals(db, at(0))).has('identity:deployment_published')).toBe(false);
      await poll(5, first);
      expect(await feed()).toMatchObject({
        last_ok_at: at(4),
        last_inserted: 0,
        inserted_total: '1',
      });
      await poll(10, first, -110);
      await poll(15, next, -100);
      await poll(20, first);
      expect(await feed()).toMatchObject({
        previous_sha: next,
        commit_sha: first,
        inserted_total: '4',
      });
      await poll(25, null);
      await poll(30, null);
      expect(await feed()).toMatchObject({
        deployment_state: 'unpublished',
        previous_sha: first,
        commit_sha: null,
        inserted_total: '5',
      });
      const events = await db<
        { at: Date; action: string; actor_kind: string; actor_id: string | null }[]
      >`select at,action,actor_kind,actor_id from events where source=${siteSource} order by at`;
      expect(events.map((e) => e.at)).toEqual([-1, 9, 14, 19, 24].map(at));
      expect(events.every((e) => e.actor_kind === 'system' && e.actor_id === null)).toBe(true);
      expect(events.at(-1)?.action).toBe('deployment_recorded');
      expect(await db`select * from events where source=${liveSource}`).toHaveLength(1);
    }));

  it('preserves direct publication history and removes prior identity coverage in local mode', () =>
    withRuntimeTestDb(async (db) => {
      const { directory, put, noHttp } = await inbox();
      const current = publication(0, 'a'.repeat(40));
      const site = {
        ...current.site,
        published_deploy: {
          ...current.site.published_deploy,
          context: 'production',
          user_id: randomUUID(),
        },
      };
      await collectProviders(
        db,
        at(0),
        {
          PANOPTES_PROVIDER_NETLIFY_SITES: siteId,
          PANOPTES_PROVIDER_NETLIFY_TOKEN: randomUUID(),
        },
        () => Promise.resolve(Response.json(site)),
        directory
      );
      expect((await providerSignals(db, at(0))).has('identity:deployment_published')).toBe(true);
      await put(publication(4, 'a'.repeat(40)));
      await collectProviders(db, at(5), netlify, noHttp, directory);
      expect((await db`select * from provider_feeds where configured`)[0]).toMatchObject({
        source: siteSource,
        deployment_environment: 'staging',
        last_usable_at: null,
        inserted_total: '1',
      });
      expect((await providerSignals(db, at(5))).has('identity:deployment_published')).toBe(false);
    }));

  it('keeps a bad local file isolated from other sources and requires a newer observation to recover', () =>
    withRuntimeTestDb(async (db) => {
      const { directory, put } = await inbox();
      const env = {
        ...netlify,
        ...dependabot,
        PANOPTES_PROVIDER_GITHUB_REPOS: repo,
        PANOPTES_PROVIDER_GITHUB_TOKEN: randomUUID(),
      };
      const http = vi.fn<typeof fetch>(() => Promise.resolve(Response.json([])));
      const poll = async (minute: number) => {
        await put(reports(minute));
        await collectProviders(db, at(minute), env, http, directory);
        const independent =
          await db`select * from provider_feeds where configured and source<>${siteSource} and last_ok_at=${at(minute)} and last_error is null`;
        expect(independent).toHaveLength(2);
      };
      const feed = async () =>
        (await db`select * from provider_feeds where source=${siteSource}`)[0];
      await poll(0);
      expect(await feed()).toMatchObject({
        last_error: 'not_found',
        collected_through: null,
        last_snapshot_at: null,
      });
      const commit = 'c'.repeat(40);
      await put(publication(5, commit));
      await poll(5);
      const before = {
        commit_sha: commit,
        last_ok_at: at(5),
        collected_through: at(5),
        last_snapshot_at: at(5),
        last_inserted: 1,
        lease_id: null,
      };
      expect(await feed()).toMatchObject({ ...before, last_error: null });
      await put(publication(4, null));
      await poll(10);
      expect(await feed()).toMatchObject({ ...before, last_error: null });
      await put(publication(5, commit));
      await poll(15);
      expect(await feed()).toMatchObject({ ...before, last_error: null });
      const wrong = publication(20, commit);
      await put({ ...wrong, site: { ...wrong.site, id: randomUUID() } });
      await poll(20);
      expect(await feed()).toMatchObject({ ...before, last_error: 'malformed' });
      // Valid but no longer recent.
      await put(publication(5, commit));
      await poll(25);
      expect(await feed()).toMatchObject({ ...before, last_error: 'malformed' });
      for (const minute of [30, 35]) {
        await put({
          version: 1,
          source: siteSource,
          provider: 'netlify',
          observed_at: at(minute).toISOString(),
          error: 'not_permitted',
        });
        await poll(minute);
        expect(await feed()).toMatchObject({
          ...before,
          last_error: 'not_permitted',
          last_snapshot_at: at(minute),
        });
      }
      await put(publication(39, commit));
      await poll(40);
      expect(await feed()).toMatchObject({
        last_error: null,
        last_ok_at: at(39),
        inserted_total: '1',
      });
      expect(
        await db`select * from audit_log where capability='providers.collect' and target_id=${siteSource}`
      ).toHaveLength(5);
      expect(http).toHaveBeenCalledTimes(9);
      expect(
        http.mock.calls.every(
          ([url]) => url instanceof URL && url.href.startsWith('https://api.github.com/repos/')
        )
      ).toBe(true);
    }));

  it('preserves validated failures across fresh connections and retirement until a newer read', () =>
    withRuntimeTestDb(async (db, owner, url) => {
      const { directory, put, noHttp } = await inbox();
      const feed = async () =>
        (await db`select * from provider_feeds where source=${repoSource}`)[0];
      const failure = (minute: number) => ({
        version: 1,
        source: repoSource,
        provider: 'dependabot',
        observed_at: at(minute).toISOString(),
        error: 'not_permitted',
      });
      await put(failure(0));
      await collectProviders(db, at(0), dependabot, noHttp, directory);
      const failed = {
        last_snapshot_at: at(0),
        last_error: 'not_permitted',
        last_ok_at: null,
        collected_through: null,
        lease_id: null,
        inserted_total: '0',
      };
      expect(await feed()).toMatchObject(failed);
      const restarted = createDb(url);
      try {
        const poll = (minute: number) =>
          collectProviders(restarted, at(minute), dependabot, noHttp, directory);
        await put(reports(-1, [alert]));
        await poll(5);
        expect(await feed()).toMatchObject(failed);
        await collectProviders(restarted, at(6), {}, noHttp, directory);
        await put(reports(0, [alert]));
        await poll(7);
        expect(await feed()).toMatchObject({ ...failed, current_scope: true, configured: true });
        expect(await db`select * from dependabot_alerts`).toHaveLength(0);

        await put(reports(11, [alert]));
        await poll(12);
        await put(failure(16));
        await poll(17);
        // A restored database has inactive configuration and no lease. A file
        // between the last success and the more recent failure cannot recover it.
        await owner`update provider_feeds set configured=false,lease_id=null`;
        await put(reports(13));
        await poll(22);
        expect(await feed()).toMatchObject({
          ...failed,
          last_ok_at: at(11),
          collected_through: at(11),
          last_snapshot_at: at(16),
          inserted_total: '1',
          last_received: 1,
        });
        expect(await db`select missing from dependabot_alerts`).toEqual([{ missing: false }]);
        const answer = await invoke(
          { db: restarted, actor: { kind: 'system' }, now: () => at(22) },
          'providers.list',
          {}
        );
        expect(JSON.stringify(answer)).not.toContain('last_snapshot_at');

        await put(reports(26, [alert]));
        await poll(27);
        const current = {
          last_ok_at: at(26),
          last_snapshot_at: at(26),
          last_error: null,
          inserted_total: '1',
        };
        expect(await feed()).toMatchObject(current);
        await put(failure(26));
        await poll(32);
        expect(await feed()).toMatchObject(current);
        await put(failure(25));
        await poll(37);
        expect(await feed()).toMatchObject(current);
        expect(
          await db`select * from audit_log where capability='providers.collect' and target_id=${repoSource}`
        ).toHaveLength(4);
      } finally {
        await restarted.end({ timeout: 5 });
      }
    }));

  it('keeps the direct Netlify checkpoint when older local success and error files return', () =>
    withRuntimeTestDb(async (db) => {
      const { directory, put, noHttp } = await inbox();
      const poll = (minute: number) => collectProviders(db, at(minute), netlify, noHttp, directory);
      const feed = async () =>
        (await db`select * from provider_feeds where source=${siteSource}`)[0];
      const denied = (minute: number) => ({
        version: 1,
        provider: 'netlify',
        source: siteSource,
        observed_at: at(minute).toISOString(),
        error: 'not_permitted',
      });
      await put(denied(0));
      await poll(0);
      const commit = 'e'.repeat(40);
      await collectProviders(
        db,
        at(5),
        {
          PANOPTES_PROVIDER_NETLIFY_SITES: siteId,
          PANOPTES_PROVIDER_NETLIFY_TOKEN: randomUUID(),
        },
        () => Promise.resolve(Response.json(publication(5, commit).site)),
        directory
      );
      const current = {
        last_snapshot_at: at(0),
        last_ok_at: at(5),
        collected_through: at(5),
        last_error: null,
        commit_sha: commit,
      };
      expect(await feed()).toMatchObject(current);
      await put(denied(5));
      await poll(10);
      expect(await feed()).toMatchObject(current);
      await put(publication(4, null));
      await poll(15);
      expect(await feed()).toMatchObject(current);
      await put(publication(19, null));
      await poll(20);
      expect(await feed()).toMatchObject({
        last_snapshot_at: at(19),
        collected_through: at(19),
        commit_sha: null,
        previous_sha: commit,
      });
      expect(await db`select * from events where source=${siteSource}`).toHaveLength(2);
    }));

  it('counts observed alert changes without emitting events, CI receipts or duplicate history', () =>
    withRuntimeTestDb(async (db) => {
      const { directory, put, noHttp } = await inbox();
      const poll = (minute: number) =>
        collectProviders(db, at(minute), dependabot, noHttp, directory);
      const feed = async () =>
        (await db`select * from provider_feeds where source=${repoSource}`)[0];
      const history = () =>
        db`select target_id,args from audit_log where capability='providers.collect' order by at`;
      await put(reports(-1));
      await Promise.all([poll(0), poll(0)]);
      expect(await feed()).toMatchObject({
        last_received: 0,
        last_inserted: 0,
        last_ok_at: at(-1),
        collected_through: at(-1),
        last_error: null,
      });
      expect(await history()).toEqual([
        {
          target_id: repoSource,
          args: {
            provider: 'dependabot',
            inserted: 0,
            received: 0,
            revision_changed: false,
            error: null,
          },
        },
      ]);
      const fixed: DependabotAlert = { ...alert, number: 2, state: 'fixed' };
      await put(reports(4, [alert, fixed]));
      await poll(5);
      await poll(10);
      expect(await feed()).toMatchObject({
        last_received: 2,
        last_inserted: 2,
        inserted_total: '2',
        last_ok_at: at(4),
        collected_through: at(4),
        lease_id: null,
      });
      await put(reports(14, [alert, fixed]));
      await poll(15);
      expect(await feed()).toMatchObject({
        last_received: 2,
        last_inserted: 0,
        inserted_total: '2',
        last_ok_at: at(14),
      });
      const changed: DependabotAlert = {
        ...alert,
        severity: 'medium',
        updated_at: at(16).toISOString(),
      };
      await put(reports(18, [changed, fixed]));
      await poll(20);
      expect(await feed()).toMatchObject({
        last_received: 2,
        last_inserted: 1,
        inserted_total: '3',
        last_ok_at: at(18),
        commit_sha: null,
        deployment_at: null,
      });
      const trail = await history();
      expect(trail).toHaveLength(3);
      expect(trail.at(-1)).toEqual({
        target_id: repoSource,
        args: {
          provider: 'dependabot',
          inserted: 1,
          received: 2,
          revision_changed: false,
          error: null,
        },
      });
      expect(JSON.stringify(trail)).not.toContain(repo);
      expect(JSON.stringify(trail)).not.toContain(alert.package_name);
      expect(await db`select * from dependabot_alerts where source=${repoSource}`).toHaveLength(2);
      expect(await db`select * from findings`).toHaveLength(1);
      expect(await db`select * from events`).toHaveLength(0);
      expect(await db`select * from intake_reports`).toHaveLength(0);
      expect(await db`select * from jobs`).toHaveLength(0);
      expect((await providerSignals(db, at(20))).size).toBe(0);
      await collectProviders(db, at(21), {}, noHttp, directory);
      expect(await feed()).toMatchObject({
        current_scope: false,
        configured: false,
        lease_id: null,
      });
      await put(reports(22, [changed, fixed]));
      await collectProviders(
        db,
        at(22),
        { PANOPTES_PROVIDER_DEPENDABOT_REPOS: 'NewLabel=' + repo },
        noHttp,
        directory
      );
      expect(await feed()).toMatchObject({
        current_scope: true,
        label: 'NewLabel',
        last_ok_at: at(22),
        inserted_total: '3',
      });
      expect(await history()).toHaveLength(3);
      await put(reports(27));
      await poll(27);
      await put(reports(32));
      await poll(32);
      expect(await feed()).toMatchObject({
        last_received: 0,
        last_inserted: 0,
        inserted_total: '3',
        last_ok_at: at(32),
      });
      expect(await db`select * from dependabot_alerts where missing`).toHaveLength(2);
      expect(await history()).toHaveLength(4);
    }));

  it('rolls back all alerts on a stale record or retired asset, then accepts a clean retry', () =>
    withRuntimeTestDb(async (db, owner) => {
      const { directory, put, noHttp } = await inbox();
      const poll = async (minute: number, alerts: DependabotAlert[]) => {
        await put(reports(minute, alerts));
        await collectProviders(db, at(minute), dependabot, noHttp, directory);
      };
      const feed = async () =>
        (await db`select * from provider_feeds where source=${repoSource}`)[0];
      const preserved = {
        last_received: 1,
        last_inserted: 1,
        inserted_total: '1',
        last_ok_at: at(0),
        collected_through: at(0),
        last_error: 'malformed',
        lease_id: null,
      };
      const second = { ...alert, number: 2 };
      await poll(0, [alert]);
      await poll(5, [second, { ...alert, updated_at: at(-60).toISOString() }]);
      expect(await feed()).toMatchObject(preserved);
      await owner`update assets set retired_at=${at(8)} where key=${'repo:' + repo}`;
      await poll(10, [second]);
      expect(await feed()).toMatchObject(preserved);
      // Alert 1 was absent from the failed batch. Its tentative missing flag and
      // the corresponding finding change must have rolled back with the batch.
      expect(await db`select number,missing from dependabot_alerts`).toEqual([
        { number: 1, missing: false },
      ]);
      expect(await db`select * from findings where evidence->>'missing'='false'`).toHaveLength(1);
      await owner`update assets set retired_at=null where key=${'repo:' + repo}`;
      await poll(15, [alert, second]);
      expect(await feed()).toMatchObject({
        last_received: 2,
        last_inserted: 1,
        inserted_total: '2',
        last_error: null,
        last_ok_at: at(15),
      });
      expect(await db`select * from audit_log where capability='providers.collect'`).toHaveLength(
        3
      );
    }));
});
