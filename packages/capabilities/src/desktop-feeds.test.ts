// desktop_feeds.{list,history,check}: lists configured desktop release feeds with latest
// check, reads bounded history, and enforces active-admin FOR SHARE + audit_log on check queueing.
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { desktopFeedsCheck, desktopFeedsHistory, desktopFeedsList } from './desktop-feeds.js';
import { type Actor } from './define.js';
import { invoke } from './index.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const READER = tokenActor('00000000-0000-4000-8000-0000000000d1', ['read']);
const ADMIN_TOKEN = tokenActor('00000000-0000-4000-8000-0000000000d2', ['admin']);
const RUNNER = tokenActor('00000000-0000-4000-8000-0000000000d3', ['run']);

async function seedFeeds(db: Sql) {
  await db`
    insert into desktop_release_feeds (app_key, repo_name, tag_prefix, feed_base_url, manifest_files)
    values
      (
        'acme-console',
        'acme/app',
        'acme-console-v',
        'https://downloads.example.com/acme-console/latest',
        array['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml']
      ),
      (
        'acme-studio',
        'acme/app',
        'acme-studio-v',
        'https://downloads.example.com/acme-studio/latest',
        array['latest-mac.yml', 'latest.yml']
      )`;
}

describe('desktop_feeds capabilities', () => {
  it('lists configured desktop release feeds with their latest check and wraps remote strings as untrusted', () =>
    withRuntimeTestDb(async (db) => {
      // Fresh database starts with zero hardcoded organisation feeds.
      const empty = desktopFeedsList.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'desktop_feeds.list', {})
      );
      expect(empty.items).toEqual([]);

      await seedFeeds(db);
      const initial = desktopFeedsList.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'desktop_feeds.list', {})
      );
      expect(initial.items.map((item) => item.app_key)).toEqual(['acme-console', 'acme-studio']);
      expect(initial.items[0]).toMatchObject({
        repo_name: 'acme/app',
        tag_prefix: 'acme-console-v',
        feed_base_url: 'https://downloads.example.com/acme-console/latest',
        manifest_files: ['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml'],
        enabled: true,
        last_status: 'not_run',
        latest_check: null,
      });
      expect(initial.items[1]).toMatchObject({
        app_key: 'acme-studio',
        repo_name: 'acme/app',
        tag_prefix: 'acme-studio-v',
        feed_base_url: 'https://downloads.example.com/acme-studio/latest',
        manifest_files: ['latest-mac.yml', 'latest.yml'],
        enabled: true,
        last_status: 'not_run',
        latest_check: null,
      });

      const consoleId = initial.items[0]!.id;
      const t1 = new Date(NOW.getTime() - 60_000);
      const t2 = NOW;
      await db`
        insert into desktop_release_checks (feed_id, checked_at, status, live_version, github_release_tag, diffs, observed)
        values
          (${consoleId}, ${t1}, 'drifted', '1.4.0', 'acme-console-v1.4.0',
           ${db.json([{ rule: 'supply:desktop_feed_skew', message: 'skew' }])},
           ${db.json({ manifests: {} })}),
          (${consoleId}, ${t2}, 'ok', '1.4.1', 'acme-console-v1.4.1',
           ${db.json([])},
           ${db.json({ github_check: { status: 'ok', tag: 'acme-console-v1.4.1' } })})`;
      await db`
        update desktop_release_feeds
        set last_checked_at = ${t2}, last_version = '1.4.1', last_status = 'ok',
            last_snapshot = ${db.json({ version: '1.4.1' })}, updated_at = ${t2}
        where id = ${consoleId}`;

      const listed = desktopFeedsList.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'desktop_feeds.list', { enabled: true })
      );
      const consoleFeed = listed.items.find((item) => item.app_key === 'acme-console');
      expect(consoleFeed?.last_version).toEqual({ untrusted: true, text: '1.4.1' });
      expect(consoleFeed?.latest_check?.status).toBe('ok');
      expect(consoleFeed?.latest_check?.live_version).toEqual({ untrusted: true, text: '1.4.1' });
      expect(consoleFeed?.latest_check?.github_release_tag).toEqual({
        untrusted: true,
        text: 'acme-console-v1.4.1',
      });

      await expectCode(invoke(ctxFor(db, RUNNER, NOW), 'desktop_feeds.list', {}), 'forbidden');
    }));

  it('reads bounded check history newest first and rejects unknown app keys or out-of-range limits', () =>
    withRuntimeTestDb(async (db) => {
      await seedFeeds(db);
      const [feed] = await db<{ id: string }[]>`
        select id from desktop_release_feeds where app_key = 'acme-studio'`;
      const feedId = feed!.id;
      for (let i = 0; i < 5; i += 1) {
        const at = new Date(NOW.getTime() + i * 1_000);
        await db`
          insert into desktop_release_checks (feed_id, checked_at, status, live_version, diffs, observed)
          values (${feedId}, ${at}, 'ok', ${`2.0.${i}`}, ${db.json([])}, ${db.json({ idx: i })})`;
      }

      const hist = desktopFeedsHistory.output.parse(
        await invoke(ctxFor(db, READER, NOW), 'desktop_feeds.history', {
          app_key: 'acme-studio',
          limit: 3,
        })
      );
      expect(hist.feed.app_key).toBe('acme-studio');
      expect(hist.items).toHaveLength(3);
      expect(hist.items.map((item) => item.live_version?.text)).toEqual([
        '2.0.4',
        '2.0.3',
        '2.0.2',
      ]);

      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'desktop_feeds.history', { app_key: 'unknown-app' }),
        'not_found'
      );
      await expectCode(
        invoke(ctxFor(db, READER, NOW), 'desktop_feeds.history', {
          app_key: 'acme-studio',
          limit: 101,
        }),
        'invalid_input'
      );
    }));

  it('requires an active admin account for desktop_feeds.check, deduplicates jobs, and writes audit_log', () =>
    withRuntimeTestDb(async (db) => {
      await seedFeeds(db);
      const adminId = await insertAccount(db, { role: 'admin' });
      const memberId = await insertAccount(db, { role: 'member' });
      const disabledAdminId = await insertAccount(db, { role: 'admin', disabled: true });

      const admin: Actor = {
        kind: 'account',
        id: adminId,
        scopes: ['read', 'triage', 'run', 'admin'],
      };
      const member: Actor = { kind: 'account', id: memberId, scopes: ['read', 'triage'] };
      const disabledAdmin: Actor = {
        kind: 'account',
        id: disabledAdminId,
        scopes: ['read', 'admin'],
      };

      // Non-admin, token, and disabled admin are all refused.
      await expectCode(invoke(ctxFor(db, member, NOW), 'desktop_feeds.check', {}), 'forbidden');
      await expectCode(
        invoke(ctxFor(db, ADMIN_TOKEN, NOW), 'desktop_feeds.check', {}),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, disabledAdmin, NOW), 'desktop_feeds.check', {}),
        'forbidden'
      );

      // Active admin queues a targeted feed check and deduplicates repeat calls.
      const first = desktopFeedsCheck.output.parse(
        await invoke(ctxFor(db, admin, NOW), 'desktop_feeds.check', {
          app_key: 'acme-console',
        })
      );
      expect(first.app_key).toBe('acme-console');
      expect(first.job.kind).toBe('desktop.integrity');
      expect(first.job.state).toBe('queued');
      expect(first.job.deduplicated).toBe(false);

      const second = desktopFeedsCheck.output.parse(
        await invoke(ctxFor(db, admin, NOW), 'desktop_feeds.check', {
          app_key: 'acme-console',
        })
      );
      expect(second.job.id).toBe(first.job.id);
      expect(second.job.deduplicated).toBe(true);

      // Desk-wide check (no app_key) queues separately with desktop.integrity:all dedupe key.
      const all = desktopFeedsCheck.output.parse(
        await invoke(ctxFor(db, admin, NOW), 'desktop_feeds.check', {})
      );
      expect(all.app_key).toBeNull();
      expect(all.job.id).not.toBe(first.job.id);
      expect(all.job.deduplicated).toBe(false);

      // Audit trail recorded for write calls.
      const audits = await db<{ capability: string; outcome: string; actor_id: string | null }[]>`
        select capability, outcome, actor_id from audit_log
        where capability = 'desktop_feeds.check' and outcome = 'ok'`;
      expect(audits).toHaveLength(3);
      expect(audits.every((row) => row.actor_id === adminId)).toBe(true);

      // Unknown or disabled feed is refused.
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'desktop_feeds.check', { app_key: 'missing-app' }),
        'not_found'
      );
      await db`update desktop_release_feeds set enabled = false where app_key = 'acme-studio'`;
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'desktop_feeds.check', { app_key: 'acme-studio' }),
        'conflict'
      );
    }));
});
