import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { fileFinding } from './findings.js';
import { repositoryAsset } from './intake.js';
import { invokeWith } from './invoke.js';
import { POSTURE_CHECKS, postureCapabilities } from './posture.js';
import { reposCapabilities } from './repos.js';
import { claimScanJob, completeScanJob, enqueueScanJob } from './scan-queue.js';
import { dependabotJob } from './scans.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount } from './test-support.js';

const registry = [...reposCapabilities, ...postureCapabilities];
const at = (ms: number) => new Date(NOW.getTime() + ms);
type Check = {
  check: string;
  rule_id: string;
  state: string;
  reason: { text: string } | null;
  finding: { id: string; status: string; severity: string } | null;
};
type Listed = {
  items: {
    repo: string;
    checked_at: Date | null;
    stale: boolean;
    checks: Check[];
  }[];
};

async function setup(app: Sql, owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const reader: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read'],
  };
  const call = (name: string, input: object = {}, who: Actor = reader, now: Date = NOW) =>
    invokeWith(registry, ctxFor(app, who, now), name, input);
  await call(
    'repos.add',
    { name: 'lantern/site', url: 'https://github.com/lantern-example/site' },
    admin
  );
  await call(
    'repos.add',
    { name: 'lantern/local', url: 'https://git.example.test/lantern/local.git' },
    admin
  );
  return { admin, reader, call };
}

async function ranCheck(app: Sql, repo: string, result: Record<string, unknown>, when: Date) {
  const queue = { db: app, actor: SYSTEM, now: when };
  await enqueueScanJob(queue, dependabotJob(repo));
  const job = await claimScanJob(queue, { worker: 'scanner-test', kinds: ['dependabot.check'] });
  if (job === null) throw new Error('no job was claimed');
  await completeScanJob(queue, { id: job.id, worker: 'scanner-test', result });
}

describe('posture.checks', () => {
  it('names every check the scanner makes, in the order it makes them', () => {
    expect(POSTURE_CHECKS.map((check) => check.rule_id)).toEqual([
      'dependabot:alerts_enabled',
      'dependabot:security_updates',
      'dependabot:config_parses',
      'dependabot:manifests_covered',
      'dependabot:alerts_not_matched',
      'dependabot:matches_not_alerted',
      'dependabot:prs_against_main',
      'github:main_protected',
      'github:staging_protected',
      'github:actions_token',
      'github:actions_allowed',
      'github:deploy_keys_write',
      'github:visibility',
      'github:secret_scanning',
      'github:outside_collaborators',
    ]);
  });

  it('shows each check as unknown until a check has finished, for GitHub repositories only', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      const listed = (await call('posture.checks')) as Listed;
      expect(listed.items.map((item) => item.repo)).toEqual(['lantern/site']);
      expect(listed.items[0]).toMatchObject({ checked_at: null, stale: true });
      expect(listed.items[0]?.checks).toHaveLength(15);
      expect(new Set(listed.items[0]?.checks.map((check) => check.state))).toEqual(
        new Set(['unknown'])
      );
      await expectCode(call('posture.checks', { repo: 'lantern/local' }), 'not_found');
      await expectCode(call('posture.checks', { repo: 'lantern/none' }), 'not_found');
    }));

  it('reads failed, passed and not run from the last finished check and the open findings', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      await app.begin(async (tx) => {
        await repositoryAsset(tx, 'lantern/site', NOW);
        for (const rule of ['github:visibility', 'dependabot:config_parses'])
          await fileFinding(tx, NOW, {
            source: 'posture',
            rule_id: rule,
            asset_key: 'repo:lantern/site',
            title: 'Filed by the check',
            severity: rule === 'github:visibility' ? 'high' : 'medium',
          });
        // The same rule from another source is not the check's finding.
        await fileFinding(tx, NOW, {
          source: 'scanner',
          rule_id: 'github:secret_scanning',
          asset_key: 'repo:lantern/site',
          title: 'From a report',
          severity: 'low',
        });
      });
      // A person decided the config finding is not a problem here.
      await owner`
        update findings set status = 'false_positive', resolved_at = ${NOW},
          suppressed_reason = 'Managed elsewhere.', false_positive_severity = severity
        where rule_id = 'dependabot:config_parses'`;
      await ranCheck(
        app,
        'lantern/site',
        {
          checks_passed: 3,
          checks_failed: 1,
          checks_not_run: 3,
          not_run_reasons: {
            alerts_enabled: 'the token is not an admin of the repository',
            alerts_not_matched: 'the desk does not match advisories yet',
            matches_not_alerted: 'the desk does not match advisories yet',
          },
          settings_not_run_reasons: { deploy_keys_write: 'GitHub answered 502' },
        },
        at(1000)
      );
      const listed = (await call(
        'posture.checks',
        { repo: 'lantern/site' },
        undefined,
        at(2000)
      )) as Listed;
      const item = listed.items[0];
      expect(item).toMatchObject({
        repo: 'lantern/site',
        checked_at: at(1000),
        stale: false,
      });
      const by = new Map(item?.checks.map((check) => [check.rule_id, check]));
      expect(by.get('github:visibility')).toMatchObject({
        check: 'visibility',
        state: 'failed',
        reason: null,
        finding: { status: 'open', severity: 'high' },
      });
      // Suppressed by a person: still failing, and the listing says who has it.
      expect(by.get('dependabot:config_parses')).toMatchObject({
        state: 'failed',
        finding: { status: 'false_positive' },
      });
      expect(by.get('dependabot:alerts_enabled')).toMatchObject({
        state: 'not_run',
        finding: null,
      });
      expect(by.get('dependabot:alerts_enabled')?.reason?.text).toBe(
        'the token is not an admin of the repository'
      );
      expect(by.get('github:deploy_keys_write')?.reason?.text).toBe('GitHub answered 502');
      expect(by.get('github:secret_scanning')).toMatchObject({ state: 'passed', finding: null });
      expect(by.get('dependabot:prs_against_main')).toMatchObject({ state: 'passed' });

      // A day and more without a finished check: the states are marked stale, not dropped.
      const later = (await call(
        'posture.checks',
        {},
        undefined,
        at(25 * 3_600_000 + 2000)
      )) as Listed;
      expect(later.items[0]).toMatchObject({ stale: true, checked_at: at(1000) });
    }));

  it('does not read a check that was skipped as a check that passed', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { call } = await setup(app, owner);
      // The repository was paused, or gone, when its job ran: the job did nothing.
      await ranCheck(app, 'lantern/site', { skipped: 1 }, at(1000));
      const listed = (await call('posture.checks', {}, undefined, at(2000))) as Listed;
      expect(listed.items[0]).toMatchObject({ checked_at: null, stale: true });
      expect(new Set(listed.items[0]?.checks.map((check) => check.state))).toEqual(
        new Set(['unknown'])
      );
    }));
});
