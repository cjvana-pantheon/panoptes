// Integration tests for finding verification visibility (`findings.get` / `findings.search`),
// repository vs deployed revision separation, shared remediation grouping across multiple paths,
// manual-only closure explanations, and scoped authorized recheck (`findings.recheck`).

import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import {
  findingsRecheckOutputSchema,
  findingVerificationSchema,
  findingVerificationSummarySchema,
} from './finding-verification.js';
import { invoke } from './index.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const findingGetWithVerification = z.object({
  id: z.guid(),
  status: z.string(),
  reopened_at: z.date().nullable(),
  fresh_review_required: z.boolean(),
  fresh_review_reason: z.string().nullable(),
  verified_absent_at: z.date().nullable(),
  verification: findingVerificationSchema,
});

const findingSearchWithSummary = z.object({
  items: z.array(
    z.object({
      id: z.guid(),
      rule_id: z.string(),
      verification_summary: findingVerificationSummarySchema,
    })
  ),
});

async function setupActorsAndRepo(db: Sql): Promise<{
  admin: Actor;
  member: Actor;
  token: Actor;
  assetId: string;
}> {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['run', 'read'],
  };
  const token = tokenActor(randomUUID(), ['run', 'read']);

  await db`
    insert into repos (name, url, branches, enabled)
    values ('lantern/shop', 'https://github.com/lantern-example/shop', array['main', 'staging'], true)`;
  const asset = await invoke(ctxFor(db, admin), 'assets.upsert', {
    kind: 'repo',
    key: 'repo:lantern/shop',
    name: 'lantern/shop',
  });
  const assetId = z.object({ id: z.guid() }).parse(asset).id;
  return { admin, member, token, assetId };
}

describe('finding verification visibility, shared remediation grouping, and scoped recheck', () => {
  it('attaches full verification block on findings.get separating repo state from deployed state and exposing failed coverage + recovery hints', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, assetId } = await setupActorsAndRepo(db);
      const commitProd = '1111111111111111111111111111111111111111';
      const commitStage = '2222222222222222222222222222222222222222';

      await db`
        update repos
        set sync_state = ${db.json({
          main: { commit: commitProd, complete: true, files_skipped: 0 },
          staging: { commit: commitStage, complete: true, files_skipped: 0 },
        })}
        where name = 'lantern/shop'`;
      const [repoRow] = await db<{ id: string }[]>`
        select id from repos where name = 'lantern/shop'`;

      await db`
        insert into deployed_commits (repo_name, environment, commit_sha, provider, deployed_at)
        values
          ('lantern/shop', 'production', ${commitProd}, 'github', ${NOW}),
          ('lantern/shop', 'staging', ${commitStage}, 'github', ${NOW})`;

      const filed = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'scanner',
          rule_id: 'trivy_config:DS002',
          asset_key: 'repo:lantern/shop',
          severity: 'high',
          title: 'Dockerfile runs as root',
          ref: 'main',
          location: { path: 'Dockerfile', branch: 'main', commit: commitProd },
          evidence: { engine: 'trivy', package: 'dockerfile', commit: commitProd },
        })
      );

      const jobOk = randomUUID();
      const jobFail = randomUUID();
      const earlier = new Date(NOW.getTime() - 3_600_000);
      await db`
        insert into scan_jobs (id, kind, payload, state, run_after, created_at, finished_at)
        values
          (${jobOk}, 'code.scan', ${db.json({ repo: 'lantern/shop', branch: 'staging' })}, 'done', ${earlier}, ${earlier}, ${earlier}),
          (${jobFail}, 'code.scan', ${db.json({ repo: 'lantern/shop', branch: 'main' })}, 'done', ${NOW}, ${NOW}, ${NOW})`;

      await db`
        insert into scan_engine_runs
          (job_id, job_kind, repo_id, repo_name, branch, engine, outcome, findings_count, failure_reason, partial_coverage, started_at, finished_at)
        values
          (${jobOk}, 'code.scan', ${repoRow!.id}, 'lantern/shop', 'staging', 'trivy', 'ok', 0, null, false, ${earlier}, ${earlier}),
          (${jobFail}, 'code.scan', ${repoRow!.id}, 'lantern/shop', 'main', 'trivy', 'failed', 0, 'trivy_db_unavailable', false, ${NOW}, ${NOW})`;

      const detail = findingGetWithVerification.parse(
        await invoke(ctxFor(db, admin), 'findings.get', { id: filed.id })
      );

      expect(detail.verification.last_observed_commit).toBe(commitProd);
      expect(detail.verification.watched_branches).toEqual(['main', 'staging']);
      expect(detail.verification.seen_branches).toEqual(['main']);
      expect(detail.verification.relevant_engine).toBe('trivy');
      expect(detail.verification.closure_mode).toBe('auto_all_watched_branches');
      expect(detail.verification.repository_state).toBe('open_on_production');

      // Deployed state clearly separated from repo scan state and reflects commit match!
      expect(detail.verification.deployed_state.deployment_status).toBe('live_in_prod');
      expect(detail.verification.deployed_state.deployed_revision).toBe(commitProd);
      expect(detail.verification.deployed_state.matches_observed_commit).toBe(true);
      expect(detail.verification.deployed_state.note.length).toBeGreaterThan(10);

      // Last clean run + failed coverage gap with actionable recovery hint.
      expect(detail.verification.last_successful_engine_run?.job_id).toBe(jobOk);
      expect(detail.verification.last_successful_engine_run?.branch).toBe('staging');
      const trivyGap = detail.verification.failed_or_skipped_coverage.find(
        (g) => g.engine === 'trivy' && g.branch === 'main'
      );
      expect(trivyGap).toBeDefined();
      expect(trivyGap?.outcome).toBe('failed');
      expect(trivyGap?.reason).toBe('trivy_db_unavailable');
      expect(trivyGap?.recovery_hint).toContain('Trivy');

      // SLA reopen policy is always explicitly documented.
      expect(detail.verification.sla_reopen_policy).toContain('first_seen_at');
      expect(assetId).toBeTruthy();
    }));

  it('groups shared remediation across 3 lockfiles without hiding individual paths or counts', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await setupActorsAndRepo(db);
      const paths = ['package-lock.json', 'apps/web/pnpm-lock.yaml', 'packages/cli/pnpm-lock.yaml'];
      const ids: string[] = [];

      for (const lockPath of paths) {
        const res = z.object({ id: z.guid() }).parse(
          await invoke(ctxFor(db, SYSTEM), 'findings.file', {
            source: 'scanner',
            rule_id: 'osv:GHSA-shared-1234',
            asset_key: 'repo:lantern/shop',
            severity: 'high',
            title: `Prototype pollution in lodash (${lockPath})`,
            anchor: `osv:lodash:${lockPath}`,
            location: { path: lockPath, branch: 'main' },
            evidence: { package: 'lodash', ecosystem: 'npm', fixed_version: '4.17.21' },
          })
        );
        ids.push(res.id);
      }

      const detail = findingGetWithVerification.parse(
        await invoke(ctxFor(db, admin), 'findings.get', { id: ids[0] })
      );
      expect(detail.verification.shared_remediation.matching_count).toBe(3);
      expect(detail.verification.shared_remediation.active_count).toBe(3);
      expect(detail.verification.shared_remediation.paths).toHaveLength(3);
      expect(detail.verification.shared_remediation.paths.map((p) => p.path.text).sort()).toEqual(
        [...paths].sort()
      );

      const searched = findingSearchWithSummary.parse(
        await invoke(ctxFor(db, admin), 'findings.search', { q: 'GHSA-shared-1234' })
      );
      expect(searched.items).toHaveLength(3);
      const groupKeys = new Set(
        searched.items.map((i) => i.verification_summary.shared_remediation_group_key)
      );
      expect(groupKeys.size).toBe(1);
      for (const item of searched.items) {
        expect(item.verification_summary.shared_remediation_count).toBe(3);
        expect(item.verification_summary.path).not.toBeNull();
      }
      expect(searched.items.map((i) => i.verification_summary.path!.text).sort()).toEqual(
        [...paths].sort()
      );
    }));

  it('explains manual-only closure for history, deep_analysis, and imported CI reports and refuses to queue scanner jobs', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, assetId } = await setupActorsAndRepo(db);

      const historyFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'scanner',
          rule_id: 'history:generic-api-key',
          asset_key: 'repo:lantern/shop',
          severity: 'high',
          title: 'Historical secret in git commit',
        })
      );
      const deepFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'deep_analysis',
          rule_id: 'deep_audit:missing-auth',
          asset_key: 'repo:lantern/shop',
          severity: 'high',
          title: 'Missing authorization check',
        })
      );
      const intakeFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, admin), 'findings.file', {
          source: 'scanner',
          rule_id: 'ci:custom-lint-check',
          asset_key: 'repo:lantern/shop',
          severity: 'medium',
          title: 'Imported CI report finding',
        })
      );
      const reportId = randomUUID();
      const actorId = admin.kind === 'account' ? admin.id : null;
      await db`
        insert into intake_reports (id, digest, repository, workspace, branch, commit_sha, channel, format, count, duplicates, skipped, actor_kind, actor_id, created_at)
        values (${reportId}, ${'a'.repeat(64)}, 'lantern/shop', '.', 'main', ${'c'.repeat(40)}, 'ci', 'sarif', 1, 0, 0, 'account', ${actorId}, ${NOW})`;
      await db`
        insert into intake_entries (report_id, ordinal, asset_id, finding_id, name, path, severity)
        values (${reportId}, 1, ${assetId}, ${intakeFinding.id}, 'Imported CI report finding', 'src/index.ts', 'medium')`;

      for (const [labelName, id, expectedWord] of [
        ['history', historyFinding.id, 'history'],
        ['deep_analysis', deepFinding.id, 'Deep analysis'],
        ['intake', intakeFinding.id, 'Imported CI'],
      ] as const) {
        const detail = findingGetWithVerification.parse(
          await invoke(ctxFor(db, admin), 'findings.get', { id })
        );
        expect(detail.verification.closure_mode, labelName).toBe('manual_review_only');
        expect(detail.verification.closure_mode_reason, labelName).toContain(expectedWord);

        const recheck = findingsRecheckOutputSchema.parse(
          await invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: id })
        );
        expect(recheck.queued_jobs, labelName).toEqual([]);
        expect(recheck.manual_only_reason, labelName).toContain(expectedWord);
        expect(recheck.progress_url).toBe('/jobs');
      }
    }));

  it('enforces findings.recheck authorization, repo/branch guards, and scoped engine job queuing', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, token } = await setupActorsAndRepo(db);

      const osvFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'scanner',
          rule_id: 'osv:GHSA-recheck-0001',
          asset_key: 'repo:lantern/shop',
          severity: 'high',
          title: 'Vulnerable package',
        })
      );
      const pqcFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'pqc',
          rule_id: 'pqc:classical_rsa_oaep',
          asset_key: 'repo:lantern/shop',
          severity: 'critical',
          title: 'Classical RSA-OAEP',
        })
      );
      const intelFinding = z.object({ id: z.guid() }).parse(
        await invoke(ctxFor(db, SYSTEM), 'findings.file', {
          source: 'intel',
          rule_id: 'GHSA-9999-8888-7777',
          asset_key: 'repo:lantern/shop',
          severity: 'high',
          title: 'Advisory match',
        })
      );

      // 1. Authorization: member and API token are forbidden.
      await expectCode(
        invoke(ctxFor(db, member), 'findings.recheck', { finding_id: osvFinding.id }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, token), 'findings.recheck', { finding_id: osvFinding.id }),
        'forbidden'
      );

      // 2. Unwatched branch rejected with invalid_input.
      await expectCode(
        invoke(ctxFor(db, admin), 'findings.recheck', {
          finding_id: osvFinding.id,
          branch: 'nonexistent',
        }),
        'invalid_input'
      );

      // 3. OSV finding queues code.scan across all watched branches (main & staging).
      const osvAll = findingsRecheckOutputSchema.parse(
        await invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: osvFinding.id })
      );
      expect(osvAll.manual_only_reason).toBeNull();
      expect(osvAll.progress_url).toBe('/jobs');
      expect(osvAll.queued_jobs.map((j) => `${j.kind}:${j.branch}`).sort()).toEqual([
        'code.scan:main',
        'code.scan:staging',
      ]);

      // 4. Scoped single-branch recheck with commit SHA deduplicates cleanly against queued job.
      const osvMain = findingsRecheckOutputSchema.parse(
        await invoke(ctxFor(db, admin), 'findings.recheck', {
          finding_id: osvFinding.id,
          branch: 'main',
          commit: 'abcdef1234567',
        })
      );
      expect(osvMain.queued_jobs).toHaveLength(1);
      expect(osvMain.queued_jobs[0]?.branch).toBe('main');
      expect(osvMain.queued_jobs[0]?.deduplicated).toBe(true);

      // 5. PQC finding queues pqc.scan across all watched branches.
      const pqcAll = findingsRecheckOutputSchema.parse(
        await invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: pqcFinding.id })
      );
      expect(pqcAll.queued_jobs.map((j) => `${j.kind}:${j.branch}`).sort()).toEqual([
        'pqc.scan:main',
        'pqc.scan:staging',
      ]);

      // 6. Intel finding queues inventory.sync per watched branch + intel.match.
      const intelAll = findingsRecheckOutputSchema.parse(
        await invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: intelFinding.id })
      );
      expect(intelAll.queued_jobs.map((j) => `${j.kind}:${j.branch ?? 'repo'}`).sort()).toEqual([
        'intel.match:repo',
        'inventory.sync:main',
        'inventory.sync:staging',
      ]);

      // 7. Paused repository -> conflict; unwatched repository -> not_found.
      await db`update repos set enabled = false where name = 'lantern/shop'`;
      await expectCode(
        invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: osvFinding.id }),
        'conflict'
      );
      await db`delete from repos where name = 'lantern/shop'`;
      await expectCode(
        invoke(ctxFor(db, admin), 'findings.recheck', { finding_id: osvFinding.id }),
        'not_found'
      );
    }));
});
