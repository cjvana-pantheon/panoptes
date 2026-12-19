import { randomUUID } from 'node:crypto';
import { DEEP_AUDIT_SKILL_COMMIT, DEEP_AUDIT_SKILL_VERSION } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import type { Actor } from './define.js';
import { invoke } from './index.js';
import {
  NOW,
  clientsOn,
  ctxFor,
  endClients,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

async function setupAdmin(db: Sql): Promise<{ admin: Actor; member: Actor; token: Actor }> {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['read'],
  };
  const token = tokenActor(randomUUID(), ['admin', 'read']);
  await invoke(ctxFor(db, admin, NOW), 'repos.add', {
    name: 'acme/hub',
    url: 'https://github.com/acme/hub',
    branches: ['staging', 'main'],
  });
  return { admin, member, token };
}

async function enableModels(db: Sql, admin: Actor) {
  const current = z
    .object({ revision: z.int() })
    .parse(await invoke(ctxFor(db, admin, NOW), 'models.settings_get', {}));
  await invoke(ctxFor(db, admin, NOW), 'models.settings_set', {
    revision: current.revision,
    enabled: true,
    monthly_cap_micros: 100_000_000,
    daily_cap_micros: 10_000_000,
  });
}

describe('deep_audit capabilities', () => {
  it('plans deterministically with open findings, baseline skip and budget reserve using zero model calls', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member } = await setupAdmin(db);

      // Seed an open critical finding on the public share function to boost its rank.
      await invoke(ctxFor(db, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/hub',
        name: 'acme/hub',
      });
      await invoke(ctxFor(db, admin, NOW), 'findings.file', {
        source: 'scanner',
        rule_id: 'opengrep.rls-missing',
        asset_key: 'repo:acme/hub',
        severity: 'critical',
        title: 'Missing authorization check',
        location: { file: 'supabase/functions/share-verify/index.ts', line: 14 },
      });

      const preview = z
        .object({
          source: z.string(),
          total_units: z.int(),
          selected_units: z.int(),
          skipped_budget_units: z.int(),
          reserved_verify_sessions: z.int(),
          estimated_total_micros: z.int(),
          units: z.array(
            z.object({
              unit_id: z.string(),
              files: z.object({ untrusted: z.literal(true), text: z.string() }),
              risk_score: z.int(),
              risk_reasons: z.object({ untrusted: z.literal(true), text: z.string() }),
              decision: z.string(),
            })
          ),
        })
        .parse(
          await invoke(ctxFor(db, member, NOW), 'deep_audit.plan', {
            repo: 'acme/hub',
            branch: 'staging',
            budget_micros: 700_000,
            max_files: 1,
            unauthenticated_functions: ['share-verify'],
            files: [
              { path: 'apps/hub/src/utils/date.ts', bytes: 400, oid: 'a'.repeat(40) },
              { path: 'supabase/functions/share-verify/index.ts', bytes: 800, oid: 'b'.repeat(40) },
              { path: 'supabase/migrations/001_rls.sql', bytes: 600, oid: 'c'.repeat(40) },
              { path: 'README.md', bytes: 300, oid: 'd'.repeat(40) },
            ],
          })
        );

      expect(preview.source).toBe('provided_files');
      expect(preview.total_units).toBe(3);
      expect(preview.selected_units).toBe(1);
      expect(preview.skipped_budget_units).toBe(2);
      expect(preview.reserved_verify_sessions).toBe(1);
      expect(preview.estimated_total_micros).toBeLessThanOrEqual(700_000);
      expect(JSON.parse(preview.units[0]!.files.text)).toEqual([
        'supabase/functions/share-verify/index.ts',
      ]);
      expect(preview.units[0]!.decision).toBe('selected');
      expect(JSON.parse(preview.units[0]!.risk_reasons.text)).toEqual(
        expect.arrayContaining([
          'verify_jwt_false',
          'public_edge_function',
          'open_findings:1_critical',
        ])
      );
      // Dry-run preview makes zero model calls.
      expect(await db`select id from model_calls`).toEqual([]);
    }));

  it('enforces admin accountOnly, model kill-switch, diff base_branch and deduplication on deep_audit.launch', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, token } = await setupAdmin(db);

      // Member and API token cannot launch.
      await expectCode(
        invoke(ctxFor(db, member, NOW), 'deep_audit.launch', { repo: 'acme/hub' }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, token, NOW), 'deep_audit.launch', { repo: 'acme/hub' }),
        'forbidden'
      );

      // Refused while model_settings.enabled is false.
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', { repo: 'acme/hub' }),
        'conflict'
      );

      await enableModels(db, admin);

      // Diff mode requires base_branch.
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
          repo: 'acme/hub',
          mode: 'diff',
          branch: 'fix/auth',
        }),
        'invalid_input'
      );

      // Launching unit review creates one queued run + one scan_job with max_attempts = 1.
      const first = z
        .object({
          run: z.object({
            id: z.guid(),
            state: z.string(),
            mode: z.string(),
            budget_micros: z.int(),
          }),
          job: z.object({ id: z.guid(), kind: z.string(), deduplicated: z.boolean() }),
        })
        .parse(
          await invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
            repo: 'acme/hub',
            branch: 'staging',
            budget_micros: 2_500_000,
          })
        );
      expect(first.run.state).toBe('queued');
      expect(first.run.mode).toBe('unit');
      expect(first.job.kind).toBe('audit.unit_review');
      expect(first.job.deduplicated).toBe(false);

      const [jobRow] = await db<{ max_attempts: number }[]>`
        select max_attempts from scan_jobs where id = ${first.job.id}`;
      expect(jobRow?.max_attempts).toBe(1);

      // Repeating launch while queued deduplicates cleanly without a second run row.
      const second = z
        .object({
          run: z.object({ id: z.guid() }),
          job: z.object({ id: z.guid(), deduplicated: z.boolean() }),
        })
        .parse(
          await invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
            repo: 'acme/hub',
            branch: 'staging',
            budget_micros: 2_500_000,
          })
        );
      expect(second.run.id).toBe(first.run.id);
      expect(second.job.id).toBe(first.job.id);
      expect(second.job.deduplicated).toBe(true);

      // Diff review launch queues audit.diff_review with pr_number.
      const diffLaunch = z
        .object({
          run: z.object({ id: z.guid(), mode: z.string(), pr_number: z.int().nullable() }),
          job: z.object({ kind: z.string() }),
        })
        .parse(
          await invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
            repo: 'acme/hub',
            mode: 'diff',
            branch: 'fix/share-token',
            base_branch: 'staging',
            pr_number: 108,
            budget_micros: 1_000_000,
          })
        );
      expect(diffLaunch.run.mode).toBe('diff');
      expect(diffLaunch.run.pr_number).toBe(108);
      expect(diffLaunch.job.kind).toBe('audit.diff_review');

      // Concurrent launches on the same repo/branch serialize via transaction advisory lock and
      // never leave an orphaned second deep_audit_runs row.
      await db`
        insert into repos (name, url, branches, enabled)
        values ('acme/concurrent', 'https://github.com/acme/concurrent', ${['staging']}, true)`;
      const launchSchema = z.object({
        run: z.object({ id: z.guid() }),
        job: z.object({ id: z.guid(), deduplicated: z.boolean() }),
      });
      const lockKey = 'deep_audit:audit.unit_review:acme/concurrent:staging';
      const clients = clientsOn(db, 2);
      try {
        let launches: Promise<unknown>[] = [];
        await db.begin(async (tx) => {
          await tx`select pg_advisory_xact_lock(hashtextextended(${lockKey}::text, 0))`;
          launches = clients.map((client) =>
            invoke(ctxFor(client, admin, NOW), 'deep_audit.launch', {
              repo: 'acme/concurrent',
              branch: 'staging',
              budget_micros: 1_000_000,
            })
          );
          const deadline = Date.now() + 10_000;
          for (;;) {
            const [row] = await db<{ waiting: number }[]>`
              select count(*)::int as waiting
              from pg_locks
              where locktype = 'advisory'
                and not granted
                and database = (select oid from pg_database where datname = current_database())`;
            if ((row?.waiting ?? 0) >= 2) break;
            if (Date.now() > deadline)
              throw new Error('Concurrent deep_audit.launch calls did not wait on advisory lock');
            await new Promise((resolve) => setTimeout(resolve, 20));
          }
        });
        const [c1, c2] = (await Promise.all(launches)).map((r) => launchSchema.parse(r));
        expect(c1!.run.id).toBe(c2!.run.id);
        expect(c1!.job.id).toBe(c2!.job.id);
        expect([c1!.job.deduplicated, c2!.job.deduplicated].sort()).toEqual([false, true]);
      } finally {
        await endClients(clients);
      }
      const runs = await db<{ id: string }[]>`
        select id from deep_audit_runs where repo = 'acme/concurrent'`;
      expect(runs).toHaveLength(1);
    }));

  it('lists runs and findings with untrusted wrapping and full verdict visibility', () =>
    withRuntimeTestDb(async (db) => {
      const { member } = await setupAdmin(db);
      const [run] = await db<{ id: string }[]>`
        insert into deep_audit_runs (repo, branch, commit, mode, budget_micros, spent_micros,
          units_planned, units_reviewed, state, model_profile, skill_commit, skill_version, created_at, finished_at)
        values ('acme/hub', 'staging', ${'a'.repeat(40)}, 'unit', 5000000, 420000,
          2, 1, 'budget_capped', 'audit_review', ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION},
          ${NOW}, ${NOW})
        returning id`;
      const [call] = await db<{ id: string }[]>`
        insert into model_calls (profile, purpose, router, requested_models, model_used, state,
          reserved_micros, cost_micros, cost_source, actor_kind, reserved_at, finished_at)
        values ('audit_review', 'deep_audit:unit:u001', 'pinned', array['anthropic/claude-opus-5.5'],
          'anthropic/claude-opus-5.5', 'settled', 350000, 220000, 'reported', 'system', ${NOW}, ${NOW})
        returning id`;
      const [verify] = await db<{ id: string }[]>`
        insert into model_calls (profile, purpose, router, requested_models, model_used, state,
          reserved_micros, cost_micros, cost_source, actor_kind, reserved_at, finished_at)
        values ('audit_review', 'deep_audit:verify', 'pinned', array['anthropic/claude-opus-5.5'],
          'anthropic/claude-opus-5.5', 'settled', 250000, 200000, 'reported', 'system', ${NOW}, ${NOW})
        returning id`;
      await db`
        insert into deep_audit_units (run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status, model_call_id, findings_count)
        values
          (${run!.id}, 'u001', ${db.json(['supabase/functions/share/index.ts'])}, 95, ${db.json(['verify_jwt_false'])}, ${'1'.repeat(64)}, 'reviewed', ${call!.id}, 2),
          (${run!.id}, 'u002', ${db.json(['src/format.ts'])}, 10, ${db.json(['never_reviewed'])}, ${'2'.repeat(64)}, 'skipped_budget', null, 0)`;
      await db`
        insert into deep_audit_findings (run_id, unit_id, finding_id, verdict, severity, confidence,
          title, file_path, evidence, model_call_id, verify_call_id, created_at)
        values
          (${run!.id}, 'u001', null, 'refuted', 'high', 'medium',
            'Refuted auth bypass', 'supabase/functions/share/index.ts',
            ${db.json({ verify_reason: 'RLS policy enforces ownership' })}, ${call!.id}, ${verify!.id}, ${NOW})`;

      const runsPage = z
        .object({
          items: z.array(
            z.object({
              id: z.guid(),
              state: z.string(),
              units_skipped_budget: z.int(),
              findings_refuted: z.int(),
            })
          ),
        })
        .parse(await invoke(ctxFor(db, member, NOW), 'deep_audit.runs', { repo: 'acme/hub' }));
      expect(runsPage.items).toHaveLength(1);
      expect(runsPage.items[0]).toMatchObject({
        id: run!.id,
        state: 'budget_capped',
        units_skipped_budget: 1,
        findings_refuted: 1,
      });

      const findingsPage = z
        .object({
          items: z.array(
            z.object({
              verdict: z.string(),
              finding_id: z.guid().nullable(),
              title: z.object({ untrusted: z.literal(true), text: z.string() }),
              file_path: z.object({ untrusted: z.literal(true), text: z.string() }),
              evidence: z.object({ untrusted: z.literal(true), text: z.string() }),
              model_call_id: z.guid(),
              verify_call_id: z.guid().nullable(),
            })
          ),
        })
        .parse(
          await invoke(ctxFor(db, member, NOW), 'deep_audit.findings', {
            run_id: run!.id,
            verdict: 'refuted',
          })
        );
      expect(findingsPage.items).toHaveLength(1);
      expect(findingsPage.items[0]).toMatchObject({
        verdict: 'refuted',
        finding_id: null,
        title: { untrusted: true, text: 'Refuted auth bypass' },
        file_path: { untrusted: true, text: 'supabase/functions/share/index.ts' },
        model_call_id: call!.id,
        verify_call_id: verify!.id,
      });
    }));

  it('rejects out-of-range pr_number, NUL/surrogate paths, and orphan scan_job dedupe collisions without orphaning runs', () =>
    withRuntimeTestDb(async (db) => {
      const { admin } = await setupAdmin(db);
      await db`
        insert into repos (name, url, branches, enabled)
        values ('acme/orphan', 'https://github.com/acme/orphan', ${['staging']}, true)`;

      // 32-bit PG int overflow must fail input validation (400), never Postgres 22003 (500).
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
          repo: 'acme/orphan',
          mode: 'diff',
          branch: 'fix/x',
          base_branch: 'staging',
          pr_number: 2_147_483_648,
          budget_micros: 1_000_000,
        }),
        'invalid_input'
      );

      // NUL byte and unpaired surrogate in scope/exclude/files[].path fail input validation.
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.plan', {
          repo: 'acme/orphan',
          files: [{ path: 'src/a\u0000b.ts', bytes: 100 }],
        }),
        'invalid_input'
      );
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
          repo: 'acme/orphan',
          scope: ['src/\ud800bad'],
        }),
        'invalid_input'
      );

      // Existing live scan_job with the same dedupe_key but no matching deep_audit_runs row returns
      // conflict and never inserts an orphaned deep_audit_runs row.
      await db`
        insert into scan_jobs (kind, payload, dedupe_key, state, priority, max_attempts, lease_seconds, created_at)
        values ('audit.unit_review', '{}'::jsonb, 'audit.unit_review:acme/orphan:staging',
                'queued', -20, 1, 900, ${NOW})`;
      await expectCode(
        invoke(ctxFor(db, admin, NOW), 'deep_audit.launch', {
          repo: 'acme/orphan',
          branch: 'staging',
          budget_micros: 1_000_000,
        }),
        'conflict'
      );
      expect(
        await db`select count(*)::int as n from deep_audit_runs where repo = 'acme/orphan'`
      ).toEqual([{ n: 0 }]);
    }));
});
