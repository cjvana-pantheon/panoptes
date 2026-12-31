// Remote CI gate policy CRUD, Risk Exception & VEX export, 3-tier budgeted PR audit admission,
// diff-hash caching, deduplication, and confirmed-only blocking verdict tests against real Postgres.
import { randomUUID } from 'node:crypto';
import {
  DEEP_AUDIT_SKILL_COMMIT,
  DEEP_AUDIT_SKILL_VERSION,
  computeAuditDiffHash,
} from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  ciGateAuditRequest,
  ciGateAuditStatus,
  ciGatePolicyGet,
  ciGatePolicyList,
  ciGatePolicySet,
} from './ci-gate.js';
import { type Actor, exposedOverMcp } from './define.js';
import { fileFinding, invoke, mcpTools, repositoryAsset } from './index.js';
import { AUDIT_DIFF_REVIEW, INVENTORY_SYNC, enqueueScanJob } from './scan-queue.js';
import { NOW, auditRows, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

async function setupActors(db: Sql) {
  const adminId = await insertAccount(db, { role: 'admin' });
  const memberId = await insertAccount(db, { role: 'member' });
  const admin: Actor = { kind: 'account', id: adminId, scopes: ['admin'] };
  const member: Actor = { kind: 'account', id: memberId, scopes: ['read', 'triage', 'run'] };
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: adminId });
  const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: adminId });
  const runToken = tokenActor(randomUUID(), ['run'], { ownerAccountId: adminId });

  await invoke(ctxFor(db, admin, NOW), 'repos.add', {
    name: 'acme/app',
    url: 'https://github.com/acme/app',
    branches: ['main', 'staging'],
  });
  return { admin, member, adminToken, readToken, runToken };
}

async function enableModels(
  db: Sql,
  admin: Actor,
  caps: { monthly?: number; daily?: number } = {}
) {
  const current = z
    .object({ revision: z.int() })
    .parse(await invoke(ctxFor(db, admin, NOW), 'models.settings_get', {}));
  await invoke(ctxFor(db, admin, NOW), 'models.settings_set', {
    revision: current.revision,
    enabled: true,
    monthly_cap_micros: caps.monthly ?? 100_000_000,
    daily_cap_micros: caps.daily ?? 10_000_000,
  });
}

async function insertModelCall(
  db: Sql,
  costMicros: number,
  reservedAt: Date = NOW
): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into model_calls (
      provider, profile, purpose, router, requested_models,
      state, reserved_micros, cost_micros, cost_source, actor_kind, reserved_at, finished_at
    )
    values (
      'openrouter', 'audit_review', 'deep_audit:diff', 'pinned',
      array['anthropic/claude-opus-5.5'],
      'settled', ${costMicros}, ${costMicros}, 'reported', 'system',
      ${reservedAt}, ${reservedAt}
    )
    returning id`;
  return row!.id;
}

describe('ci_gate capabilities', () => {
  it('enforces MCP exposure and scope boundaries across all five capabilities', () => {
    expect(exposedOverMcp(ciGatePolicyList)).toBe(true);
    expect(exposedOverMcp(ciGatePolicyGet)).toBe(true);
    expect(exposedOverMcp(ciGateAuditRequest)).toBe(true);
    expect(exposedOverMcp(ciGateAuditStatus)).toBe(true);
    expect(exposedOverMcp(ciGatePolicySet)).toBe(false);
    expect(ciGatePolicySet.accountOnly).toBe(true);
    expect(ciGatePolicySet.mcp).toBe(false);
    expect(mcpTools.has('ci_gate_policy_list')).toBe(true);
    expect(mcpTools.has('ci_gate_policy_get')).toBe(true);
    expect(mcpTools.has('ci_gate_audit_request')).toBe(true);
    expect(mcpTools.has('ci_gate_audit_status')).toBe(true);
    expect(mcpTools.has('ci_gate_policy_set')).toBe(false);
  });

  it('supports policy CRUD, desk-wide default inheritance, audit events, Risk Exceptions, and VEX export', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, adminToken, readToken, runToken } = await setupActors(db);

      // Members and API tokens cannot write policies.
      await expectCode(
        invoke(ctxFor(db, member, NOW), 'ci_gate.policy_set', { repo: '*', fail_on: 'critical' }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, adminToken, NOW), 'ci_gate.policy_set', {
          repo: '*',
          fail_on: 'critical',
        }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(db, runToken, NOW), 'ci_gate.policy_set', { repo: '*', fail_on: 'critical' }),
        'forbidden'
      );

      // Read token and member can list policies; run token can call policy_get.
      const initialList = ciGatePolicyList.output.parse(
        await invoke(ctxFor(db, readToken, NOW), 'ci_gate.policy_list', {})
      );
      expect(initialList.default_policy.repo).toBe('*');
      expect(initialList.default_policy.llm_audit_mode).toBe('off');
      expect(initialList.policies).toEqual([]);
      expect(initialList.model_ready).toBe(false);
      expect(initialList.skill_version).toBe(DEEP_AUDIT_SKILL_VERSION);
      expect(initialList.skill_commit).toBe(DEEP_AUDIT_SKILL_COMMIT);

      // Seed active unexpired exception, expired exception, revoked exception, other-repo exception,
      // and active vs revoked VEX not_affected statements.
      await db.begin(async (tx) => {
        const appAsset = await repositoryAsset(tx, 'acme/app', NOW);
        const otherAsset = await repositoryAsset(tx, 'acme/other', NOW);
        const fActive = (
          await fileFinding(tx, NOW, {
            source: 'scanner',
            rule_id: 'opengrep.jwt-none',
            asset_key: appAsset.key,
            severity: 'high',
            title: 'Active excepted finding',
            anchor: 'src/auth.ts:12',
            location: { path: 'src/auth.ts', start_line: 12 },
          })
        ).filed;
        const fExpired = (
          await fileFinding(tx, NOW, {
            source: 'scanner',
            rule_id: 'opengrep.expired-rule',
            asset_key: appAsset.key,
            severity: 'medium',
            title: 'Expired excepted finding',
            anchor: 'src/old.ts:4',
            location: { file: 'src/old.ts', line: 4 },
          })
        ).filed;
        const fRevoked = (
          await fileFinding(tx, NOW, {
            source: 'scanner',
            rule_id: 'opengrep.revoked-rule',
            asset_key: appAsset.key,
            severity: 'medium',
            title: 'Revoked excepted finding',
            anchor: 'src/rev.ts:4',
            location: { path: 'src/rev.ts' },
          })
        ).filed;
        const fOther = (
          await fileFinding(tx, NOW, {
            source: 'scanner',
            rule_id: 'opengrep.other-rule',
            asset_key: otherAsset.key,
            severity: 'high',
            title: 'Other repo excepted finding',
            anchor: 'src/other.ts:9',
            location: { path: 'src/other.ts' },
          })
        ).filed;

        const future = new Date(NOW.getTime() + 14 * 86_400_000);
        const pastDecided = new Date(NOW.getTime() - 8 * 86_400_000);
        const pastExpired = new Date(NOW.getTime() - 86_400_000);
        const adminId = admin.kind === 'account' ? admin.id : null;
        await tx`
          insert into workflow_exceptions (
            finding_id, state, initial_status, severity, reason, days,
            requested_at, requested_by_account_id, reviewed_by_account_id,
            decided_at, review_note, expires_at
          )
          values
            (${fActive.id}, 'approved', 'open', 'high', 'Compensating WAF active', 14,
             ${NOW}, ${adminId}, ${adminId}, ${NOW}, 'Approved', ${future}),
            (${fExpired.id}, 'approved', 'open', 'medium', 'Expired window', 7,
             ${pastDecided}, ${adminId}, ${adminId}, ${pastDecided}, 'Approved', ${pastExpired}),
            (${fOther.id}, 'approved', 'open', 'high', 'Other repo exception', 14,
             ${NOW}, ${adminId}, ${adminId}, ${NOW}, 'Approved', ${future})`;
        await tx`
          insert into workflow_exceptions (
            finding_id, state, initial_status, severity, reason, days,
            requested_at, requested_by_account_id, reviewed_by_account_id,
            decided_at, review_note, expires_at,
            revoked_by_account_id, revoked_at, revocation_note
          )
          values (
            ${fRevoked.id}, 'revoked', 'open', 'medium', 'Revoked early', 14,
            ${NOW}, ${adminId}, ${adminId}, ${NOW}, 'Approved', ${future},
            ${adminId}, ${NOW}, 'Fixed early'
          )`;

        await tx`
          insert into vex_statements (
            format, document_id, author, issued_at, vuln_id, product_id, status, justification
          )
          values
            ('openvex', 'doc-1', 'Vendor', ${NOW}, 'cve-2026-1001', 'pkg:npm/a@1', 'not_affected', 'component_not_present'),
            ('openvex', 'doc-2', 'Vendor', ${NOW}, 'GHSA-aaaa-bbbb-cccc', 'pkg:npm/b@1', 'not_affected', 'vulnerable_code_not_in_execute_path'),
            ('openvex', 'doc-3', 'Vendor', ${NOW}, 'CVE-2026-2002', 'pkg:npm/c@1', 'affected', null)`;
        await tx`
          insert into vex_statements (
            format, document_id, author, issued_at, vuln_id, product_id, status, justification,
            revoked_at, revocation_reason
          )
          values (
            'openvex', 'doc-4', 'Vendor', ${NOW}, 'CVE-2026-9999', 'pkg:npm/d@1', 'not_affected',
            'component_not_present', ${NOW}, 'Superseded'
          )`;
      });

      // Single run-scoped CI token pulls effective policy (inherited from '*'), active exceptions, and VEX IDs.
      const inheritedGet = ciGatePolicyGet.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.policy_get', { repo: 'acme/app' })
      );
      expect(inheritedGet.inherited_from_default).toBe(true);
      expect(inheritedGet.policy.repo).toBe('*');
      expect(inheritedGet.active_exceptions).toHaveLength(1);
      expect(inheritedGet.active_exceptions[0]).toMatchObject({
        rule_id: 'opengrep.jwt-none',
        path: 'src/auth.ts',
        reason: 'Compensating WAF active',
      });
      expect(inheritedGet.vex_not_affected_ids).toEqual(['CVE-2026-1001', 'GHSA-AAAA-BBBB-CCCC']);

      // Admin updates desk default and creates a per-repo override.
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: '*',
        fail_on: 'critical',
        llm_audit_mode: 'manual_label',
      });
      const repoPolicy = ciGatePolicySet.output.parse(
        await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
          repo: 'acme/app',
          llm_audit_mode: 'risk_triggered',
          honor_risk_exceptions: false,
          honor_vex_not_affected: true,
          llm_audit_per_pr_budget_micros: 750_000,
          llm_audit_monthly_budget_micros: 5_000_000,
          llm_audit_block_on: 'confirmed_high_critical',
        })
      );
      expect(repoPolicy.repo).toBe('acme/app');
      expect(repoPolicy.fail_on).toBe('critical'); // inherited from updated '*' default
      expect(repoPolicy.llm_audit_mode).toBe('risk_triggered');
      expect(repoPolicy.llm_audit_per_pr_budget_micros).toBe(750_000);

      // Verify ci_gate.policy_updated audit events were recorded.
      const logs = await auditRows(db);
      expect(logs.some((entry) => entry.capability === 'ci_gate.policy_updated')).toBe(true);

      // policy_get now returns non-inherited repo policy and honors honor_risk_exceptions = false.
      const customGet = ciGatePolicyGet.output.parse(
        await invoke(ctxFor(db, member, NOW), 'ci_gate.policy_get', { repo: 'acme/app' })
      );
      expect(customGet.inherited_from_default).toBe(false);
      expect(customGet.policy.repo).toBe('acme/app');
      expect(customGet.policy.honor_vex_not_affected).toBe(true);
      expect(customGet.active_exceptions).toEqual([]);
      expect(customGet.vex_not_affected_ids).toEqual(['CVE-2026-1001', 'GHSA-AAAA-BBBB-CCCC']);

      // policy_list separates default_policy from repo overrides.
      const afterList = ciGatePolicyList.output.parse(
        await invoke(ctxFor(db, member, NOW), 'ci_gate.policy_list', {})
      );
      expect(afterList.default_policy.fail_on).toBe('critical');
      expect(afterList.policies.map((p) => p.repo)).toEqual(['acme/app']);
    }));

  it('enforces policy authority, fork guard, diff-hash cache, 3-tier budgets, local $0 mode, dedupe, and narrow scan queue admission', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, runToken } = await setupActors(db);
      const diffHash1 = computeAuditDiffHash({
        repo: 'acme/app',
        base_sha: 'a'.repeat(40),
        head_sha: 'b'.repeat(40),
        diff_text: '+export const auth = () => true;\n',
      });

      // 1. Policy mode 'off' refuses EVEN when force_mode = 'request'.
      const offRes = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/auth',
          base_branch: 'main',
          changed_files: ['src/auth/login.ts'],
          has_risk_signal: true,
          force_mode: 'request',
        })
      );
      expect(offRes).toMatchObject({
        action: 'skipped',
        reason: 'mode_off',
        run_id: null,
        verdict: 'not_run',
      });

      // Enable risk_triggered policy (forks still disallowed by default).
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_mode: 'risk_triggered',
        llm_audit_per_pr_budget_micros: 600_000,
        llm_audit_monthly_budget_micros: 1_000_000,
        llm_audit_block_on: 'confirmed_high_critical',
        llm_audit_allow_forks: false,
      });

      // 2. Fork PR is strictly rejected EVEN with force_mode = 'request' and trigger label.
      const forkRes = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'fork/pr',
          base_branch: 'main',
          is_fork: true,
          pr_labels: ['panoptes-audit'],
          changed_files: ['src/auth/login.ts'],
          has_risk_signal: true,
          force_mode: 'request',
        })
      );
      expect(forkRes).toMatchObject({
        action: 'skipped',
        reason: 'fork_pr_disallowed',
        run_id: null,
        verdict: 'not_run',
      });

      // 3. Non-sensitive PR without risk signal skips under force_mode='policy'.
      const noRiskRes = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'docs/readme',
          base_branch: 'main',
          changed_files: ['README.md'],
          has_risk_signal: false,
        })
      );
      expect(noRiskRes).toMatchObject({ action: 'skipped', reason: 'risk_triggered_no_match' });

      // 4. Sensitive path hits model_disabled when model_settings.enabled = false.
      const disabledModelRes = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/auth',
          base_branch: 'main',
          changed_files: ['src/auth/login.ts'],
          diff_hash: diffHash1,
        })
      );
      expect(disabledModelRes).toMatchObject({
        action: 'skipped',
        reason: 'model_disabled',
        matched_paths: ['src/auth/login.ts'],
      });

      // Enable models with a desk cap of $2.00.
      await enableModels(db, admin, { monthly: 2_000_000, daily: 2_000_000 });

      // 5. Sensitive path request queues run + scan_job with run-scoped CI token!
      const queued = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/auth',
          base_branch: 'main',
          base_sha: 'a'.repeat(40),
          head_sha: 'b'.repeat(40),
          pr_number: 42,
          changed_files: ['src/auth/login.ts', 'README.md'],
          diff_hash: diffHash1,
          deterministic_summary: [
            {
              engine: 'opengrep',
              rule_id: 'ts.jwt.weak-secret',
              severity: 'medium',
              path: 'src/auth/login.ts',
              line: 14,
            },
          ],
        })
      );
      expect(queued).toMatchObject({
        action: 'queued',
        reason: 'risk_triggered_sensitive_paths',
        matched_paths: ['src/auth/login.ts'],
        verdict: 'pending',
        budget_micros: 600_000,
        spent_micros: 0,
      });
      expect(queued.run_id).toBeTruthy();

      // Verify scan_job was created with diff_hash and deterministic_summary.
      const jobs = await db<{ kind: string; payload: Record<string, unknown> }[]>`
        select kind, payload from scan_jobs`;
      expect(jobs).toHaveLength(1);
      expect(jobs[0]?.kind).toBe(AUDIT_DIFF_REVIEW);
      expect(jobs[0]?.payload).toMatchObject({
        run_id: queued.run_id,
        repo: 'acme/app',
        branch: 'feat/auth',
        base_branch: 'main',
        pr_number: 42,
        budget_micros: 600_000,
        diff_hash: diffHash1,
      });

      // 6. Repeating request while in-flight deduplicates to 'in_progress' without creating a second run.
      const deduped = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/auth',
          base_branch: 'main',
          pr_number: 42,
          changed_files: ['src/auth/login.ts'],
          diff_hash: diffHash1,
        })
      );
      expect(deduped).toMatchObject({
        action: 'in_progress',
        run_id: queued.run_id,
        verdict: 'pending',
      });
      expect(await db`select id from deep_audit_runs`).toHaveLength(1);

      // 7. Mark the run 'done' with a confirmed high finding and $0.45 spent -> same diff_hash returns cached at $0!
      const callId = await insertModelCall(db, 450_000);
      await db`
        update deep_audit_runs
        set state = 'done', spent_micros = 450000, finished_at = ${NOW}
        where id = ${queued.run_id}::uuid`;
      await db`
        update scan_jobs set state = 'done', finished_at = ${NOW}`;
      await db`
        insert into deep_audit_units (run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status)
        values (${queued.run_id}::uuid, 'diff', '["src/auth/login.ts"]'::jsonb, 90, '["auth"]'::jsonb, ${'c'.repeat(64)}, 'reviewed')`;
      await db`
        insert into deep_audit_findings (
          run_id, unit_id, verdict, severity, confidence, title, file_path, evidence, model_call_id
        )
        values (
          ${queued.run_id}::uuid, 'diff', 'confirmed', 'high', 'high',
          'Missing tenant ownership check on login handoff',
          'src/auth/login.ts',
          '{"line":28,"category":"idor","verify_reason":"Caller controls tenant_id without membership check."}'::jsonb,
          ${callId}::uuid
        )`;

      const cached = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/auth',
          base_branch: 'main',
          pr_number: 42,
          changed_files: ['src/auth/login.ts'],
          diff_hash: diffHash1,
        })
      );
      expect(cached).toMatchObject({
        action: 'cached',
        reason: 'diff_hash_cache_hit',
        run_id: queued.run_id,
        verdict: 'fail',
        spent_micros: 0,
        monthly_spent_micros: 450_000,
        confirmed_count: 1,
      });
      expect(cached.findings).toHaveLength(1);
      expect(cached.findings[0]).toMatchObject({
        verdict: 'confirmed',
        severity: 'high',
        line: 28,
        category: 'idor',
      });

      // 8. Next PR is clamped by repo monthly remaining ($1.00 - $0.45 = $0.55 < $0.60 per-PR cap).
      const diffHash2 = computeAuditDiffHash({
        repo: 'acme/app',
        base_sha: 'a'.repeat(40),
        head_sha: 'd'.repeat(40),
        diff_text: '+export const billing = () => true;\n',
      });
      const clamped = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/billing',
          base_branch: 'main',
          pr_number: 43,
          changed_files: ['src/billing/charge.ts'],
          diff_hash: diffHash2,
        })
      );
      expect(clamped).toMatchObject({
        action: 'queued',
        budget_micros: 550_000,
        monthly_spent_micros: 450_000,
      });

      // Complete run #2 at $0.55 -> repo monthly cap ($1.00) is now exhausted!
      await db`
        update deep_audit_runs
        set state = 'done', spent_micros = 550000, finished_at = ${NOW}
        where id = ${clamped.run_id}::uuid`;
      await db`update scan_jobs set state = 'done', finished_at = ${NOW}`;

      const diffHash3 = computeAuditDiffHash({
        repo: 'acme/app',
        base_sha: 'a'.repeat(40),
        head_sha: 'e'.repeat(40),
        diff_text: '+export const rbac = () => true;\n',
      });
      const repoExhausted = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/rbac',
          base_branch: 'main',
          pr_number: 44,
          changed_files: ['src/rbac/guard.ts'],
          diff_hash: diffHash3,
        })
      );
      expect(repoExhausted).toMatchObject({
        action: 'budget_exhausted',
        reason: 'repo_monthly_budget_exhausted',
        verdict: 'budget_capped',
        run_id: null,
        monthly_spent_micros: 1_000_000,
      });

      // 9. Raise repo monthly cap, exhaust desk monthly cap via model_calls -> desk_monthly_budget_exhausted.
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_monthly_budget_micros: 10_000_000,
      });
      await insertModelCall(db, 1_550_000); // total desk model_calls = 450k + 1.55M = 2.0M == desk cap
      const deskExhausted = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/rbac',
          base_branch: 'main',
          pr_number: 44,
          changed_files: ['src/rbac/guard.ts'],
          diff_hash: diffHash3,
        })
      );
      expect(deskExhausted).toMatchObject({
        action: 'budget_exhausted',
        reason: 'desk_monthly_budget_exhausted',
        verdict: 'budget_capped',
      });

      // 10. Zero per-PR cap is rejected on paid provider, but ALLOWED for $0 local ollama/llamacpp!
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_per_pr_budget_micros: 0,
      });
      const paidZero = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/local',
          base_branch: 'main',
          pr_number: 45,
          changed_files: ['src/auth/local.ts'],
        })
      );
      expect(paidZero).toMatchObject({
        action: 'budget_exhausted',
        reason: 'per_pr_budget_zero',
      });

      await db`update model_settings set active_provider = 'llamacpp'`;
      const localZero = ciGateAuditRequest.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
          repo: 'acme/app',
          branch: 'feat/local',
          base_branch: 'main',
          pr_number: 45,
          changed_files: ['src/auth/local.ts'],
        })
      );
      expect(localZero).toMatchObject({
        action: 'queued',
        budget_micros: 0,
        verdict: 'pending',
      });

      // 11. Run-scoped token STILL cannot enqueue arbitrary scan kinds or un-admitted audit runs directly!
      await expectCode(
        enqueueScanJob(
          { db, actor: runToken, now: NOW },
          { kind: INVENTORY_SYNC, payload: { repo: 'acme/app', branch: 'main' } }
        ),
        'forbidden'
      );
      await expectCode(
        enqueueScanJob(
          { db, actor: runToken, now: NOW },
          { kind: AUDIT_DIFF_REVIEW, payload: { run_id: randomUUID(), repo: 'acme/app' } }
        ),
        'forbidden'
      );
    }));

  describe('binds an audit to the commit it reviewed', () => {
    const HEAD_1 = '1'.repeat(40);
    const HEAD_2 = '2'.repeat(40);
    const HASH_1 = 'a1'.repeat(32);
    const HASH_2 = 'b2'.repeat(32);
    const pullRequest = {
      repo: 'acme/app',
      branch: 'feat/auth',
      base_branch: 'main',
      pr_number: 42,
      changed_files: ['src/auth/login.ts'],
    };

    async function openGate(db: Sql) {
      const { admin, runToken } = await setupActors(db);
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_mode: 'risk_triggered',
        llm_audit_per_pr_budget_micros: 100_000,
        llm_audit_monthly_budget_micros: 5_000_000,
      });
      await enableModels(db, admin, { monthly: 5_000_000, daily: 5_000_000 });
      return async (input: Record<string, unknown>) =>
        ciGateAuditRequest.output.parse(
          await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_request', {
            ...pullRequest,
            ...input,
          })
        );
    }

    /** Finishes a run the way the scanner does: it records the commit it really checked out. */
    async function finish(db: Sql, runId: string | null, commit: string) {
      await db`
        update deep_audit_runs set state = 'done', commit = ${commit}, finished_at = ${NOW}
        where id = ${runId}::uuid`;
      await db`update scan_jobs set state = 'done', finished_at = ${NOW}`;
    }

    it('queues a run of its own for a new push while the last commit is still under review', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const first = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        const second = await request({ head_sha: HEAD_2, diff_hash: HASH_2 });

        expect(first.action).toBe('queued');
        expect(second.action).toBe('queued');
        expect(second.run_id).not.toBe(first.run_id);

        // Every run has a live job of its own, and that job names the commit to review.
        const jobs = await db<{ run_id: string; head_sha: string }[]>`
          select payload ->> 'run_id' as run_id, payload ->> 'head_sha' as head_sha
          from scan_jobs where state = 'queued' order by payload ->> 'head_sha'`;
        expect([...jobs]).toEqual([
          { run_id: first.run_id, head_sha: HEAD_1 },
          { run_id: second.run_id, head_sha: HEAD_2 },
        ]);

        // The same commit still shares one run.
        expect(await request({ head_sha: HEAD_2, diff_hash: HASH_2 })).toMatchObject({
          action: 'in_progress',
          run_id: second.run_id,
        });
        expect(await db`select id from scan_jobs`).toHaveLength(2);
      }));

    it('does not share a live run on the strength of the claimed diff hash', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const first = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        const second = await request({ head_sha: HEAD_2, diff_hash: HASH_1 });
        expect(second).toMatchObject({ action: 'queued' });
        expect(second.run_id).not.toBe(first.run_id);
      }));

    it('does not share a live run that compares the commit with another base branch', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const first = await request({ head_sha: HEAD_1, base_branch: 'feat/stacked' });
        const second = await request({ head_sha: HEAD_1 });
        expect(second).toMatchObject({ action: 'queued' });
        expect(second.run_id).not.toBe(first.run_id);
        expect(await db`select id from scan_jobs where state = 'queued'`).toHaveLength(2);
      }));

    it('serves a cached verdict at no cost for the commit the scanner reviewed', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const run = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        await finish(db, run.run_id, HEAD_1);
        expect(await request({ head_sha: HEAD_1, diff_hash: HASH_1 })).toMatchObject({
          action: 'cached',
          run_id: run.run_id,
          spent_micros: 0,
        });
      }));

    it('does not serve a cached verdict when the scanner reviewed another commit', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const run = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        await finish(db, run.run_id, HEAD_2);
        expect(await request({ head_sha: HEAD_1, diff_hash: HASH_1 })).toMatchObject({
          action: 'queued',
        });
        await db`update deep_audit_runs set state = 'failed' where state = 'queued'`;
        await db`update scan_jobs set state = 'done', finished_at = ${NOW}`;
        // A caller that names no commit gets no verdict of a run that reviewed the wrong one.
        expect(await request({ diff_hash: HASH_1 })).toMatchObject({ action: 'queued' });
      }));

    it('audits a commit again when the branch is moved back to it', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const first = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        await request({ head_sha: HEAD_2, diff_hash: HASH_2 });
        // The scanner found the second commit when it came to review the first, and stopped.
        await finish(db, first.run_id, HEAD_2);
        await db`update deep_audit_runs set state = 'failed' where id = ${first.run_id}::uuid`;

        const again = await request({ head_sha: HEAD_1, diff_hash: HASH_1 });
        expect(again).toMatchObject({ action: 'queued', verdict: 'pending' });
        expect(again.run_id).not.toBe(first.run_id);
      }));

    it('does not serve a cached verdict of a review against another base branch', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        const run = await request({
          head_sha: HEAD_1,
          diff_hash: HASH_1,
          base_branch: 'feat/stacked',
        });
        await finish(db, run.run_id, HEAD_1);
        expect(await request({ head_sha: HEAD_1, diff_hash: HASH_1 })).toMatchObject({
          action: 'queued',
        });
      }));

    it('lets a burst of pushes reserve the budget of one run, not of every queued one', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        // Room for two and a half runs of 100,000.
        await db`update ci_gate_policies set llm_audit_monthly_budget_micros = 250000`;
        const head = (n: number) => String(n).repeat(40);
        const runs = [];
        for (const n of [1, 2, 3, 4, 5]) runs.push(await request({ head_sha: head(n) }));
        expect(runs.map((run) => [run.action, run.budget_micros])).toEqual(
          runs.map(() => ['queued', 100_000])
        );

        // Another pull request sees one reservation for that branch, not five.
        const other = { branch: 'feat/other', pr_number: 43, head_sha: head(6) };
        expect(await request(other)).toMatchObject({ action: 'queued', budget_micros: 100_000 });

        // A run the scanner has started can spend, so it counts beside the queued ones.
        await db`update deep_audit_runs set state = 'running' where id = ${runs[0]!.run_id}::uuid`;
        expect(await request({ head_sha: head(7) })).toMatchObject({
          action: 'queued',
          budget_micros: 50_000,
        });
      }));

    it('counts every queued run that reviews the same commit', () =>
      withRuntimeTestDb(async (db) => {
        const request = await openGate(db);
        await db`update ci_gate_policies set llm_audit_monthly_budget_micros = 150000`;
        await request({ head_sha: HEAD_1, base_branch: 'feat/stacked' });
        // Both reviews of the tip will run, so the second gets what the first leaves.
        expect(await request({ head_sha: HEAD_1 })).toMatchObject({ budget_micros: 50_000 });
      }));

    it('reports the reviewed commit in ci_gate.audit_status', () =>
      withRuntimeTestDb(async (db) => {
        const { runToken } = await setupActors(db);
        const [run] = await db<{ id: string }[]>`
          insert into deep_audit_runs (
            repo, branch, commit, mode, budget_micros, state, skill_commit, skill_version
          )
          values ('acme/app', 'feat/auth', ${HEAD_1}, 'diff', 0, 'done',
            ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION})
          returning id`;
        expect(
          await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: run!.id })
        ).toMatchObject({ run_id: run!.id, commit: HEAD_1 });
      }));
  });

  it('computes accurate verdicts in ci_gate.audit_status across advisory, confirmed_critical, confirmed_high_critical, and budget_capped', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, runToken } = await setupActors(db);
      const callId = await insertModelCall(db, 120_000);

      const [run] = await db<{ id: string }[]>`
        insert into deep_audit_runs (
          repo, branch, mode, pr_number, budget_micros, spent_micros,
          state, skill_commit, skill_version, diff_hash, trigger_source, created_at, finished_at
        )
        values (
          'acme/app', 'feat/checkout', 'diff', 99, 500000, 120000,
          'done', ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION},
          ${'f'.repeat(64)}, 'ci_gate', ${NOW}, ${NOW}
        )
        returning id`;
      await db`
        insert into deep_audit_units (run_id, unit_id, files, risk_score, risk_reasons, blob_hash, status)
        values (${run!.id}::uuid, 'diff', '["src/billing.ts"]'::jsonb, 80, '["billing"]'::jsonb, ${'e'.repeat(64)}, 'reviewed')`;
      await db`
        insert into deep_audit_findings (
          run_id, unit_id, verdict, severity, confidence, title, file_path, evidence, model_call_id
        )
        values
          (${run!.id}::uuid, 'diff', 'confirmed', 'high', 'high', 'Price tampering via negative quantity', 'src/billing.ts', '{"line":41,"category":"business-logic","verify_reason":"Negative quantity bypasses total check."}'::jsonb, ${callId}::uuid),
          (${run!.id}::uuid, 'diff', 'primitive', 'critical', 'medium', 'Verbose error leak', 'src/billing.ts', '{"line":55,"category":"info-leak"}'::jsonb, ${callId}::uuid),
          (${run!.id}::uuid, 'diff', 'refuted', 'critical', 'low', 'False SQL injection', 'src/billing.ts', '{"line":12,"category":"sqli"}'::jsonb, ${callId}::uuid),
          (${run!.id}::uuid, 'diff', 'unclear', 'critical', 'low', 'External helper unchecked', 'src/billing.ts', '{"line":70,"category":"auth"}'::jsonb, ${callId}::uuid)`;

      // Default policy is 'advisory' -> confirmed high yields 'advisory', never 'fail'.
      const advisoryStatus = ciGateAuditStatus.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: run!.id })
      );
      expect(advisoryStatus).toMatchObject({
        run_id: run!.id,
        repo: 'acme/app',
        pr_number: 99,
        state: 'done',
        trigger_source: 'ci_gate',
        block_on: 'advisory',
        verdict: 'advisory',
        confirmed_count: 1,
        primitive_count: 1,
        refuted_count: 1,
        unclear_count: 1,
        spent_micros: 120_000,
        monthly_spent_micros: 120_000,
      });
      expect(advisoryStatus.findings[0]).toMatchObject({
        verdict: 'confirmed',
        severity: 'high',
        line: 41,
        category: 'business-logic',
        summary: 'Negative quantity bypasses total check.',
      });

      // Switch to confirmed_critical -> primitive/refuted/unclear criticals do NOT fail, confirmed high is 'advisory'.
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_block_on: 'confirmed_critical',
      });
      const critOnlyStatus = ciGateAuditStatus.output.parse(
        await invoke(ctxFor(db, member, NOW), 'ci_gate.audit_status', { run_id: run!.id })
      );
      expect(critOnlyStatus.verdict).toBe('advisory');

      // Switch to confirmed_high_critical -> confirmed high NOW produces 'fail'!
      await invoke(ctxFor(db, admin, NOW), 'ci_gate.policy_set', {
        repo: 'acme/app',
        llm_audit_block_on: 'confirmed_high_critical',
      });
      const highCritStatus = ciGateAuditStatus.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: run!.id })
      );
      expect(highCritStatus.verdict).toBe('fail');

      // Even if state is 'budget_capped', an already-verified confirmed high finding STILL fails!
      await db`update deep_audit_runs set state = 'budget_capped' where id = ${run!.id}::uuid`;
      const cappedWithConfirmed = ciGateAuditStatus.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: run!.id })
      );
      expect(cappedWithConfirmed.verdict).toBe('fail');

      // A budget_capped run with zero confirmed blocking findings returns 'budget_capped' (never 'fail').
      const [cappedRun] = await db<{ id: string }[]>`
        insert into deep_audit_runs (
          repo, branch, mode, budget_micros, spent_micros,
          state, skill_commit, skill_version, trigger_source, created_at, finished_at
        )
        values (
          'acme/app', 'feat/capped', 'diff', 100000, 100000,
          'budget_capped', ${DEEP_AUDIT_SKILL_COMMIT}, ${DEEP_AUDIT_SKILL_VERSION},
          'ci_gate', ${NOW}, ${NOW}
        )
        returning id`;
      const cappedClean = ciGateAuditStatus.output.parse(
        await invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: cappedRun!.id })
      );
      expect(cappedClean.verdict).toBe('budget_capped');

      // Unknown run_id returns not_found.
      await expectCode(
        invoke(ctxFor(db, runToken, NOW), 'ci_gate.audit_status', { run_id: randomUUID() }),
        'not_found'
      );
    }));

  it('hands a CI run the license policy and only the ignore rules in force for its repository', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, runToken } = await setupActors(db);
      const policyGet = async () =>
        ciGatePolicyGet.output.parse(
          await invoke(ctxFor(db, runToken, NOW), 'ci_gate.policy_get', { repo: 'acme/app' })
        );
      expect(await policyGet()).toMatchObject({
        license_policy: {
          source: 'built_in',
          distribution_context: 'distributed_customer',
          tier_actions: { strong_copyleft: 'deny', weak_copyleft: 'warn', unknown: 'warn' },
        },
        license_ignore_rules: [],
      });

      await invoke(ctxFor(db, admin, NOW), 'licenses.policy_upsert', {
        scope_kind: 'repo',
        scope_target: 'Acme/App',
        distribution_context: 'saas_internal',
        unknown_action: 'deny',
        deny_licenses: ['MPL-2.0'],
        first_party_packages: ['@acme/*'],
      });
      for (const rule of [
        { package_pattern: 'everywhere' },
        { package_pattern: 'here', repo_pattern: 'acme/*' },
        { package_pattern: 'elsewhere', repo_pattern: 'other/*' },
        { package_pattern: 'image-only', target_stage: 'runtime' },
        { package_pattern: 'ended', expires_at: new Date(NOW.getTime() + 1_000).toISOString() },
      ]) {
        await invoke(ctxFor(db, admin, NOW), 'licenses.ignore_upsert', {
          ...rule,
          rationale: 'Internal review note',
        });
      }
      const later = new Date(NOW.getTime() + 60_000);
      const bundle = (await invoke(ctxFor(db, runToken, later), 'ci_gate.policy_get', {
        repo: 'acme/app',
      })) as {
        license_policy: unknown;
        license_ignore_rules: { package_pattern: string }[];
      };
      expect(bundle.license_policy).toMatchObject({
        source: 'repo',
        distribution_context: 'saas_internal',
        tier_actions: { strong_copyleft: 'allow', unknown: 'deny' },
        deny_licenses: ['MPL-2.0'],
        first_party_packages: ['@acme/*'],
      });
      expect(bundle.license_ignore_rules.map((rule) => rule.package_pattern).sort()).toEqual([
        'everywhere',
        'here',
      ]);
      expect(JSON.stringify(bundle.license_ignore_rules)).not.toContain('Internal review note');
    }));
});
