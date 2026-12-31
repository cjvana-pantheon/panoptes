import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { assetsCapabilities } from './assets.js';
import { type Actor, exposedOverMcp } from './define.js';
import { findingsCapabilities } from './findings.js';
import { mcpTools, registry } from './index.js';
import { invokeWith } from './invoke.js';
import {
  findingsWafSimulate,
  findingsWafSuggest,
  mitigationsCapabilities,
  mitigationsConsolidatePreview,
  mitigationsCreate,
  mitigationsList,
  mitigationsRecordCheck,
  mitigationsTelemetry,
  mitigationsUpdateMode,
} from './mitigations.js';
import { remediationFollowupsCapabilities } from './remediation-followups.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const catalog = [
  ...assetsCapabilities,
  ...findingsCapabilities,
  ...mitigationsCapabilities,
  ...remediationFollowupsCapabilities,
];

const MS_PER_HOUR = 3_600_000;
const MS_PER_DAY = 86_400_000;

function hoursFromNow(hours: number): Date {
  return new Date(NOW.getTime() + hours * MS_PER_HOUR);
}

function daysFromNow(days: number): Date {
  return new Date(NOW.getTime() + days * MS_PER_DAY);
}

async function setupFixture(db: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(db), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['triage', 'read'],
  };
  const viewer: Actor = {
    kind: 'account',
    id: await insertAccount(db, { role: 'member' }),
    scopes: ['read'],
  };
  const call = (name: string, args: object = {}, actor: Actor = admin, at: Date = NOW) =>
    invokeWith(catalog, ctxFor(db, actor, at), name, args);

  await call('assets.upsert', {
    kind: 'repo',
    key: 'repo:northwind/ledger-api',
    name: 'northwind/ledger-api',
  });

  const sqli = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:northwind/ledger-api',
        rule_id: 'opengrep:sql-injection',
        severity: 'high',
        title: 'Unsanitized SQL query in order lookup endpoint',
        description:
          'SQL injection via query parameter order_id on GET /api/v1/user_orders at api.northwind.example.com',
        location: {
          path: 'apps/api/src/routes/orders.ts',
          route: '/api/v1/user_orders',
          method: 'GET',
          parameter: 'order_id',
        },
        evidence: {
          hostname: 'api.northwind.example.com',
          http_method: 'GET',
          route_path: '/api/v1/user_orders',
          parameter: 'order_id',
        },
      },
      SYSTEM
    )
  );

  const criticalSqli = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:northwind/ledger-api',
        rule_id: 'opengrep:sql-injection',
        anchor: 'critical-checkout',
        severity: 'critical',
        title: 'Critical SQL injection in checkout handler',
        location: {
          path: 'apps/api/src/routes/checkout.ts',
          route: '/api/v1/checkout',
          method: 'POST',
          parameter: 'coupon_code',
        },
      },
      SYSTEM
    )
  );

  const leakedSecret = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:northwind/ledger-api',
        rule_id: 'gitleaks:generic-api-key',
        severity: 'critical',
        title: 'Exposed signing credential in repository config',
        location: { path: 'config/env.sample' },
      },
      SYSTEM
    )
  );

  return {
    admin,
    member,
    viewer,
    call,
    sqliId: sqli.id,
    criticalSqliId: criticalSqli.id,
    leakedSecretId: leakedSecret.id,
  };
}

describe('findings.waf_suggest', () => {
  it('returns deterministic 7-provider temporary WAF rules and follow-up blueprint for web findings, and honest non-applicable guidance for leaked secrets', () =>
    withRuntimeTestDb(async (db) => {
      const { viewer, call, sqliId, leakedSecretId } = await setupFixture(db);

      const webSuggestion = findingsWafSuggest.output.parse(
        await call('findings.waf_suggest', { finding_id: sqliId }, viewer)
      );
      expect(webSuggestion.finding_id).toBe(sqliId);
      expect(webSuggestion.finding_title).toEqual({
        text: 'Unsanitized SQL query in order lookup endpoint',
        untrusted: true,
      });
      expect(webSuggestion.classification).toBe('temporary_mitigation');
      expect(webSuggestion.is_remediation).toBe(false);
      expect(webSuggestion.remediation_required).toBe(true);
      expect(webSuggestion.waf_applicable).toBe(true);
      expect(webSuggestion.attack_class).toBe('sql_injection');
      expect(webSuggestion.recommended_ttl_days).toBe(14);
      expect(webSuggestion.max_ttl_days).toBe(60);
      expect(webSuggestion.extracted_context.route_path).toEqual({
        text: '/api/v1/user_orders',
        untrusted: true,
      });
      expect(webSuggestion.extracted_context.http_method).toBe('GET');
      expect(webSuggestion.extracted_context.parameter_name).toEqual({
        text: 'order_id',
        untrusted: true,
      });
      expect(webSuggestion.rules.map((r) => r.provider)).toEqual([
        'cloudflare',
        'aws_waf',
        'modsecurity',
        'nginx',
        'cloud_armor',
        'fastly',
        'envoy',
      ]);
      for (const rule of webSuggestion.rules) {
        expect(rule.rule_name.untrusted).toBe(true);
        expect(rule.target_scope.untrusted).toBe(true);
        expect(rule.audit_expression.untrusted).toBe(true);
        expect(rule.enforce_expression.untrusted).toBe(true);
        expect(rule.false_positive_notes.length).toBeGreaterThan(0);
        expect(rule.coverage_gaps.length).toBeGreaterThan(0);
        expect(rule.rollout_steps.length).toBeGreaterThan(0);
        expect(rule.rollback_guidance.length).toBeGreaterThan(0);
      }
      expect(webSuggestion.recommended_followup.title.untrusted).toBe(true);
      expect(webSuggestion.recommended_followup.waf_cleanup_required).toBe(true);

      const secretSuggestion = findingsWafSuggest.output.parse(
        await call('findings.waf_suggest', { finding_id: leakedSecretId }, viewer)
      );
      expect(secretSuggestion.waf_applicable).toBe(false);
      expect(secretSuggestion.attack_class).toBeNull();
      expect(secretSuggestion.rules).toEqual([]);
      expect(secretSuggestion.applicability_reason.length).toBeGreaterThan(10);
      expect(secretSuggestion.recommended_followup.remediation_kind).toBe('secret_rotation');
      expect(secretSuggestion.recommended_followup.waf_cleanup_required).toBe(false);

      await expectCode(
        call('findings.waf_suggest', { finding_id: randomUUID() }, viewer),
        'not_found'
      );
    }));
});

describe('mitigations.create, mitigations.list, and mitigations.update_mode', () => {
  it('atomically pairs a mandatory follow-up, enforces TTL ceilings, and NEVER alters finding status or SLA clocks', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, viewer, call, sqliId, criticalSqliId } = await setupFixture(db);

      const [beforeFinding] = await db<{ status: string; resolved_at: Date | null }[]>`
        select status, resolved_at from findings where id = ${sqliId}::uuid`;
      const [beforeTicket] = await db<{ due_at: Date | null }[]>`
        select due_at from workflow_tickets where kind = 'finding' and id = ${sqliId}::uuid`;

      // Read-only viewer cannot create mitigations.
      await expectCode(
        call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_sqli_orders_audit',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
          },
          viewer
        ),
        'forbidden'
      );

      // Severity TTL ceilings: critical <= 30d, high <= 60d.
      await expectCode(
        call(
          'mitigations.create',
          {
            finding_id: criticalSqliId,
            provider: 'cloudflare',
            rule_name: 'cf_sqli_checkout_too_long',
            rule_expression: '(http.request.uri.path eq "/api/v1/checkout")',
            target_scope: 'POST /api/v1/checkout',
            ttl_days: 31,
          },
          member
        ),
        'invalid_input'
      );
      await expectCode(
        call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_sqli_orders_too_long',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 61,
          },
          member
        ),
        'invalid_input'
      );

      // Control characters in single-line columns are rejected cleanly as invalid_input.
      await expectCode(
        call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'bad\nrule',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
          },
          member
        ),
        'invalid_input'
      );

      // Atomic creation with paired remediation follow-up + overrides.
      const created = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_sqli_orders_temp',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            false_positive_risk: 'low',
            coverage_gaps: ['Does not fix SQL string concatenation in backend service.'],
            rollout_notes: 'Start in log mode for 24h before promoting.',
            deployed_reference: 'cf-rule-1001',
            ttl_days: 14,
            followup: {
              priority: 'p0_immediate',
              owner_account_id: member.id,
              due_days: 7,
              tracking_ref: 'SEC-401',
            },
          },
          member
        )
      );

      expect(created.classification).toBe('temporary_mitigation');
      expect(created.is_remediation).toBe(false);
      expect(created.followup_created).toBe(true);
      expect(created.mitigation.rule_mode).toBe('audit_only');
      expect(created.mitigation.deployed_at).toEqual(NOW);
      expect(created.mitigation.expires_at).toEqual(daysFromNow(14));
      expect(created.mitigation.paired_followup_id).toBe(created.followup_id);
      expect(created.mitigation.paired_followup_status).toBe('open');
      expect(created.mitigation.coverage_gaps).toEqual([
        { text: 'Does not fix SQL string concatenation in backend service.', untrusted: true },
      ]);

      // Non-negotiable invariant: finding status, resolved_at, and SLA deadline are unchanged!
      const [afterCreateFinding] = await db<{ status: string; resolved_at: Date | null }[]>`
        select status, resolved_at from findings where id = ${sqliId}::uuid`;
      const [afterCreateTicket] = await db<{ due_at: Date | null }[]>`
        select due_at from workflow_tickets where kind = 'finding' and id = ${sqliId}::uuid`;
      expect(afterCreateFinding).toEqual(beforeFinding);
      expect(afterCreateTicket).toEqual(beforeTicket);

      // Finding comment documents temporary mitigation framing + paired follow-up ID.
      const comments = await db<{ body: string }[]>`
        select body from finding_comments where finding_id = ${sqliId}::uuid order by created_at asc`;
      expect(comments.some((c) => c.body.includes(created.followup_id))).toBe(true);
      expect(comments.some((c) => c.body.includes('Temporary mitigation only'))).toBe(true);

      // Linking an existing open follow-up on the same finding reuses it without creating a duplicate.
      const second = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'aws_waf',
            rule_name: 'aws_sqli_orders_temp',
            rule_expression: '{"Name":"aws_sqli_orders_temp"}',
            rule_mode: 'suggested',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 10,
            existing_followup_id: created.followup_id,
          },
          admin
        )
      );
      expect(second.followup_created).toBe(false);
      expect(second.followup_id).toBe(created.followup_id);
      expect(second.mitigation.deployed_at).toBeNull();

      // Reject linking a follow-up from a different finding.
      await expectCode(
        call(
          'mitigations.create',
          {
            finding_id: criticalSqliId,
            provider: 'nginx',
            rule_name: 'nginx_cross_finding',
            rule_expression: 'if ($args ~* "union") { return 403; }',
            target_scope: 'POST /api/v1/checkout',
            ttl_days: 7,
            existing_followup_id: created.followup_id,
          },
          admin
        ),
        'invalid_input'
      );

      // Promote suggested -> enforcing yields direct-enforcement warning, sets deployed_at, and STILL
      // leaves finding status and SLA clock untouched!
      const promoted = mitigationsUpdateMode.output.parse(
        await call(
          'mitigations.update_mode',
          {
            id: second.mitigation.id,
            rule_mode: 'enforcing',
            deployed_reference: 'aws-waf-2002',
          },
          admin,
          hoursFromNow(2)
        )
      );
      expect(promoted.warning).toContain('audit_only');
      expect(promoted.mitigation.rule_mode).toBe('enforcing');
      expect(promoted.mitigation.deployed_at).toEqual(hoursFromNow(2));

      const [afterEnforceFinding] = await db<{ status: string; resolved_at: Date | null }[]>`
        select status, resolved_at from findings where id = ${sqliId}::uuid`;
      const [afterEnforceTicket] = await db<{ due_at: Date | null }[]>`
        select due_at from workflow_tickets where kind = 'finding' and id = ${sqliId}::uuid`;
      expect(afterEnforceFinding).toEqual(beforeFinding);
      expect(afterEnforceTicket).toEqual(beforeTicket);

      // List filtering and expiring_soon calculation at day 12 (2d left on first, expired on second).
      const atDay12 = mitigationsList.output.parse(
        await call(
          'mitigations.list',
          { finding_id: sqliId, active_only: true },
          viewer,
          daysFromNow(12)
        )
      );
      expect(atDay12.items).toHaveLength(2);
      expect(atDay12.active_count).toBe(2);
      expect(atDay12.expiring_soon_count).toBe(1);
      const firstView = atDay12.items.find((i) => i.id === created.mitigation.id)!;
      const secondView = atDay12.items.find((i) => i.id === second.mitigation.id)!;
      expect(firstView.expiring_soon).toBe(true);
      expect(firstView.expired).toBe(false);
      expect(secondView.expired).toBe(true);
      expect(secondView.expiring_soon).toBe(false);

      // Marking finding fixed triggers waf_cleanup_needed = true on active mitigations.
      await call(
        'findings.triage',
        { id: sqliId, status: 'fixed', reason: 'Parameterized SQL query shipped in PR #88' },
        admin,
        daysFromNow(3)
      );
      const afterFixedList = mitigationsList.output.parse(
        await call('mitigations.list', { finding_id: sqliId }, viewer, daysFromNow(3))
      );
      expect(afterFixedList.cleanup_needed_count).toBe(2);
      expect(afterFixedList.items.every((i) => i.waf_cleanup_needed)).toBe(true);

      // Retiring requires retirement_reason.
      await expectCode(
        call(
          'mitigations.update_mode',
          { id: created.mitigation.id, rule_mode: 'retired' },
          admin,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // Retire first mitigation: second is still active, so follow-up waf_cleanup_required stays true.
      await call(
        'mitigations.update_mode',
        {
          id: created.mitigation.id,
          rule_mode: 'retired',
          retirement_reason: 'Removed Cloudflare rule after PR #88 verification.',
        },
        admin,
        daysFromNow(3)
      );
      const [rfAfterFirstRetire] = await db<
        {
          waf_cleanup_required: boolean;
          waf_retired_at: Date | null;
        }[]
      >`
        select waf_cleanup_required, waf_retired_at
        from remediation_followups where id = ${created.followup_id}::uuid`;
      expect(rfAfterFirstRetire).toEqual({
        waf_cleanup_required: true,
        waf_retired_at: null,
      });

      // Terminal state refuses further transitions.
      await expectCode(
        call(
          'mitigations.update_mode',
          { id: created.mitigation.id, rule_mode: 'enforcing' },
          admin,
          daysFromNow(3)
        ),
        'conflict'
      );

      // Retire second (last active) mitigation: clears waf_cleanup_required and stamps waf_retired_at!
      await call(
        'mitigations.update_mode',
        {
          id: second.mitigation.id,
          rule_mode: 'retired',
          retirement_reason: 'Removed AWS WAF rule after PR #88 verification.',
        },
        admin,
        daysFromNow(4)
      );
      const [rfAfterAllRetired] = await db<
        {
          waf_cleanup_required: boolean;
          waf_retired_at: Date | null;
        }[]
      >`
        select waf_cleanup_required, waf_retired_at
        from remediation_followups where id = ${created.followup_id}::uuid`;
      expect(rfAfterAllRetired).toEqual({
        waf_cleanup_required: false,
        waf_retired_at: daysFromNow(4),
      });
    }));

  it('persists shared follow-up selection cleanly across multiple mitigations even when additional newer follow-ups exist', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, viewer, call, sqliId } = await setupFixture(db);

      // Mitigation 1 creates follow-up RF1 (RF1.mitigation_id = M1.id).
      const m1 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_shared_fu_m1',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
          },
          member,
          NOW
        )
      );

      // Create a newer standalone follow-up RF2 on the same finding (RF2.updated_at > RF1.updated_at).
      const rf2 = z.object({ followup: z.object({ id: z.guid() }) }).parse(
        await call(
          'followups.create',
          {
            finding_id: sqliId,
            title: 'Secondary refactor follow-up on orders service',
            root_cause_summary: 'Additional legacy query path.',
            fix_plan: 'Migrate remaining raw queries to parameterized builder.',
            verification_criteria: 'Integration tests pass.',
            remediation_kind: 'code_fix',
          },
          admin,
          hoursFromNow(1)
        )
      );

      // Mitigation 2 explicitly pairs with RF1 even though RF1 is already linked to M1 and RF2 is newer.
      const m2 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'aws_waf',
            rule_name: 'aws_shared_fu_m2',
            rule_expression: '{"Name":"aws_shared_fu_m2"}',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            coverage_gaps: ['Edge rule does not inspect internal east-west calls.'],
            ttl_days: 14,
            existing_followup_id: m1.followup_id,
          },
          admin,
          hoursFromNow(2)
        )
      );

      expect(m2.followup_created).toBe(false);
      expect(m2.followup_id).toBe(m1.followup_id);
      expect(m2.mitigation.paired_followup_id).toBe(m1.followup_id);
      expect(m2.mitigation.coverage_gaps).toEqual([
        { text: 'Edge rule does not inspect internal east-west calls.', untrusted: true },
      ]);

      // RF1.mitigation_id was NOT silently reassigned away from M1.
      const [rf1Row] = await db<{ mitigation_id: string | null }[]>`
        select mitigation_id from remediation_followups where id = ${m1.followup_id}::uuid`;
      expect(rf1Row?.mitigation_id).toBe(m1.mitigation.id);

      // mitigations.list reports RF1 for BOTH M1 and M2 (never dropping back to newer RF2).
      const listedBefore = mitigationsList.output.parse(
        await call('mitigations.list', { finding_id: sqliId }, viewer, hoursFromNow(3))
      );
      expect(listedBefore.items).toHaveLength(2);
      for (const item of listedBefore.items) {
        expect(item.paired_followup_id).toBe(m1.followup_id);
        expect(item.paired_followup_id).not.toBe(rf2.followup.id);
      }

      // Mark RF1 verified_fixed while RF2 stays open: BOTH M1 and M2 must see RF1 verified_fixed
      // and require WAF cleanup (including mitigations.telemetry on M2).
      await call(
        'followups.update',
        {
          id: m1.followup_id,
          status: 'verified_fixed',
          verification_evidence: { pr_url: 'https://github.com/northwind/ledger-api/pull/99' },
        },
        member,
        hoursFromNow(4)
      );

      const listedAfter = mitigationsList.output.parse(
        await call('mitigations.list', { finding_id: sqliId }, viewer, hoursFromNow(5))
      );
      expect(listedAfter.cleanup_needed_count).toBe(2);
      for (const item of listedAfter.items) {
        expect(item.paired_followup_id).toBe(m1.followup_id);
        expect(item.paired_followup_status).toBe('verified_fixed');
        expect(item.waf_cleanup_needed).toBe(true);
      }

      const m2Telemetry = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: m2.mitigation.id, window_hours: 24 },
          viewer,
          hoursFromNow(5)
        )
      );
      expect(m2Telemetry.promotion_readiness).toBe('ready_for_retirement_after_fix');
    }));

  it('locks the parent finding FOR UPDATE before counting remaining active mitigations so concurrent mode updates cannot race', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, sqliId, criticalSqliId } = await setupFixture(db);

      // Part A: deterministic verification that mitigations.update_mode waits on findings FOR UPDATE
      // before counting remaining active mitigations.
      const m1 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_lock_m1',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            rule_mode: 'enforcing',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
          },
          admin,
          NOW
        )
      );
      const m2 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'aws_waf',
            rule_name: 'aws_lock_m2',
            rule_expression: '{"Name":"aws_lock_m2"}',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
            existing_followup_id: m1.followup_id,
          },
          admin,
          NOW
        )
      );
      await call(
        'findings.triage',
        { id: sqliId, status: 'fixed', reason: 'Fix merged' },
        admin,
        hoursFromNow(1)
      );

      let releaseFindingLock!: () => void;
      const findingLockHeld = new Promise<void>((resolve) => {
        releaseFindingLock = resolve;
      });
      let notifyLocked!: () => void;
      const lockedReady = new Promise<void>((resolve) => {
        notifyLocked = resolve;
      });

      const holderTx = db.begin(async (tx) => {
        await tx`select id from findings where id = ${sqliId}::uuid for update`;
        notifyLocked();
        await findingLockHeld;
        // Retire m2 inside the lock-holding transaction right before committing.
        await tx`
          update finding_mitigations
          set rule_mode = 'retired',
              retired_at = ${hoursFromNow(2)}::timestamptz,
              retirement_reason = 'Retired m2 before releasing finding lock',
              updated_at = ${hoursFromNow(2)}::timestamptz
          where id = ${m2.mitigation.id}::uuid`;
      });

      await lockedReady;

      // Start retiring m1 while the parent finding is locked: it must block until holderTx commits!
      let m1Resolved = false;
      const retireM1Promise = call(
        'mitigations.update_mode',
        {
          id: m1.mitigation.id,
          rule_mode: 'retired',
          retirement_reason: 'Retired m1 after lock release',
        },
        admin,
        hoursFromNow(2)
      ).then((res) => {
        m1Resolved = true;
        return res;
      });

      await new Promise((resolve) => setTimeout(resolve, 120));
      expect(m1Resolved).toBe(false);

      releaseFindingLock();
      await Promise.all([holderTx, retireM1Promise]);
      expect(m1Resolved).toBe(true);

      const [rfAfterLock] = await db<
        { waf_cleanup_required: boolean; waf_retired_at: Date | null }[]
      >`
        select waf_cleanup_required, waf_retired_at
        from remediation_followups where id = ${m1.followup_id}::uuid`;
      expect(rfAfterLock).toEqual({
        waf_cleanup_required: false,
        waf_retired_at: hoursFromNow(2),
      });

      // Part B: true concurrent dual-retire via Promise.all serializes cleanly with zero deadlocks
      // and clears waf_cleanup_required once both active mitigations retire.
      const m3 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: criticalSqliId,
            provider: 'cloudflare',
            rule_name: 'cf_race_m3',
            rule_expression: '(http.request.uri.path eq "/api/v1/checkout")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/checkout',
            ttl_days: 14,
          },
          admin,
          NOW
        )
      );
      const m4 = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: criticalSqliId,
            provider: 'nginx',
            rule_name: 'nginx_race_m4',
            rule_expression: 'if ($args ~* "union") { return 403; }',
            rule_mode: 'audit_only',
            target_scope: 'POST /api/v1/checkout',
            ttl_days: 14,
            existing_followup_id: m3.followup_id,
          },
          admin,
          NOW
        )
      );
      await call(
        'findings.triage',
        { id: criticalSqliId, status: 'fixed', reason: 'Checkout fix shipped' },
        admin,
        hoursFromNow(1)
      );

      await Promise.all([
        call(
          'mitigations.update_mode',
          {
            id: m3.mitigation.id,
            rule_mode: 'retired',
            retirement_reason: 'Concurrent retire m3',
          },
          admin,
          hoursFromNow(3)
        ),
        call(
          'mitigations.update_mode',
          {
            id: m4.mitigation.id,
            rule_mode: 'retired',
            retirement_reason: 'Concurrent retire m4',
          },
          admin,
          hoursFromNow(3)
        ),
      ]);

      const [rfAfterConcurrent] = await db<
        { waf_cleanup_required: boolean; waf_retired_at: Date | null }[]
      >`
        select waf_cleanup_required, waf_retired_at
        from remediation_followups where id = ${m3.followup_id}::uuid`;
      expect(rfAfterConcurrent).toEqual({
        waf_cleanup_required: false,
        waf_retired_at: hoursFromNow(3),
      });
    }));
});

describe('controls outside the WAF and their checks', () => {
  const control = {
    mitigation_kind: 'host_firewall',
    provider: 'other',
    rule_name: 'block-metadata-from-build-hosts',
    rule_expression: 'nft add rule inet filter output ip daddr 192.0.2.254 drop',
    target_scope: 'host=build-01.example.com',
    ttl_days: 14,
  };
  const mitigationSchema = z.object({ mitigation: z.looseObject({ id: z.guid() }) });

  it('records a host control on a finding that no WAF rule fits, with no WAF vendor or telemetry', () =>
    withRuntimeTestDb(async (db) => {
      const { member, viewer, call, leakedSecretId } = await setupFixture(db);
      const create = (more: object) =>
        call('mitigations.create', { finding_id: leakedSecretId, ...control, ...more }, member);
      await expectCode(create({ provider: 'cloudflare' }), 'invalid_input');
      for (const mitigation_kind of ['seccomp_profile', 'host_firewall', 'k8s_network_policy']) {
        const { mitigation } = mitigationSchema.parse(await create({ mitigation_kind }));
        expect(mitigation).toMatchObject({ mitigation_kind, provider: 'other', checked_at: null });
        await expectCode(call('mitigations.telemetry', { id: mitigation.id }, viewer), 'conflict');
      }
      const { items } = z
        .object({ items: z.array(z.looseObject({})) })
        .parse(await call('followups.list', { finding_id: leakedSecretId }, viewer));
      expect(items.map((item) => item.mitigation_kind).sort()).toEqual([
        'host_firewall',
        'k8s_network_policy',
        'seccomp_profile',
      ]);
    }));

  it('keeps who checked an active control, when and how, until its mode changes', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, viewer, call, leakedSecretId } = await setupFixture(db);
      const { mitigation } = mitigationSchema.parse(
        await call('mitigations.create', { finding_id: leakedSecretId, ...control }, member)
      );
      const { id } = mitigation;
      const evidence = 'curl from build-01 to 192.0.2.254 timed out.';
      const check = (actor: Actor, at?: Date) =>
        call('mitigations.record_check', { id, evidence }, actor, at);
      const [before] = await db`
        select status, resolved_at from findings where id = ${leakedSecretId}::uuid`;

      await expectCode(check(viewer), 'forbidden');
      await expectCode(check(tokenActor(randomUUID(), ['triage'])), 'forbidden');
      expect(mitigationSchema.parse(await check(admin, hoursFromNow(1))).mitigation).toMatchObject({
        id,
        checked_at: hoursFromNow(1),
        checked_by_account_id: admin.id,
        check_evidence: { untrusted: true, text: evidence },
      });
      const [after] = await db`
        select status, resolved_at from findings where id = ${leakedSecretId}::uuid`;
      expect(after).toEqual(before);

      // The check was about the old mode. The comment keeps it.
      const mode = (rule_mode: string, more: object = {}) =>
        call('mitigations.update_mode', { id, rule_mode, ...more }, member, hoursFromNow(2));
      expect(mitigationSchema.parse(await mode('enforcing')).mitigation).toMatchObject({
        checked_at: null,
        checked_by_account_id: null,
        check_evidence: null,
      });
      const [comment] = await db`
        select count(*)::int as total from finding_comments
        where finding_id = ${leakedSecretId}::uuid and body like ${`%${evidence}%`}`;
      expect(comment).toEqual({ total: 1 });

      // An expired or retired control has nothing to check.
      await expectCode(check(member, daysFromNow(15)), 'conflict');
      await mode('retired', { retirement_reason: 'The key was rotated.' });
      await expectCode(check(member, hoursFromNow(3)), 'conflict');
    }));
});

describe('mitigations.telemetry', () => {
  it('analyzes live waf_http SIEM events for ready_for_enforcing, needs_tuning, insufficient_traffic, and ready_for_retirement_after_fix', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, viewer, call, sqliId } = await setupFixture(db);

      const created = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_sqli_orders_audit',
            rule_expression: '(http.request.uri.path eq "/api/v1/user_orders")',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            deployed_reference: 'cf-rule-sqli-42',
            ttl_days: 14,
          },
          admin,
          NOW
        )
      );

      // 1) Insufficient traffic at +6h.
      const early = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: created.mitigation.id, window_hours: 24 },
          viewer,
          hoursFromNow(6)
        )
      );
      expect(early.promotion_readiness).toBe('insufficient_traffic');
      expect(early.observation_hours).toBe(6);
      expect(early.total_scope_requests).toBe(0);
      expect(early.rule_name).toEqual({ text: 'cf_sqli_orders_audit', untrusted: true });

      // Seed 25 scoped benign baseline requests + 5 SQLi attack hits matched by deployed_reference.
      const at30h = hoursFromNow(30);
      for (let i = 0; i < 25; i += 1) {
        const ts = new Date(at30h.getTime() - (i + 1) * 60_000);
        const digest = i.toString(16).padStart(64, 'a');
        await db`
          insert into siem_events (
            observed_at, source_type, source_name, category, action, outcome, severity,
            http_method, http_path, http_status, waf_action, waf_rule_id, src_ip, tags, raw_digest
          )
          values (
            ${ts}::timestamptz, 'waf_http', 'cloudflare-edge', 'http', 'request', 'success', 'info',
            'GET', '/api/v1/user_orders?id=123', 200, 'allow', null, '198.51.100.10'::inet,
            array['benign']::text[], ${digest}
          )`;
      }
      for (let i = 0; i < 5; i += 1) {
        const ts = new Date(at30h.getTime() - (i + 1) * 30_000);
        const digest = i.toString(16).padStart(64, 'b');
        const attackerIp = i < 3 ? '203.0.113.55' : '203.0.113.77';
        await db`
          insert into siem_events (
            observed_at, source_type, source_name, category, action, outcome, severity,
            http_method, http_path, http_status, waf_action, waf_rule_id, src_ip, tags, raw_digest
          )
          values (
            ${ts}::timestamptz, 'waf_http', 'cloudflare-edge', 'http', 'waf_match', 'logged', 'high',
            'GET', '/api/v1/user_orders?order_id=1%20UNION%20SELECT%201', 200, 'log',
            'cf-rule-sqli-42', ${attackerIp}::inet, array['sqli']::text[], ${digest}
          )`;
      }

      // 2) Ready for enforcing at +30h with 30 scoped requests, 5 attack hits, 0 false positives.
      const ready = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: created.mitigation.id, window_hours: 48 },
          viewer,
          at30h
        )
      );
      expect(ready.promotion_readiness).toBe('ready_for_enforcing');
      expect(ready.total_scope_requests).toBe(30);
      expect(ready.rule_matched_hits).toBe(5);
      expect(ready.attack_hits).toBe(5);
      expect(ready.audit_hits).toBe(5);
      expect(ready.estimated_false_positives).toBe(0);
      expect(ready.distinct_attack_ips).toBe(2);
      expect(ready.top_attack_ips).toEqual([
        { ip: { text: '203.0.113.55', untrusted: true }, hits: 3 },
        { ip: { text: '203.0.113.77', untrusted: true }, hits: 2 },
      ]);

      // 3) Inject 4 benign false-positive rule hits -> needs_tuning.
      for (let i = 0; i < 4; i += 1) {
        const ts = new Date(at30h.getTime() - (i + 1) * 10_000);
        const digest = i.toString(16).padStart(64, 'c');
        await db`
          insert into siem_events (
            observed_at, source_type, source_name, category, action, outcome, severity,
            actor, http_method, http_path, http_status, waf_action, waf_rule_id, src_ip, tags, raw_digest
          )
          values (
            ${ts}::timestamptz, 'waf_http', 'cloudflare-edge', 'http', 'waf_match', 'logged', 'info',
            'user:billing-sync', 'GET', '/api/v1/user_orders?order_id=ord-100', 200, 'log',
            'cf_sqli_orders_audit', '198.51.100.20'::inet, array['benign']::text[], ${digest}
          )`;
      }
      const tuning = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: created.mitigation.id, window_hours: 48 },
          viewer,
          at30h
        )
      );
      expect(tuning.promotion_readiness).toBe('needs_tuning');
      expect(tuning.estimated_false_positives).toBe(4);

      // 4) Once finding is fixed, telemetry recommends retirement.
      await call(
        'findings.triage',
        { id: sqliId, status: 'fixed', reason: 'Parameterized query merged' },
        admin,
        at30h
      );
      const retire = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: created.mitigation.id, window_hours: 48 },
          viewer,
          at30h
        )
      );
      expect(retire.promotion_readiness).toBe('ready_for_retirement_after_fix');
    }));

  it('applies target_scope hostname filtering in SQL before LIMIT 5000 so other hosts cannot displace matching rows', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, viewer, call, sqliId } = await setupFixture(db);
      const created = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'cloudflare',
            rule_name: 'cf_host_scoped_orders',
            rule_expression:
              '(http.host eq "a.example.com" and http.request.uri.path eq "/api/orders")',
            rule_mode: 'audit_only',
            target_scope: 'host=a.example.com path=/api/orders',
            deployed_reference: 'cf-host-a-only',
            ttl_days: 14,
          },
          admin,
          NOW
        )
      );

      const at30h = hoursFromNow(30);

      // Seed 5,005 newer waf_http events for a different host (b.example.com) on the same path.
      await db`
        insert into siem_events (
          observed_at, source_type, source_name, category, action, outcome, severity,
          host, http_method, http_path, http_status, waf_action, src_ip, tags, raw_digest
        )
        select
          ${at30h}::timestamptz - (gs * interval '1 second'),
          'waf_http', 'cloudflare-edge', 'http', 'request', 'success', 'info',
          'b.example.com', 'GET', '/api/orders?other=1', 200, 'allow', '198.51.100.99'::inet,
          array['benign']::text[], lpad(to_hex(gs), 64, '0')
        from generate_series(1, 5005) as gs`;

      // Seed 25 benign + 5 attack events for target host (mixed case A.Example.Com) at older timestamps
      // that would be completely displaced by LIMIT 5000 if hostname filtering ran only in JS.
      const hostABase = new Date(at30h.getTime() - 4 * MS_PER_HOUR);
      for (let i = 0; i < 25; i += 1) {
        await db`
          insert into siem_events (
            observed_at, source_type, source_name, category, action, outcome, severity,
            host, http_method, http_path, http_status, waf_action, src_ip, tags, raw_digest
          )
          values (
            ${new Date(hostABase.getTime() - i * 30_000)}::timestamptz,
            'waf_http', 'cloudflare-edge', 'http', 'request', 'success', 'info',
            'A.Example.Com', 'GET', '/api/orders?id=42', 200, 'allow', '198.51.100.10'::inet,
            array['benign']::text[], ${String(i + 1).padStart(64, 'd')}
          )`;
      }
      for (let i = 0; i < 5; i += 1) {
        await db`
          insert into siem_events (
            observed_at, source_type, source_name, category, action, outcome, severity,
            host, http_method, http_path, http_status, waf_action, waf_rule_id, src_ip, tags, raw_digest
          )
          values (
            ${new Date(hostABase.getTime() - (30 + i) * 30_000)}::timestamptz,
            'waf_http', 'cloudflare-edge', 'http', 'waf_match', 'logged', 'high',
            'a.example.com', 'GET', '/api/orders?id=1%20UNION%20SELECT%201', 200, 'log',
            'cf-host-a-only', '203.0.113.88'::inet, array['sqli']::text[],
            ${String(i + 1).padStart(64, 'e')}
          )`;
      }

      const telemetry = mitigationsTelemetry.output.parse(
        await call(
          'mitigations.telemetry',
          { id: created.mitigation.id, window_hours: 48 },
          viewer,
          at30h
        )
      );
      expect(telemetry.total_scope_requests).toBe(30);
      expect(telemetry.rule_matched_hits).toBe(5);
      expect(telemetry.attack_hits).toBe(5);
      expect(telemetry.promotion_readiness).toBe('ready_for_enforcing');
    }));
});

describe('findings.waf_simulate and mitigations.consolidate_preview', () => {
  it('runs deterministic dry-run WAF rule simulation across all 7 native providers including fastly and envoy', () =>
    withRuntimeTestDb(async (db) => {
      const { viewer, member, call, sqliId, leakedSecretId } = await setupFixture(db);

      for (const provider of ['cloudflare', 'aws_waf', 'fastly', 'envoy'] as const) {
        const sim = findingsWafSimulate.output.parse(
          await call('findings.waf_simulate', { finding_id: sqliId, provider }, viewer)
        );
        expect(sim.finding_id).toBe(sqliId);
        expect(sim.waf_applicable).toBe(true);
        expect(sim.provider).toBe(provider);
        expect(sim.attack_class).toBe('sql_injection');
        expect(sim.attack_coverage_pct).toBeGreaterThan(0);
        expect(sim.benign_test_results.length).toBeGreaterThan(0);
        expect(sim.benign_test_results.every((r) => r.path.untrusted === true)).toBe(true);
        expect(sim.provider_budget).not.toBeNull();
        expect(sim.provider_budget?.provider).toBe(provider);
        expect(sim.provider_budget?.provider_limit).toBeGreaterThan(0);
        expect(sim.classification).toBe('temporary_mitigation');
        expect(sim.is_remediation).toBe(false);
        expect(sim.remediation_required).toBe(true);
        expect(sim.mitigation_disclaimer.length).toBeGreaterThan(20);
      }

      // Non-applicable finding returns honest waf_applicable=false and null provider_budget.
      const nonApp = findingsWafSimulate.output.parse(
        await call('findings.waf_simulate', { finding_id: leakedSecretId }, viewer)
      );
      expect(nonApp.waf_applicable).toBe(false);
      expect(nonApp.attack_class).toBeNull();
      expect(nonApp.benign_test_results).toEqual([]);
      expect(nonApp.provider_budget).toBeNull();

      await expectCode(
        call('findings.waf_simulate', { finding_id: randomUUID() }, viewer),
        'not_found'
      );

      // mitigations.create accepts fastly and envoy natively.
      const fastlyMit = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'fastly',
            rule_name: 'fastly_sqli_orders_audit',
            rule_expression: 'if (req.url.path ~ "^/api/v1/user_orders") { log "sqli_audit"; }',
            rule_mode: 'audit_only',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
          },
          member
        )
      );
      expect(fastlyMit.mitigation.provider).toBe('fastly');

      const envoyMit = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: sqliId,
            provider: 'envoy',
            rule_name: 'envoy_sqli_orders_audit',
            rule_expression: 'envoy.filters.http.lua: audit /api/v1/user_orders',
            rule_mode: 'suggested',
            target_scope: 'GET /api/v1/user_orders',
            ttl_days: 14,
            existing_followup_id: fastlyMit.followup_id,
          },
          member
        )
      );
      expect(envoyMit.mitigation.provider).toBe('envoy');
    }));

  it('consolidates open findings into deduplicated temporary WAF groups with rule/WCU savings and remediation sprint plan', () =>
    withRuntimeTestDb(async (db) => {
      const { viewer, call } = await setupFixture(db);

      // Add a second SQLi finding sharing /api/v1 prefix and same hostname to verify consolidation savings.
      await call(
        'findings.file',
        {
          source: 'scanner',
          asset_key: 'repo:northwind/ledger-api',
          rule_id: 'opengrep:sql-injection',
          anchor: 'orders-export',
          severity: 'high',
          title: 'Unsanitized SQL query in order export endpoint',
          location: {
            path: 'apps/api/src/routes/orders-export.ts',
            route: '/api/v1/user_orders/export',
            method: 'GET',
            parameter: 'filter',
          },
          evidence: {
            hostname: 'api.northwind.example.com',
            http_method: 'GET',
            route_path: '/api/v1/user_orders/export',
            parameter: 'filter',
          },
        },
        SYSTEM
      );

      const preview = mitigationsConsolidatePreview.output.parse(
        await call('mitigations.consolidate_preview', { provider: 'envoy', limit: 50 }, viewer)
      );
      expect(preview.total_findings_analyzed).toBe(4);
      expect(preview.waf_applicable_count).toBe(3);
      expect(preview.non_applicable_count).toBe(1);
      expect(preview.rules_saved_count).toBeGreaterThanOrEqual(1);
      expect(preview.estimated_wcu_saved).toBeGreaterThanOrEqual(0);
      expect(preview.classification).toBe('temporary_mitigation');
      expect(preview.is_remediation).toBe(false);
      expect(preview.mitigation_disclaimer.length).toBeGreaterThan(20);

      const mergedGroup = preview.consolidated_groups.find((g) => g.finding_count >= 2);
      expect(mergedGroup).toBeDefined();
      expect(mergedGroup?.attack_class).toBe('sql_injection');
      expect(mergedGroup?.route_prefix.untrusted).toBe(true);
      expect(mergedGroup?.rule_name.untrusted).toBe(true);
      expect(mergedGroup?.target_scope.untrusted).toBe(true);
      expect(mergedGroup?.audit_expression.untrusted).toBe(true);
      expect(mergedGroup?.enforce_expression.untrusted).toBe(true);
      expect(preview.remediation_sprint_plan.length).toBeGreaterThanOrEqual(2);
      expect(preview.remediation_sprint_plan.every((s) => s.route_prefix.untrusted === true)).toBe(
        true
      );

      // Severity filter narrows analyzed findings cleanly.
      const criticalOnly = mitigationsConsolidatePreview.output.parse(
        await call('mitigations.consolidate_preview', { severity: 'critical' }, viewer)
      );
      expect(criticalOnly.total_findings_analyzed).toBe(2);
      expect(criticalOnly.waf_applicable_count).toBe(1);
      expect(criticalOnly.non_applicable_count).toBe(1);
    }));

  it('preserves exact consolidated_group_key on remediation_sprint_plan items (and null for non-applicable findings)', () =>
    withRuntimeTestDb(async (db) => {
      const { viewer, call } = await setupFixture(db);

      // File a second SQLi finding on the exact same route prefix but a distinct hostname so two
      // consolidated groups share attack_class + route_prefix and must be matched by group_key.
      await call(
        'findings.file',
        {
          source: 'scanner',
          asset_key: 'repo:northwind/ledger-api',
          rule_id: 'opengrep:sql-injection',
          anchor: 'orders-partner-host',
          severity: 'high',
          title: 'Unsanitized SQL query in partner order lookup endpoint',
          location: {
            path: 'apps/api/src/routes/partner-orders.ts',
            route: '/api/v1/user_orders',
            method: 'GET',
            parameter: 'order_id',
          },
          evidence: {
            hostname: 'partner.northwind.example.com',
            http_method: 'GET',
            route_path: '/api/v1/user_orders',
            parameter: 'order_id',
          },
        },
        SYSTEM
      );

      const preview = mitigationsConsolidatePreview.output.parse(
        await call('mitigations.consolidate_preview', { provider: 'cloudflare', limit: 50 }, viewer)
      );
      const groupKeys = new Set(preview.consolidated_groups.map((g) => g.group_key));

      const applicableSprintItems = preview.remediation_sprint_plan.filter(
        (item) => item.consolidated_group_key !== null
      );
      const nonApplicableSprintItems = preview.remediation_sprint_plan.filter(
        (item) => item.consolidated_group_key === null
      );

      expect(applicableSprintItems).toHaveLength(preview.consolidated_groups.length);
      expect(nonApplicableSprintItems).toHaveLength(1);
      for (const item of applicableSprintItems) {
        expect(groupKeys.has(item.consolidated_group_key!)).toBe(true);
      }

      // Two groups sharing sql_injection + /api/v1/user_orders on different hosts receive distinct keys.
      const orderKeys = applicableSprintItems
        .filter(
          (item) =>
            item.attack_class === 'sql_injection' &&
            item.route_prefix.text === '/api/v1/user_orders'
        )
        .map((item) => item.consolidated_group_key);
      expect(orderKeys).toHaveLength(2);
      expect(new Set(orderKeys).size).toBe(2);
    }));
});

describe('mitigations capability contract & reference hygiene', () => {
  it('enforces MCP exposure flags, registry wiring, and satisfies scripts/reference.test.ts JSON Schema & hygiene gates', () => {
    expect(exposedOverMcp(findingsWafSuggest)).toBe(true);
    expect(exposedOverMcp(findingsWafSimulate)).toBe(true);
    expect(exposedOverMcp(mitigationsList)).toBe(true);
    expect(exposedOverMcp(mitigationsTelemetry)).toBe(true);
    expect(exposedOverMcp(mitigationsConsolidatePreview)).toBe(true);
    expect(exposedOverMcp(mitigationsCreate)).toBe(false);
    expect(exposedOverMcp(mitigationsUpdateMode)).toBe(false);
    expect(exposedOverMcp(mitigationsRecordCheck)).toBe(false);

    expect(registry).toContain(findingsWafSimulate);
    expect(registry).toContain(mitigationsConsolidatePreview);
    expect(mcpTools.get('findings_waf_simulate')).toBe(findingsWafSimulate);
    expect(mcpTools.get('mitigations_consolidate_preview')).toBe(mitigationsConsolidatePreview);

    const readerToken = tokenActor(randomUUID(), ['read']);
    expect(readerToken.kind).toBe('token');

    for (const cap of mitigationsCapabilities) {
      const inputJson = z.toJSONSchema(cap.input, { io: 'input' });
      const outputJson = z.toJSONSchema(cap.output, {
        io: 'output',
        unrepresentable({ zodSchema }) {
          if (zodSchema instanceof z.ZodDate) return { type: 'string', format: 'date-time' };
          return 'throw';
        },
      });
      const serialized = JSON.stringify({
        name: cap.name,
        title: cap.title,
        description: cap.description,
        input_schema: inputJson,
        output_schema: outputJson,
      });
      expect(
        /"(?:handler|auditOk|_zod|token_hash|session_hash|examples?)"\s*:/.test(serialized)
      ).toBe(false);
      expect(
        /\/(?:Users|home|private|tmp)\/|[A-Za-z]:\\\\|127\.0\.0\.1|localhost/.test(serialized)
      ).toBe(false);
      expect(/[\w.-]+@[\w.-]+\.[a-z]+/i.test(serialized)).toBe(false);
      expect(/[^\x20-\x7e]/.test(cap.description)).toBe(false);
      expect(/[^\x20-\x7e]/.test(cap.title)).toBe(false);
    }
  });
});
