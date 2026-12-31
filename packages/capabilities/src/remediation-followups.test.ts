import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import { assetsCapabilities } from './assets.js';
import { type Actor, exposedOverMcp } from './define.js';
import { findingsCapabilities } from './findings.js';
import { invokeWith } from './invoke.js';
import { mitigationsCapabilities, mitigationsCreate } from './mitigations.js';
import {
  followupsCreate,
  followupsList,
  followupsUpdate,
  processMitigationLifecycle,
  remediationFollowupsCapabilities,
} from './remediation-followups.js';
import { processWorkflow } from './workflow.js';
import { NOW, SYSTEM, auditRows, ctxFor, expectCode, insertAccount } from './test-support.js';

const catalog = [
  ...assetsCapabilities,
  ...findingsCapabilities,
  ...mitigationsCapabilities,
  ...remediationFollowupsCapabilities,
];

const MS_PER_HOUR = 3_600_000;
const MS_PER_DAY = 86_400_000;

function daysFromNow(days: number): Date {
  return new Date(NOW.getTime() + days * MS_PER_DAY);
}

function hoursFromNow(hours: number): Date {
  return new Date(NOW.getTime() + hours * MS_PER_HOUR);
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
  const disabledAccountId = await insertAccount(db, { role: 'member', disabled: true });
  const call = (name: string, args: object = {}, actor: Actor = admin, at: Date = NOW) =>
    invokeWith(catalog, ctxFor(db, actor, at), name, args);

  await call('assets.upsert', {
    kind: 'repo',
    key: 'repo:acme/payments-service',
    name: 'acme/payments-service',
  });

  const findingA = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:acme/payments-service',
        rule_id: 'opengrep:ssrf-fetch',
        severity: 'high',
        title: 'Unvalidated SSRF target URL in webhook preview',
        location: {
          path: 'src/routes/webhooks.ts',
          route: '/api/v1/webhooks/preview',
          method: 'POST',
        },
      },
      SYSTEM
    )
  );

  const findingB = z.object({ id: z.guid() }).parse(
    await call(
      'findings.file',
      {
        source: 'scanner',
        asset_key: 'repo:acme/payments-service',
        rule_id: 'opengrep:xss-innerhtml',
        severity: 'medium',
        title: 'DOM XSS in invoice note renderer',
        location: { path: 'src/views/invoice.tsx', route: '/invoices/view' },
      },
      SYSTEM
    )
  );

  return {
    admin,
    member,
    viewer,
    disabledAccountId,
    call,
    findingAId: findingA.id,
    findingBId: findingB.id,
  };
}

describe('followups.create, followups.list, and followups.update', () => {
  it('manages the full root-cause remediation lifecycle and blocks waf_only or evidence-free verification', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, member, viewer, disabledAccountId, call, findingAId, findingBId } =
        await setupFixture(db);

      // Viewer cannot create follow-ups.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingAId,
            title: 'Enforce outbound URL allowlist in webhook preview',
            root_cause_summary: 'User-controlled URL passed directly to fetch.',
            fix_plan: 'Validate scheme, hostname allowlist, and resolved IP ranges.',
            verification_criteria: 'Unit and integration SSRF tests pass.',
            remediation_kind: 'code_fix',
          },
          viewer
        ),
        'forbidden'
      );

      // Disabled owner rejected cleanly.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingAId,
            title: 'Enforce outbound URL allowlist',
            root_cause_summary: 'User-controlled URL passed directly to fetch.',
            fix_plan: 'Validate scheme and resolved IP ranges.',
            verification_criteria: 'SSRF tests pass.',
            remediation_kind: 'code_fix',
            owner_account_id: disabledAccountId,
          },
          member
        ),
        'invalid_input'
      );

      // Create temporary mitigation first (atomically creates paired follow-up #1 on findingA).
      const mitResult = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_ssrf_preview_temp',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 14,
            followup: {
              title: 'Enforce outbound URL allowlist and DNS IP validation',
              owner_account_id: member.id,
              due_days: 7,
              tracking_ref: 'PAY-104',
            },
          },
          member
        )
      );

      // Reject cross-finding mitigation_id on followups.create.
      await expectCode(
        call(
          'followups.create',
          {
            finding_id: findingBId,
            mitigation_id: mitResult.mitigation.id,
            title: 'Escape invoice notes',
            root_cause_summary: 'Raw HTML rendering of untrusted text.',
            fix_plan: 'Use plain text rendering instead of innerHTML.',
            verification_criteria: 'XSS regression test passes.',
            remediation_kind: 'code_fix',
          },
          member
        ),
        'invalid_input'
      );

      // Create standalone follow-up on findingB.
      const standalone = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingBId,
            title: 'Replace innerHTML in invoice renderer',
            root_cause_summary: 'Invoice note rendered without escaping.',
            fix_plan: 'Render invoice notes through React text nodes.',
            verification_criteria: 'Playwright XSS test passes.',
            remediation_kind: 'code_fix',
            priority: 'p2_scheduled',
            owner_account_id: admin.id,
            due_days: 5,
            tracking_ref: 'PAY-109',
          },
          admin
        )
      );
      expect(standalone.followup.status).toBe('open');
      expect(standalone.followup.mitigation_id).toBeNull();
      expect(standalone.followup.owner_name).toEqual({ text: 'Person', untrusted: true });

      // Progress follow-up #1 through in_progress -> pr_opened -> awaiting_verification.
      const inProgress = followupsUpdate.output.parse(
        await call(
          'followups.update',
          { id: mitResult.followup_id, status: 'in_progress' },
          member,
          daysFromNow(1)
        )
      );
      expect(inProgress.followup.status).toBe('in_progress');
      expect(inProgress.waf_cleanup_reminder).toBeNull();

      await call(
        'followups.update',
        {
          id: mitResult.followup_id,
          status: 'pr_opened',
          tracking_ref: 'PR #412',
        },
        member,
        daysFromNow(2)
      );

      await call(
        'followups.update',
        { id: mitResult.followup_id, status: 'awaiting_verification' },
        member,
        daysFromNow(3)
      );

      // REFUSED: verified_fixed without verification evidence on an unfixed finding.
      await expectCode(
        call(
          'followups.update',
          { id: mitResult.followup_id, status: 'verified_fixed' },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // REFUSED: verified_fixed with empty object evidence on an unfixed finding.
      await expectCode(
        call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: {},
          },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // REFUSED: verified_fixed with { waf_only: true }!
      await expectCode(
        call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: { waf_only: true, note: 'Cloudflare rule blocking' },
          },
          member,
          daysFromNow(3)
        ),
        'invalid_input'
      );

      // ACCEPTED: verified_fixed with concrete code verification evidence.
      // Because active WAF rule still exists, sets waf_cleanup_required = true and returns reminder!
      const verified = followupsUpdate.output.parse(
        await call(
          'followups.update',
          {
            id: mitResult.followup_id,
            status: 'verified_fixed',
            verification_evidence: {
              pr_url: 'https://github.com/acme/payments-service/pull/412',
              test_suite: 'ssrf-guard.test.ts passed',
            },
          },
          member,
          daysFromNow(4)
        )
      );
      expect(verified.followup.status).toBe('verified_fixed');
      expect(verified.followup.verified_at).toEqual(daysFromNow(4));
      expect(verified.followup.completed_at).toEqual(daysFromNow(4));
      expect(verified.followup.waf_cleanup_required).toBe(true);
      expect(verified.followup.waf_cleanup_needed).toBe(true);
      expect(verified.waf_cleanup_reminder).toContain('Retire and remove');

      // List filters: cleanup_needed_only and overdue_only at day 6 (standalone is overdue since due day 5).
      const atDay6 = followupsList.output.parse(
        await call('followups.list', {}, viewer, daysFromNow(6))
      );
      expect(atDay6.open_count).toBe(1);
      expect(atDay6.overdue_count).toBe(1);
      expect(atDay6.waf_cleanup_needed_count).toBe(1);

      const cleanupOnly = followupsList.output.parse(
        await call('followups.list', { cleanup_needed_only: true }, viewer, daysFromNow(6))
      );
      expect(cleanupOnly.items.map((i) => i.id)).toEqual([mitResult.followup_id]);

      const overdueOnly = followupsList.output.parse(
        await call('followups.list', { overdue_only: true }, viewer, daysFromNow(6))
      );
      expect(overdueOnly.items.map((i) => i.id)).toEqual([standalone.followup.id]);

      // When findingB is already fixed, verified_fixed succeeds without explicit verification_evidence,
      // yet still refuses { waf_only: true }!
      await call(
        'findings.triage',
        { id: findingBId, status: 'fixed', reason: 'React text rendering shipped' },
        admin,
        daysFromNow(6)
      );
      await expectCode(
        call(
          'followups.update',
          {
            id: standalone.followup.id,
            status: 'verified_fixed',
            verification_evidence: { waf_only: true },
          },
          admin,
          daysFromNow(6)
        ),
        'invalid_input'
      );
      const verifiedByFinding = followupsUpdate.output.parse(
        await call(
          'followups.update',
          { id: standalone.followup.id, status: 'verified_fixed' },
          admin,
          daysFromNow(6)
        )
      );
      expect(verifiedByFinding.followup.status).toBe('verified_fixed');
      expect(verifiedByFinding.waf_cleanup_reminder).toBeNull();

      // Illegal transition: cancelled -> verified_fixed is rejected as conflict.
      const cancelTarget = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingBId,
            title: 'Duplicate follow-up',
            root_cause_summary: 'Duplicate entry.',
            fix_plan: 'Cancel duplicate.',
            verification_criteria: 'None.',
            remediation_kind: 'code_fix',
          },
          admin,
          daysFromNow(6)
        )
      );
      await call(
        'followups.update',
        { id: cancelTarget.followup.id, status: 'cancelled' },
        admin,
        daysFromNow(6)
      );
      await expectCode(
        call(
          'followups.update',
          {
            id: cancelTarget.followup.id,
            status: 'verified_fixed',
            verification_evidence: { note: 'invalid jump' },
          },
          admin,
          daysFromNow(6)
        ),
        'conflict'
      );
    }));
});

describe('processMitigationLifecycle & processWorkflow sweep', () => {
  it('emits deduplicated workflow inbox notifications for expiring mitigations, overdue follow-ups, and active WAF rules on fixed findings', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, findingAId, findingBId } = await setupFixture(db);

      // 1) Finding A: active mitigation with 5d TTL + follow-up due in 3d.
      const mitA = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_ssrf_expiring',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 5,
            followup: { due_days: 3 },
          },
          admin,
          NOW
        )
      );

      // 2) Finding B: active mitigation + finding directly marked fixed (simulating scanner closure
      //    where remediation_followups.waf_cleanup_required was not updated yet).
      const mitB = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingBId,
            provider: 'nginx',
            rule_name: 'nginx_xss_cleanup',
            rule_expression: 'if ($args ~* "<script") { return 403; }',
            rule_mode: 'audit_only',
            target_scope: 'GET /invoices/view',
            ttl_days: 14,
            followup: { due_days: 10 },
          },
          admin,
          NOW
        )
      );
      await db`
        update findings
        set status = 'fixed', resolved_at = ${daysFromNow(1)}::timestamptz
        where id = ${findingBId}::uuid`;

      // Run processWorkflow at day 4:
      // - mitA expires in 24h (<= 72h -> expiring_soon)
      // - mitA follow-up was due at day 3 (overdue_remediation_followup)
      // - mitB is active on fixed findingB (waf_cleanup_needed + syncs waf_cleanup_required = true!)
      await processWorkflow(db, daysFromNow(4));

      const [rfB] = await db<{ waf_cleanup_required: boolean }[]>`
        select waf_cleanup_required from remediation_followups where id = ${mitB.followup_id}::uuid`;
      expect(rfB?.waf_cleanup_required).toBe(true);

      const noticesFirst = await db<
        {
          kind: string;
          subject: string;
          subject_id: string;
          severity: string;
        }[]
      >`
        select kind, subject, subject_id, severity
        from inbox_notices
        where kind = 'workflow'
        order by subject_id, severity`;
      expect(noticesFirst).toHaveLength(3);
      expect(noticesFirst.filter((n) => n.subject_id === findingAId)).toHaveLength(2);
      expect(noticesFirst.filter((n) => n.subject_id === findingBId)).toHaveLength(1);

      const lifecycleAuditsFirst = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(lifecycleAuditsFirst).toHaveLength(3);
      const alertKinds = lifecycleAuditsFirst
        .map((row) => (row.args as { alert_kind: string }).alert_kind)
        .sort();
      expect(alertKinds).toEqual([
        'expiring_soon',
        'overdue_remediation_followup',
        'waf_cleanup_needed',
      ]);

      // Idempotency: re-running processWorkflow (and processMitigationLifecycle directly) at day 4
      // produces ZERO duplicate notices or audit rows!
      await processWorkflow(db, daysFromNow(4));
      await db.begin((tx) => processMitigationLifecycle(tx, daysFromNow(4)));

      const noticesSecond = await db<{ id: string }[]>`
        select id from inbox_notices where kind = 'workflow'`;
      expect(noticesSecond).toHaveLength(3);

      // Advance past mitA expiry (day 5 + 2h): expired_while_unfixed fires as a distinct alert!
      await processWorkflow(db, hoursFromNow(5 * 24 + 2));
      const lifecycleAuditsAfterExpiry = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(lifecycleAuditsAfterExpiry).toHaveLength(4);
      expect(
        lifecycleAuditsAfterExpiry.some(
          (row) =>
            (row.args as { alert_kind: string; mitigation_id: string }).alert_kind ===
              'expired_while_unfixed' &&
            (row.args as { mitigation_id: string }).mitigation_id === mitA.mitigation.id
        )
      ).toBe(true);
    }));

  it('assigns distinct overdue alert event keys per followup_id when multiple follow-ups share one mitigation and due_at', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, findingAId } = await setupFixture(db);

      const mit = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_shared_mit_overdue',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 20,
            followup: { due_days: 3 },
          },
          admin,
          NOW
        )
      );

      // Second follow-up linked to the exact same mitigation_id and identical due_at (day 3).
      const secondFollowup = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingAId,
            mitigation_id: mit.mitigation.id,
            title: 'Secondary DNS rebinding hardening follow-up',
            root_cause_summary: 'DNS rebinding window remains on redirect.',
            fix_plan: 'Pin resolved IP on outbound HTTP connect.',
            verification_criteria: 'DNS rebinding regression test passes.',
            remediation_kind: 'code_fix',
            due_days: 3,
          },
          admin,
          NOW
        )
      );

      await db.begin((tx) => processMitigationLifecycle(tx, daysFromNow(4)));

      const overdueAudits = (await auditRows(db)).filter(
        (row) =>
          row.capability === 'mitigations.lifecycle_alert' &&
          (row.args as { alert_kind: string }).alert_kind === 'overdue_remediation_followup'
      );
      expect(overdueAudits).toHaveLength(2);
      const alertedFollowupIds = overdueAudits
        .map((row) => (row.args as { followup_id: string }).followup_id)
        .sort();
      expect(alertedFollowupIds).toEqual([mit.followup_id, secondFollowup.followup.id].sort());

      const notices = await db<{ event_key: string }[]>`
        select event_key from inbox_notices where kind = 'workflow'`;
      expect(notices).toHaveLength(2);
      expect(new Set(notices.map((n) => n.event_key)).size).toBe(2);
    }));

  it('paginates active mitigations and follow-ups past the first page using bounded keyset pagination', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, findingAId, findingBId } = await setupFixture(db);

      // 1) Seed an open follow-up on findingA so its 500 active mitigations emit ZERO alerts.
      await call(
        'followups.create',
        {
          finding_id: findingAId,
          title: 'Baseline open follow-up for findingA',
          root_cause_summary: 'Root cause in progress.',
          fix_plan: 'Ship code fix.',
          verification_criteria: 'Tests pass.',
          remediation_kind: 'code_fix',
          due_days: 30,
        },
        admin,
        NOW
      );

      // Bulk-insert 500 active mitigations on findingA (filling the first 500-row page).
      await db`
        insert into finding_mitigations (
          finding_id, mitigation_kind, provider, rule_name, rule_expression, rule_mode,
          target_scope, false_positive_risk, deployed_at, expires_at, created_by_kind,
          created_at, updated_at
        )
        select
          ${findingAId}::uuid, 'waf_rule', 'cloudflare',
          'cf_page_fill_' || gs::text, '(http.request.uri.path eq "/api/v1/webhooks/preview")',
          'enforcing', 'POST /api/v1/webhooks/preview', 'low',
          ${NOW}::timestamptz, ${daysFromNow(20)}::timestamptz + (gs * interval '1 second'),
          'system', ${NOW}::timestamptz, ${NOW}::timestamptz
        from generate_series(1, 500) as gs`;

      // Insert active mitigation #501 on findingB with a later expires_at (unpaired -> alert!).
      const [mit501] = await db<{ id: string }[]>`
        insert into finding_mitigations (
          finding_id, mitigation_kind, provider, rule_name, rule_expression, rule_mode,
          target_scope, false_positive_risk, deployed_at, expires_at, created_by_kind,
          created_at, updated_at
        )
        values (
          ${findingBId}::uuid, 'waf_rule', 'nginx',
          'nginx_beyond_500', 'if ($args ~* "<script") { return 403; }',
          'audit_only', 'GET /invoices/view', 'low',
          ${NOW}::timestamptz, ${daysFromNow(25)}::timestamptz,
          'system', ${NOW}::timestamptz, ${NOW}::timestamptz
        )
        returning id`;

      // Bulk-insert 1,001 non-overdue open follow-ups on findingA (filling the first 1,000-row page)
      // plus 1 overdue follow-up #1002 on findingA with a later due_at... Wait: an overdue follow-up
      // has due_at < at so it sorts early; to place an eligible alerting follow-up strictly AFTER
      // row 1,000 in (due_at asc, id asc), place a verified_fixed cleanup-required follow-up with
      // due_at = daysFromNow(29) on a fixed finding (or test small page size on overdue follow-ups)!
      await db`
        insert into remediation_followups (
          finding_id, title, root_cause_summary, fix_plan, verification_criteria,
          remediation_kind, status, priority, due_at, waf_cleanup_required,
          created_by_kind, created_at, updated_at
        )
        select
          ${findingAId}::uuid, 'Page filler follow-up ' || gs::text,
          'Root cause', 'Fix plan', 'Verify',
          'code_fix', 'open', 'p2_scheduled',
          ${daysFromNow(10)}::timestamptz + (gs * interval '1 second'),
          false, 'system', ${NOW}::timestamptz, ${NOW}::timestamptz
        from generate_series(1, 1001) as gs`;

      // Follow-up #1003 on findingA is verified_fixed with waf_cleanup_required=true and
      // due_at = daysFromNow(29) (strictly past the first 1,000-row follow-up page!), on a
      // dedicated fixed findingC so it reliably triggers waf_cleanup_needed on page 2.
      const findingC = z.object({ id: z.guid() }).parse(
        await call(
          'findings.file',
          {
            source: 'scanner',
            asset_key: 'repo:acme/payments-service',
            rule_id: 'opengrep:path-traversal',
            severity: 'medium',
            title: 'Path traversal in archive download',
            location: { path: 'src/routes/archive.ts', route: '/api/v1/archive' },
          },
          SYSTEM
        )
      );
      await db`
        update findings
        set status = 'fixed', resolved_at = ${NOW}::timestamptz
        where id = ${findingC.id}::uuid`;
      const [followup1003] = await db<{ id: string }[]>`
        insert into remediation_followups (
          finding_id, title, root_cause_summary, fix_plan, verification_criteria,
          remediation_kind, status, priority, due_at, waf_cleanup_required,
          verified_at, completed_at, created_by_kind, created_at, updated_at
        )
        values (
          ${findingC.id}::uuid, 'Follow-up beyond page 1000',
          'Root cause', 'Fix plan', 'Verify',
          'code_fix', 'verified_fixed', 'p2_scheduled',
          ${daysFromNow(29)}::timestamptz, true,
          ${NOW}::timestamptz, ${NOW}::timestamptz, 'system', ${NOW}::timestamptz, ${NOW}::timestamptz
        )
        returning id`;

      // Run default sweep (page sizes 500 and 1,000): MUST reach both mit501 and followup1003!
      await db.begin((tx) => processMitigationLifecycle(tx, NOW));

      const audits = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(
        audits.some(
          (row) =>
            (row.args as { alert_kind: string; mitigation_id: string | null }).alert_kind ===
              'unpaired_mitigation' &&
            (row.args as { mitigation_id: string | null }).mitigation_id === mit501!.id
        )
      ).toBe(true);
      expect(
        audits.some(
          (row) =>
            (row.args as { alert_kind: string; followup_id: string | null }).alert_kind ===
              'waf_cleanup_needed' &&
            (row.args as { followup_id: string | null }).followup_id === followup1003!.id
        )
      ).toBe(true);
    }));

  it('triggers cleanup alerts for freshly verified follow-ups on unclosed findings while protecting reopened findings from stale reminders', () =>
    withRuntimeTestDb(async (db) => {
      const { admin, call, findingAId, findingBId } = await setupFixture(db);

      // Case 1: Fresh verification on findingA while findingA is STILL open (reopened_at is null,
      // verified_at >= last_seen_at): MUST emit waf_cleanup_needed and NOT unpaired_mitigation.
      const mitA = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingAId,
            provider: 'cloudflare',
            rule_name: 'cf_fresh_verify_a',
            rule_expression: '(http.request.uri.path eq "/api/v1/webhooks/preview")',
            rule_mode: 'enforcing',
            target_scope: 'POST /api/v1/webhooks/preview',
            ttl_days: 20,
            followup: { due_days: 10 },
          },
          admin,
          NOW
        )
      );
      await call(
        'followups.update',
        {
          id: mitA.followup_id,
          status: 'verified_fixed',
          verification_evidence: { pr: '#501', suite: 'ssrf-guard passed' },
        },
        admin,
        daysFromNow(2)
      );

      // Case 2: Finding B verified_fixed at day 2 and marked fixed, THEN reopened at day 4
      // (reopened_at = day 4 > verified_at = day 2): MUST NOT emit stale waf_cleanup_needed,
      // and MUST emit unpaired_mitigation instead!
      const mitB = mitigationsCreate.output.parse(
        await call(
          'mitigations.create',
          {
            finding_id: findingBId,
            provider: 'nginx',
            rule_name: 'nginx_reopened_b',
            rule_expression: 'if ($args ~* "<script") { return 403; }',
            rule_mode: 'audit_only',
            target_scope: 'GET /invoices/view',
            ttl_days: 20,
            followup: { due_days: 10 },
          },
          admin,
          NOW
        )
      );
      await call(
        'followups.update',
        {
          id: mitB.followup_id,
          status: 'verified_fixed',
          verification_evidence: { pr: '#502', suite: 'xss passed' },
        },
        admin,
        daysFromNow(2)
      );
      await call(
        'findings.triage',
        { id: findingBId, status: 'fixed', reason: 'Fix deployed at day 2' },
        admin,
        daysFromNow(2)
      );
      await call(
        'findings.triage',
        { id: findingBId, status: 'open', reason: 'Regression detected at day 4' },
        admin,
        daysFromNow(4)
      );

      await db.begin((tx) => processMitigationLifecycle(tx, daysFromNow(5)));

      const auditsAtDay5 = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      const findingAAlerts = auditsAtDay5
        .filter((row) => (row.args as { finding_id: string }).finding_id === findingAId)
        .map((row) => (row.args as { alert_kind: string }).alert_kind);
      const findingBAlerts = auditsAtDay5
        .filter((row) => (row.args as { finding_id: string }).finding_id === findingBId)
        .map((row) => (row.args as { alert_kind: string }).alert_kind);

      expect(findingAAlerts).toEqual(['waf_cleanup_needed']);
      expect(findingBAlerts).not.toContain('waf_cleanup_needed');
      expect(findingBAlerts).toContain('unpaired_mitigation');

      // Case 3: Once a NEW follow-up on reopened findingB is verified AFTER reopened_at (day 6 > day 4),
      // cleanup reminder triggers cleanly for the current occurrence!
      const freshFollowupB = followupsCreate.output.parse(
        await call(
          'followups.create',
          {
            finding_id: findingBId,
            mitigation_id: mitB.mitigation.id,
            title: 'Fix regression in invoice renderer',
            root_cause_summary: 'Regression reintroduced unsafe sink.',
            fix_plan: 'Restore escaped text rendering and add regression test.',
            verification_criteria: 'XSS suite passes cleanly.',
            remediation_kind: 'code_fix',
            due_days: 5,
          },
          admin,
          daysFromNow(5)
        )
      );
      await call(
        'followups.update',
        {
          id: freshFollowupB.followup.id,
          status: 'verified_fixed',
          verification_evidence: { pr: '#515', suite: 'xss regression test passed' },
        },
        admin,
        daysFromNow(6)
      );

      await db.begin((tx) => processMitigationLifecycle(tx, daysFromNow(6)));

      const auditsAtDay6 = (await auditRows(db)).filter(
        (row) =>
          row.capability === 'mitigations.lifecycle_alert' &&
          (row.args as { finding_id: string }).finding_id === findingBId
      );
      expect(
        auditsAtDay6.some(
          (row) => (row.args as { alert_kind: string }).alert_kind === 'waf_cleanup_needed'
        )
      ).toBe(true);
    }));

  it('filters out already-notified alerts BEFORE slicing with LIFECYCLE_ALERT_NOTIFY_LIMIT so alerts past 200 are delivered in order', () =>
    withRuntimeTestDb(async (db) => {
      const { findingAId } = await setupFixture(db);

      // Insert 205 overdue follow-ups with strictly increasing due_at timestamps so alert ordering
      // is deterministic (index 1..205 -> earliest due_at first).
      const inserted = await db<{ id: string }[]>`
        insert into remediation_followups (
          finding_id, title, root_cause_summary, fix_plan, verification_criteria,
          remediation_kind, status, priority, due_at, waf_cleanup_required,
          created_by_kind, created_at, updated_at
        )
        select
          ${findingAId}::uuid, 'Overdue follow-up #' || gs::text,
          'Root cause', 'Fix plan', 'Verify',
          'code_fix', 'open', 'p1_urgent',
          ${NOW}::timestamptz - ((206 - gs) * interval '1 minute'),
          false, 'system', ${NOW}::timestamptz, ${NOW}::timestamptz
        from generate_series(1, 205) as gs
        returning id`;
      expect(inserted).toHaveLength(205);
      const expectedFirst200 = inserted.slice(0, 200).map((r) => r.id);
      const expectedLast5 = inserted.slice(200).map((r) => r.id);

      // Sweep 1 delivers the first 200 alerts in exact due_at order.
      await db.begin((tx) => processMitigationLifecycle(tx, NOW));
      const sweep1Audits = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(sweep1Audits).toHaveLength(200);
      expect(sweep1Audits.map((row) => (row.args as { followup_id: string }).followup_id)).toEqual(
        expectedFirst200
      );

      // Sweep 2 skips the 200 already-notified alerts BEFORE applying the 200-alert slice and
      // delivers the remaining 5 alerts in exact order!
      await db.begin((tx) => processMitigationLifecycle(tx, NOW));
      const sweep2Audits = (await auditRows(db)).filter(
        (row) => row.capability === 'mitigations.lifecycle_alert'
      );
      expect(sweep2Audits).toHaveLength(205);
      expect(
        sweep2Audits.slice(200).map((row) => (row.args as { followup_id: string }).followup_id)
      ).toEqual(expectedLast5);

      const notices = await db<{ id: string }[]>`
        select id from inbox_notices where kind = 'workflow'`;
      expect(notices).toHaveLength(205);

      // Sweep 3 is a no-op (zero duplicates).
      await db.begin((tx) => processMitigationLifecycle(tx, NOW));
      const noticesAfterSweep3 = await db<{ id: string }[]>`
        select id from inbox_notices where kind = 'workflow'`;
      expect(noticesAfterSweep3).toHaveLength(205);
    }));
});

describe('followups capability contract & reference hygiene', () => {
  it('enforces MCP exposure flags and satisfies scripts/reference.test.ts JSON Schema & hygiene gates', () => {
    expect(exposedOverMcp(followupsList)).toBe(true);
    expect(exposedOverMcp(followupsCreate)).toBe(false);
    expect(exposedOverMcp(followupsUpdate)).toBe(false);

    for (const cap of remediationFollowupsCapabilities) {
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
