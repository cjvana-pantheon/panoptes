import { randomUUID } from 'node:crypto';
import {
  postureOutput,
  REPORT_DISCLAIMER,
  reportDecisions,
  reportPercentage,
} from '@panoptes/core';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { platformRules } from './detect/registry.js';
import { ensureDetectionRows } from './detect/store.js';
import { complianceScorecardGet } from './compliance-v2.js';
import { invoke } from './index.js';
import { invokeWith } from './invoke.js';
import { intakeApply, intakePreview } from './intake.js';
import { frameworkMapping } from './reports-coverage.js';
import { retentionCutoff, retentionWarning } from './reports-retention.js';
import {
  executivePostureOutput,
  reportsCapabilities,
  reportsPosture,
  retentionGet,
} from './reports.js';
import { ctxFor, expectCode, insertAccount, SYSTEM } from './test-support.js';

const registry = [...reportsCapabilities, intakeApply, intakePreview];
const actor = { kind: 'account', id: randomUUID(), scopes: ['read'] } as const;
async function report(app: Sql, now: Date, input: unknown = {}) {
  const ctx = ctxFor(app, { ...actor, scopes: ['read'] }, now);
  const raw = await invokeWith(registry, ctx, reportsPosture.name, input);
  // Base @panoptes/core schema remains backward-compatible alongside the extended executive digest.
  postureOutput.parse(raw);
  return executivePostureOutput.parse(raw);
}

describe('read-only operations reports', () => {
  it('renders missing coverage and unmeasured controls without inventing evidence', () =>
    withRuntimeTestDb(async (app) => {
      const r = await report(app, new Date());
      expect(r).toMatchObject({
        days: 30,
        open: 0,
        overdue: 0,
        reconstructed: false,
        weekly: [],
        retention: { months: 13, address_days: 30, last_run: null },
        responses: [],
        cases: { active: 0, overdue: 0 },
      });
      expect(new Set(r.coverage.map((row) => row.family))).toEqual(
        new Set(['Activity', 'Inventory', 'Import', 'Provider'])
      );
      expect(r.coverage.every((row) => row.status === 'Missing' && row.at === null)).toBe(true);
      expect(r.detections.length).toBeGreaterThan(0);
      expect(r.detections.every((d) => !d.fed && !d.enabled && d.alerts === 0)).toBe(true);
      expect(r.controls.filter((c) => !c.checks.length).map((c) => c.id)).toEqual([
        'RC.RP-03',
        'CP-9',
      ]);
      expect(r.controls.find((c) => c.id === 'CM-8')).toMatchObject({
        evidence: 'No active inventory.',
        open: null,
      });
      expect(r.controls.find((c) => c.id === 'AU-11')).toMatchObject({
        evidence: 'No cleanup recorded.',
      });
      expect(r.markdown.untrusted).toBe(true);
      expect(r.markdown.text.startsWith(REPORT_DISCLAIMER)).toBe(true);
      expect(await app`select id from audit_log`).toHaveLength(0);
      expect(await app`select id from detections`).toHaveLength(0);
    }));

  it('enforces the read scope for reports and policy, validates limits and audits refusals', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date();
      const denied = ctxFor(app, { ...actor, scopes: ['run'] }, now);
      for (const op of reportsCapabilities)
        await expectCode(invokeWith(registry, denied, op.name, {}), 'forbidden');
      expect(
        await app`select capability from audit_log where outcome='denied' order by id`
      ).toEqual(reportsCapabilities.map((op) => ({ capability: op.name })));
      for (const input of [
        { days: 0 },
        { days: 367 },
        { days: 0.5 },
        { days: '7' },
        { extra: true },
      ]) {
        await expectCode(report(app, now, input), 'invalid_input');
      }
      for (const days of [1, 366]) expect((await report(app, now, { days })).days).toBe(days);
      const read = ctxFor(app, { ...actor, scopes: ['read'] }, now);
      const policy = await invokeWith(registry, read, retentionGet.name, {});
      expect(policy).toEqual((await report(app, now)).retention);
    }));

  it('counts one imported finding and receipt across a retry, then exposes a recurrence', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date(Date.now() - 36 * 3600000);
      const ctx = ctxFor(app, SYSTEM, now);
      const input = {
        repository: 'demo/portal',
        workspace: 'apps/client',
        branch: 'main',
        commit_sha: 'b'.repeat(40),
        report: JSON.stringify({
          format: 'issues-v1',
          tool: 'Example',
          issues: [{ rule: 'review', severity: 'critical', path: 'view.ts', line: 12 }],
        }),
      };
      const preview = intakePreview.output.parse(
        await invokeWith(registry, ctx, intakePreview.name, input)
      );
      expect((await report(app, new Date())).open).toBe(0);
      for (const reused of [false, true]) {
        const receipt = await invokeWith(registry, ctx, intakeApply.name, {
          ...input,
          digest: preview.digest,
        });
        expect(receipt).toMatchObject({ count: 1, reused });
      }
      const first = await report(app, new Date());
      expect(first).toMatchObject({ total: { opened: 1 }, open: 1, overdue: 0 });
      expect(first.controls.find((c) => c.id === 'SI-2')?.open).toBe(1);
      expect(first.coverage.filter((c) => c.family === 'Import')).toMatchObject([
        {
          status: 'Recorded',
          subject: { text: 'demo/portal / apps/client (main)', untrusted: true },
        },
      ]);
      expect(first.coverage.find((c) => c.family === 'Inventory')?.detail).toBe('1 active asset.');
      expect(first.markdown.text).not.toContain(input.commit_sha);
      await app`update findings set status='fixed',resolved_at=now()-interval '2 hours'`;
      const next = { ...input, commit_sha: 'c'.repeat(40) };
      const more = ctxFor(app, SYSTEM, new Date());
      const second = intakePreview.output.parse(
        await invokeWith(registry, more, intakePreview.name, next)
      );
      await invokeWith(registry, more, intakeApply.name, { ...next, digest: second.digest });
      const recurrence = await report(app, new Date(Date.now() + 1000));
      expect(recurrence).toMatchObject({ total: { opened: 1, fixed: 1, reopened: 1 }, open: 1 });
      expect(recurrence.resolution).toMatchObject([
        { severity: 'critical', fixed: 1, on_time: 1, targeted: 1 },
      ]);
      expect(recurrence.coverage.filter((c) => c.family === 'Import')).toHaveLength(2);
    }));

  it('preserves original closure targets, separates risk decisions and bounds the exported text', () =>
    withRuntimeTestDb(async (app) => {
      const now = new Date('2026-08-10T10:30:00Z');
      const offset = (days: number) => new Date(now.getTime() - days * 86400000);
      await app`insert into assets(kind,key,name) values('repo','demo','Example')`;
      const rows = [
        ['critical', 'fixed', 20, 18, 'First'],
        ['critical', 'fixed', 16, 1, 'Second'],
        ['info', 'fixed', 31, 29, 'Informational'],
        ['medium', 'accepted_risk', 3, 1, '<note> | [text](link)'],
        ['medium', 'false_positive', 2, 0, 'Other'],
        ['high', 'triaged', 40, null, 'Late'],
        ['critical', 'open', 30, null, 'Current'],
      ] as const;
      for (const [severity, status, opened, closed, title] of rows) {
        await app`insert into findings(asset_id,title,source,rule_id,fingerprint,status,severity,
          first_seen_at,resolved_at,suppressed_reason)
          select id,${title},'scanner','example',${title},${status},${severity},
          ${offset(opened)},${closed === null ? null : offset(closed)},${'Explain |\n<note> ' + 'x'.repeat(600)} from assets`;
      }
      await app`update findings set severity='low',suppressed_reason='changed' where status='accepted_risk'`;
      await app`update workflow_policy set critical=1,high=1`;
      const r = await report(app, now);
      expect(r.total).toEqual({
        opened: 5,
        reopened: 0,
        fixed: 3,
        accepted_risk: 1,
        false_positive: 1,
        retired: 0,
      });
      expect(r.previous.opened).toBe(2);
      expect(r.resolution).toEqual([
        { severity: 'critical', fixed: 2, targeted: 2, on_time: 1, median_days: 8.5 },
        { severity: 'info', fixed: 1, targeted: 0, on_time: 0, median_days: 2 },
      ]);
      expect(r.risks.map((x) => x.title.text)).toEqual(['Current', 'Late']);
      expect(r.late.map((x) => x.title.text)).toEqual(['Late', 'Current']);
      expect(r.accepted[0]?.severity).toBe('medium');
      expect(r.accepted[0]?.reason?.text).toHaveLength(503);
      expect(r.markdown.text).not.toMatch(/<note>|\[text\]|changed|Explain \|/);
      expect(r.markdown.text).toContain('Explain &#124; &#60;note&#62;');
      expect(r.markdown.text).toContain('50% (1/2)');
      expect(r.weekly.reduce((sum, row) => sum + row.opened, 0)).toBe(r.total.opened);
      expect(r.weekly.every((row) => new Date(row.week).getUTCDay() === 1)).toBe(true);
      expect(
        await app`select id from report_finding_history where transition='accepted_risk'`
      ).toHaveLength(1);
    }));

  it('separates open case deadlines and completed handoffs from unrelated or proposed work', () =>
    withRuntimeTestDb(async (app) => {
      const id = await insertAccount(app);
      await app`insert into cases(title,severity,written_by_kind,opened_at,closed_at,status)
        values ('Active','critical','system',now()-interval '8 days',null,'open'),
          ('Prior','medium','system',now()-interval '60 days',now()-interval '4 days','closed')`;
      await app`insert into response_actions(action,state,target_kind,target_id,source,digest,reason,expires_at,
        proposed_by_kind,proposed_by_id,started_at)
        select 'review',s,'identity','hidden target','manual-staging',repeat('1',64),'Review access',
          now()+interval '1 day','account',${id},started
        from (values ('done',now()-interval '2 days'),('failed',now()-interval '50 days'),('proposed',null)) t(s,started)`;
      const r = await report(app, new Date(Date.now() + 1000));
      expect(r.cases).toEqual({ opened: 1, closed: 1, active: 1, overdue: 1 });
      expect(r.controls.find((c) => c.id === 'IR-4')?.evidence).toBe('1 open case.');
      expect(r.responses).toMatchObject([
        { action: { text: 'review' }, state: { text: 'done' }, total: 1 },
      ]);
      expect(r.markdown.text).not.toMatch(/hidden target|Review access/);
    }));

  it('derives fresh inputs from reported events and current feeds without disclosing source labels', () =>
    withRuntimeTestDb(async (app) => {
      await ensureDetectionRows(app);
      await app`update detections set enabled=true,last_replay_passed=true,last_run_at=now()
        where key in ('repeated_exports','role_then_export','deployment_frequency')`;
      await app`insert into events(source,ingest_key,at,action,actor_kind,outcome)
        values('local-private-label','first',now(),'export','system','success'),
          ('local-private-label','second',now()-interval '1 hour','role_change','system','success'),
          ('local-private-label','ignored',now()-interval '25 hours','sign_in','system','success'),
          ('local-private-label','future',now()+interval '1 day','member_removed','system','success'),
          ('provider-github-'||repeat('a',16),'provider',now(),'member_removed','system','success')`;
      await app`insert into alerts(detection_id,at,severity,first_event_at,last_event_at)
        select id,at,'medium',at,at from detections cross join
          (values(now()-interval '1 day'),(now()-interval '50 days')) t(at) where key='repeated_exports'`;
      await app`insert into provider_feeds(provider,source,label,created_at,configured,next_attempt_at,
        last_ok_at,collected_through,last_error,current_scope)
        select provider,'provider-'||provider||case when enabled then '-'||repeat('b',16) else '' end,
          'hidden feed label',now(),enabled,now(),now(),through,error,active
        from (values ('netlify',true,now(),null,true),('github',true,now()-interval '30 minutes',null,true),
          ('stripe',true,now(),'rate_limited',true),('cloudflare',false,null,null,true),('supabase',false,null,null,false))
          t(provider,enabled,through,error,active)`;
      const r = await report(app, new Date(Date.now() + 1000));
      expect(
        r.coverage.filter((c) => c.family === 'Activity').map((c) => [c.subject.text, c.status])
      ).toEqual([
        ['export', 'Current'],
        ['role_change', 'Stale'],
      ]);
      expect(
        Object.fromEntries(
          r.coverage.filter((c) => c.family === 'Provider').map((c) => [c.subject.text, c.status])
        )
      ).toEqual({
        netlify: 'Current',
        github: 'Stale',
        cloudflare: 'Disabled',
        stripe: 'Failed',
        supabase: 'Missing',
      });
      await app`insert into provider_feeds(provider,source,label,created_at,configured,next_attempt_at,
        last_ok_at,collected_through) values ('dependabot','provider-dependabot-'||repeat('c',16),
        'selected repository',now(),true,now(),now(),now())`;
      const selected = await report(app, new Date(Date.now() + 1000));
      expect(selected.coverage.filter((c) => c.subject.text === 'dependabot')).toMatchObject([
        { family: 'Provider', status: 'Current', detail: '1 feed.' },
      ]);
      const rule = (key: string) => r.detections.find((d) => d.key.text === key);
      expect(rule('repeated_exports')).toMatchObject({
        enabled: true,
        usable: true,
        fed: false,
        alerts: 1,
        replay_passed: true,
      });
      expect(rule('role_then_export')?.fed).toBe(false);
      expect(rule('deployment_frequency')?.fed).toBe(false);
      expect(r.controls.find((c) => c.id === 'DE.CM-09')?.evidence).toContain('0 of 4');
      expect(JSON.stringify(r)).not.toMatch(/local-private-label|hidden feed label/);
      await app`insert into events(source,ingest_key,at,action,actor_kind,actor_id,outcome)
        values('example','change',now(),'role_change','user','sample','success'),
              ('example','export',now(),'export','user','sample','success')`;
      await app`update provider_feeds set last_usable_at=now() where provider='netlify'`;
      const fresh = await report(app, new Date(Date.now() + 1000));
      for (const key of ['repeated_exports', 'role_then_export', 'deployment_frequency']) {
        expect(fresh.detections.find((d) => d.key.text === key)?.fed, key).toBe(true);
      }
      expect(fresh.controls.find((c) => c.id === 'DE.CM-09')?.evidence).toContain('3 of 4');
      await app`select prune_activity_batch()`;
      const after = await report(app, new Date());
      expect(after.retention.last_run).toMatchObject({ complete: true, removed: 0 });
      expect(after.controls.find((c) => c.id === 'AU-11')?.evidence).toContain('completed');
    }));

  it('keeps every rule mapping tied to a shipped rule and every control identifier unique', () => {
    const data = frameworkMapping();
    const ids = data.frameworks.flatMap((f) => f.controls.map((c) => c.id));
    expect(new Set(ids).size).toBe(ids.length);
    const rules = new Set(platformRules().map((rule) => rule.key));
    for (const map of data.mappings) {
      for (const id of map.ids) expect(ids).toContain(id);
      for (const rule of map.rules) expect(rules.has(rule), rule).toBe(true);
    }
    expect(reportPercentage(0, 0)).toBe('No targets');
    expect(reportDecisions(8, 11)).toContain('latest 8 of 11');
  });

  it('clamps leap days in UTC and warns only before the exact retention cutoff', () => {
    for (const [now, expected] of [
      ['2025-03-31', '2024-02-29'],
      ['2026-03-31', '2025-02-28'],
      ['2026-01-31', '2024-12-31'],
    ] as const) {
      const end = new Date(now + 'T12:00:00Z');
      const cutoff = retentionCutoff(end);
      expect(cutoff.toISOString()).toBe(expected + 'T12:00:00.000Z');
      expect(retentionWarning(cutoff, end)).toBeNull();
      expect(retentionWarning(new Date(cutoff.getTime() - 1), end)).toContain(expected);
    }
  });

  it('populates executive posture digest sections with bounded aggregates and ASCII-safe Markdown', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date('2026-12-19T12:00:00Z');
      const daysAgo = (d: number) => new Date(now.getTime() - d * 86_400_000);

      // Empty baseline is honest: 0 KEV/chains/CIEM/DSPM, 0 desktop feeds configured, 0/25 core views.
      const empty = await report(app, now);
      expect(empty.kev_exposure).toEqual({
        open_kev_findings: 0,
        open_critical: 0,
        open_high: 0,
        open_critical_high_overdue: 0,
        sla_age_buckets: { le_7d: 0, d8_to_30d: 0, gt_30d: 0 },
        critical_high_age_buckets: { le_7d: 0, d8_to_30d: 0, gt_30d: 0 },
      });
      expect(empty.attack_paths_summary.open_total).toBe(0);
      expect(empty.attack_paths_summary.top_chains).toEqual([]);
      expect(empty.ciem_dspm_summary).toMatchObject({
        ciem_total_entries: 0,
        ciem_overly_permissive: 0,
        dspm_total_classifications: 0,
        dspm_public_exposed: 0,
        dspm_unencrypted: 0,
      });
      expect(empty.hosted_and_desktop_drift.hosted).toMatchObject({
        total_enabled: 0,
        ok: 0,
        drifted: 0,
        not_run: 0,
        error: 0,
      });
      expect(empty.hosted_and_desktop_drift.desktop.total_enabled).toBe(0);
      expect(empty.hosted_and_desktop_drift.desktop.not_run).toBe(0);
      expect(empty.framework_readiness.frameworks.map((f) => f.framework)).toEqual([
        'soc2',
        'iso27001',
        'nist_csf_2',
        'cis',
        'owasp_asvs',
        'owasp_llm',
        'cnsa2_pqc',
      ]);
      expect(empty.live_telemetry_health).toMatchObject({
        expected_views: 25,
        configured_sources: 0,
        fresh_sources: 0,
        active_views: 0,
        missing_views: 25,
        errored_views: 0,
        active_suppression_rules: 0,
      });

      // Seed representative platform data.
      const adminId = await insertAccount(owner);
      const [repo] = await owner<{ id: string }[]>`
        insert into repos (name, url, branches)
        values ('acme/app', 'https://github.com/acme/app.git', array['main','staging'])
        returning id`;
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('repo', 'repo:acme/app', 'acme/app')
        returning id`;

      // 1. KEV & SLA findings across age buckets (3d, 15d, 45d) + intel KEV link.
      const [fCritKev] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status,
          first_seen_at, last_seen_at, evidence)
        values (${asset!.id}, 'fp-kev-1', 'intel', 'intel:cve-2026-9999', 'critical',
          'Exploited package flaw', 'open', ${daysAgo(3)}, ${now}, '{"kev":true}'::jsonb)
        returning id`;
      const [fHighIntel] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status,
          first_seen_at, last_seen_at)
        values (${asset!.id}, 'fp-kev-2', 'intel', 'intel:ghsa-1', 'high',
          'Linked KEV advisory', 'open', ${daysAgo(15)}, ${now})
        returning id`;
      await owner`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status,
          first_seen_at, last_seen_at)
        values
          (${asset!.id}, 'fp-old-high', 'posture', 'ciem:table_missing_rls', 'high',
           'Old RLS finding', 'open', ${daysAgo(45)}, ${now}),
          (${asset!.id}, 'fp-med-age', 'scanner', 'opengrep:xss', 'medium',
           'Medium finding', 'triaged', ${daysAgo(12)}, ${now}),
          (${asset!.id}, 'fp-fixed-kev', 'intel', 'intel:fixed', 'critical',
           'Fixed KEV finding', 'fixed', ${daysAgo(20)}, ${now})`;
      const [intelItem] = await owner<{ id: string }[]>`
        insert into intel_items (key, identifiers, title, exploited, exploit_available, severity, review_state)
        values ('GHSA-exec-1', '["CVE-2026-1111"]'::jsonb, 'KEV advisory', false, true, 'high', 'matched')
        returning id`;
      await owner`insert into intel_signals (cve, kev) values ('CVE-2026-1111', true)`;
      await owner`
        insert into intel_matches (repo_id, intel_item_id, ecosystem, package, state, finding_id)
        values (${repo!.id}, ${intelItem!.id}, 'npm', 'edge-pkg', 'open', ${fHighIntel!.id})`;
      expect(fCritKev?.id).toBeTruthy();

      // 2. Attack paths: 2 open (1 live_confirmed critical, 1 not_checked high), 1 broken ignored.
      const [entryNode] = await owner<{ id: string }[]>`
        insert into graph_nodes (kind, key, natural_key, label, source, repo, branch)
        values ('entry', 'acme/app:staging:entry:public-api', 'entry:public-api', 'Public <API> | edge', 'scanner', 'acme/app', 'staging')
        returning id`;
      const [targetNode] = await owner<{ id: string }[]>`
        insert into graph_nodes (kind, key, natural_key, label, source, repo, branch)
        values ('table', 'acme/app:staging:table:public.billing', 'table:public.billing', 'public.billing', 'scanner', 'acme/app', 'staging')
        returning id`;
      await owner`
        insert into chains (key, entry_node, target_node, path, score, status, repo, branch,
          kind, rule, severity, title, live_state)
        values
          ('chain-1', ${entryNode!.id}, ${targetNode!.id}, '[]'::jsonb, 9.5, 'open',
           'acme/app', 'staging', 'path', 'anon_to_table', 'critical',
           'Anon | <script> to billing', 'confirmed'),
          ('chain-2', ${entryNode!.id}, ${targetNode!.id}, '[]'::jsonb, 6.0, 'open',
           'acme|repo', 'feat/<branch>', 'combination', 'broad_grant', 'high',
           'Broad grant combination', 'not_checked'),
          ('chain-3', ${entryNode!.id}, ${targetNode!.id}, '[]'::jsonb, 9.9, 'broken',
           'acme/app', 'staging', 'path', 'fixed_path', 'critical',
           'Already broken chain', 'confirmed')`;

      // 3. CIEM & DSPM rows.
      const [snap] = await owner<{ id: string }[]>`
        insert into ciem_snapshots (repo_id, branch, source, created_at)
        values (${repo!.id}, 'staging', 'repo_sql', ${now})
        returning id`;
      await owner`
        insert into ciem_access_entries (snapshot_id, repo_id, branch, principal, principal_kind,
          resource_kind, resource_name, privilege, overly_permissive)
        values
          (${snap!.id}, ${repo!.id}, 'staging', 'anon', 'role', 'table', 'public.orders', 'bypass_rls', true),
          (${snap!.id}, ${repo!.id}, 'staging', 'anon', 'role', 'table', 'public.logs', 'write', true),
          (${snap!.id}, ${repo!.id}, 'staging', 'authenticated', 'role', 'table', 'public.items', 'read', false)`;
      await owner`
        insert into data_classifications (repo_id, resource_kind, resource_key, data_class, exposure, encryption)
        values
          (${repo!.id}, 'bucket', 'bucket:public-pii', 'pii', 'public', 'encrypted'),
          (${repo!.id}, 'column', 'public.users.api_secret', 'credentials', 'private', 'plaintext'),
          (${repo!.id}, 'table', 'public.docs', 'public', 'public', 'unknown')`;

      // 4. Hosted baselines (1 ok/passed, 1 drifted, 1 never run) + desktop feed updates.
      const [bOk] = await owner<{ id: string }[]>`
        insert into hosted_baselines (provider, target_key, expected, enabled)
        values ('netlify_headers', 'hub.example.com', '{"csp":true}'::jsonb, true) returning id`;
      const [bDrift] = await owner<{ id: string }[]>`
        insert into hosted_baselines (provider, target_key, expected, enabled)
        values ('netlify_headers', 'ops.example.com', '{"csp":true}'::jsonb, true) returning id`;
      await owner`
        insert into hosted_baselines (provider, target_key, expected, enabled)
        values ('supabase_auth', 'staging-auth', '{"mfa":true}'::jsonb, true)`;
      await owner`
        insert into hosted_drift_checks (baseline_id, provider, target_key, status, checked_at)
        values
          (${bOk!.id}, 'netlify_headers', 'hub.example.com', 'drifted', ${daysAgo(1)}),
          (${bOk!.id}, 'netlify_headers', 'hub.example.com', 'passed', ${now}),
          (${bDrift!.id}, 'netlify_headers', 'ops.example.com', 'passed', ${daysAgo(1)}),
          (${bDrift!.id}, 'netlify_headers', 'ops.example.com', 'drifted', ${now})`;
      await owner`
        insert into desktop_release_feeds
          (app_key, repo_name, tag_prefix, feed_base_url, manifest_files, last_version, last_status, last_checked_at)
        values
          (
            'acme-console', 'acme/app', 'acme-console-v',
            'https://downloads.example.com/acme-console/latest',
            array['latest-arm64-mac.yml', 'latest-x64-mac.yml', 'latest-x64.yml'],
            '2.4.1', 'ok', ${now}
          ),
          (
            'acme-studio', 'acme.example | [injected](https://evil.test)', 'acme-studio-v',
            'https://downloads.example.com/acme-studio/latest',
            array['latest-mac.yml', 'latest.yml'],
            '1.8.0', 'drifted', ${now}
          )`;

      // 5. Live telemetry health (1 fresh configured source with 2 active views, 1 errored view) + suppressions.
      await owner`
        insert into activity_sources (source, label, configured, last_run_at, last_outcome)
        values ('monitor-staging', 'staging', true, ${new Date(now.getTime() - 60_000)}, 'collected')`;
      await owner`
        insert into activity_views (source, view, last_collected_at, missing, error_class)
        values
          ('monitor-staging', 'auth_audit_entries', ${now}, false, null),
          ('monitor-staging', 'share_lookup_events', ${now}, false, null),
          ('monitor-staging', 'webhook_receipts', null, false, 'query_failed'),
          ('monitor-staging', 'cron_jobs', null, true, null)`;
      await owner`
        insert into finding_suppressions (name, rule_pattern, action, reason, expires_at, created_by, revoked_at)
        values
          ('Active fixture noise', 'dependabot:*', 'suppress_at_scan', 'Test fixture path', ${new Date(now.getTime() + 86_400_000)}, ${adminId}, null),
          ('Expired rule', 'gitleaks:*', 'suppress_at_scan', 'Old expired rule', ${daysAgo(1)}, ${adminId}, null),
          ('Revoked rule', 'panoptes:*', 'auto_false_positive', 'Already revoked rule', ${new Date(now.getTime() + 86_400_000)}, ${adminId}, ${now})`;

      const full = await report(app, now);

      expect(full.kev_exposure).toEqual({
        open_kev_findings: 2,
        open_critical: 1,
        open_high: 2,
        open_critical_high_overdue: 1,
        sla_age_buckets: { le_7d: 1, d8_to_30d: 2, gt_30d: 1 },
        critical_high_age_buckets: { le_7d: 1, d8_to_30d: 1, gt_30d: 1 },
      });
      expect(full.attack_paths_summary).toMatchObject({
        open_total: 2,
        live_confirmed_total: 1,
        open_by_severity: { critical: 1, high: 1, medium: 0, low: 0, info: 0 },
        live_confirmed_by_severity: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
      });
      expect(full.attack_paths_summary.top_chains).toHaveLength(2);
      expect(full.attack_paths_summary.top_chains[0]).toMatchObject({
        severity: 'critical',
        live_state: 'confirmed',
        title: { untrusted: true, text: 'Anon | <script> to billing' },
      });
      expect(full.ciem_dspm_summary).toMatchObject({
        ciem_total_entries: 3,
        ciem_overly_permissive: 2,
        ciem_high_risk_overly_permissive: 1,
        dspm_total_classifications: 3,
        dspm_public_exposed: 2,
        dspm_unencrypted: 1,
        dspm_sensitive_exposed_or_unencrypted: 2,
      });
      expect(full.hosted_and_desktop_drift.hosted).toMatchObject({
        total_enabled: 3,
        ok: 1,
        drifted: 1,
        not_run: 1,
        error: 0,
      });
      expect(full.hosted_and_desktop_drift.desktop).toMatchObject({
        total_enabled: 2,
        ok: 1,
        drifted: 1,
        not_run: 0,
        error: 0,
      });
      expect(full.framework_readiness.frameworks.find((f) => f.framework === 'soc2')).toMatchObject(
        {
          failing_controls: 2,
        }
      );
      expect(full.live_telemetry_health).toMatchObject({
        expected_views: 25,
        configured_sources: 1,
        fresh_sources: 1,
        active_views: 2,
        errored_views: 1,
        missing_views: 22,
        active_suppression_rules: 1,
      });

      // Markdown renders all 6 sections, escapes untrusted HTML/pipes, and is ASCII-safe.
      const md = full.markdown.text;
      expect(md).toContain('## KEV exposure and SLA backlog');
      expect(md).toContain('## Attack paths');
      expect(md).toContain('## CIEM and DSPM exposure');
      expect(md).toContain('## Hosted and desktop drift');
      expect(md).toContain('## Framework readiness');
      expect(md).toContain('## Live telemetry health');
      expect(md).toContain('Anon &#124; &#60;script&#62; to billing');
      expect(md).not.toContain('<script>');
      expect(full.hosted_and_desktop_drift.desktop.feeds[0]).toMatchObject({
        app_key: 'acme-console',
        last_version: { untrusted: true, text: '2.4.1' },
        last_status: 'ok',
      });
      expect(md).toContain('acme-console');
      expect(md).toContain('2&#46;4&#46;1');
      expect(md).toContain('acme&#124;repo@feat&#47;&#60;branch&#62;');
      expect(md).not.toContain('acme|repo');
      expect(md).not.toContain('<branch>');
      expect(md).toContain('acme&#46;example &#124; &#91;injected&#93;');
      expect(md).not.toContain('[injected](https://evil.test)');
      expect(md).toContain('2 / 25');
      expect(/^[\x20-\x7E\n]+$/.test(md)).toBe(true);
    }));

  it('agrees with the compliance scorecard and explains warnings and an empty review scope', () =>
    withRuntimeTestDb(async (app, owner) => {
      const now = new Date();
      const admin = await insertAccount(owner);
      const run = (name: string, input: unknown, at = now) =>
        invoke(ctxFor(app, { kind: 'account', id: admin, scopes: ['admin'] }, at), name, input);
      const compare = async (framework: string) => {
        const { framework_readiness } = await report(app, now);
        const scorecard = complianceScorecardGet.output.parse(
          await run('compliance.scorecard_get', {})
        );
        expect(
          framework_readiness.frameworks.map((fw) => ({
            framework: fw.framework,
            total: fw.total_controls,
            passing: fw.passing_controls,
            failing: fw.failing_controls,
            unverified: fw.unverified_controls,
            open: fw.open_findings,
          }))
        ).toEqual(
          scorecard.frameworks.map((fw) => ({
            framework: fw.framework,
            total: fw.total_controls,
            passing: fw.pass_controls,
            failing: fw.fail_controls,
            unverified: fw.warn_controls + fw.not_run_controls,
            open: fw.open_findings,
          }))
        );
        return {
          note: framework_readiness.note,
          readiness: framework_readiness.frameworks.find((fw) => fw.framework === framework)!,
          scorecard: scorecard.frameworks.find((fw) => fw.framework === framework)!,
        };
      };

      // A fixed secret with nobody selected for access review is a warning on CC6.2, not a pass.
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('repo', 'repo:acme/ledger', 'acme/ledger') returning id`;
      await owner`
        insert into findings
          (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at,
           last_seen_at, resolved_at)
        values ('scanner', ${asset!.id}, 'gitleaks:generic-api-key', 'fp-1', 'Leaked API token',
                'high', 'fixed', ${now}, ${now}, ${now})`;
      const empty = await compare('soc2');
      expect(empty.scorecard).toMatchObject({ pass_controls: 0, warn_controls: 1 });
      expect(empty.readiness).toMatchObject({ passing_controls: 0, verified_pct: 0 });
      expect(empty.note).toContain('Access-review scope is empty (0 identities selected).');
      expect(empty.note).toContain('Unverified includes controls with a warning');
      expect(empty.note).toContain('SOC 2 Trust Services Criteria (1)');

      // Recorded posture checks count.
      await run('guardrails.llm_mcp_audit', {});
      const audited = await compare('owasp_llm');
      expect(audited.readiness.passing_controls).toBeGreaterThan(0);

      // A newer drill that found issues ends the pass of an older one.
      const drill = {
        framework: 'soc2',
        control_id: 'CC7.4',
        drill_kind: 'incident_response',
        title: 'Northwind Ledger exercise',
      };
      const passingBefore = (await compare('soc2')).readiness.passing_controls;
      await run('controls.drills_record', {
        ...drill,
        outcome: 'passed',
        performed_date: '2026-01-10',
      });
      expect((await compare('soc2')).readiness.passing_controls).toBe(passingBefore + 1);
      await run('controls.drills_record', {
        ...drill,
        outcome: 'issues_found',
        performed_date: '2026-02-10',
      });
      expect((await compare('soc2')).readiness.passing_controls).toBe(passingBefore);
    }));
});
