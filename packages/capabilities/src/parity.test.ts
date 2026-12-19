// Isolated Postgres tests for parity capabilities: CIEM list/summary, DSPM
// list/classify, hosted baselines/drift, compliance framework coverage & rule
// overrides, opt-in scans.launch kinds, active-admin checks and adversarial cursors.

import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { ciemCapabilities } from './ciem.js';
import { type Actor, encodeCursor, exposedOverMcp } from './define.js';
import { dspmCapabilities, dspmClassify } from './dspm.js';
import { controlsMappingSet, frameworkCoverageCapabilities } from './framework-coverage.js';
import { hostedBaselineSet, hostedCapabilities } from './hosted.js';
import { invoke } from './index.js';
import { NOW, SYSTEM, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const ADVERSARIAL_CURSORS = [
  '',
  'not-base64!!!',
  Buffer.from('{"a":1}', 'utf8').toString('base64url'),
  encodeCursor(['only-one']),
  encodeCursor(['2026-12-01T00:00:00.000000Z', 'not-a-uuid', 'x']),
  encodeCursor(['0000-00-00T00:00:00.000000Z', randomUUID(), 'x']),
  encodeCursor(['2026-12-01T00:00:00.000000Z', randomUUID(), 'bad\u0000nul']),
  encodeCursor(['2026-12-01T00:00:00.000000Z', randomUUID(), 'bad\ud800surrogate']),
  encodeCursor(['2026-12-01T00:00:00.000000Z', randomUUID(), '   ']),
  encodeCursor(['netlify_headers', 'bad\u0000key']),
  encodeCursor(['netlify_headers', "'; drop table hosted_baselines;--"]),
  'a'.repeat(600),
];

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read']);
  const runToken = tokenActor(randomUUID(), ['run']);
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
  return { admin, member, readToken, runToken, adminToken };
}

describe('CIEM capabilities', () => {
  it('lists and summarizes stored access entries with untrusted wrapping, paging and adversarial cursor rejection', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken } = await setupActors(owner);
      const repo = (await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/hub',
        url: 'https://github.com/acme/hub.git',
      })) as { id: string };
      const [snap] = await app<{ id: string }[]>`
        insert into ciem_snapshots (repo_id, branch, commit_sha, source, summary, created_at)
        values (${repo.id}, 'staging', ${'b'.repeat(40)}, 'repo_sql', '{"tables":2}'::jsonb, ${NOW})
        returning id`;
      const t1 = new Date('2026-12-05T10:00:00.000Z');
      const t2 = new Date('2026-12-05T11:00:00.000Z');
      const t3 = new Date('2026-12-05T12:00:00.000Z');
      const longQuotedName = '\u00e9"'.repeat(150); // 300 chars of non-ASCII + quotes
      await app`
        insert into ciem_access_entries
          (snapshot_id, repo_id, branch, principal, principal_kind, resource_kind, resource_name,
           privilege, overly_permissive, risk_reason, source_path, attrs, observed_at)
        values
          (${snap!.id}, ${repo.id}, 'staging', 'anon', 'role', 'table', 'public.inventory_items',
           'write', true, 'Broad write grant to anon', 'supabase/migrations/001.sql', '{"grant":"all"}'::jsonb, ${t3}),
          (${snap!.id}, ${repo.id}, 'staging', 'security_definer', 'definer', 'function', ${longQuotedName},
           'bypass_rls', true, 'Missing search_path', 'supabase/migrations/002.sql', '{}'::jsonb, ${t2}),
          (${snap!.id}, ${repo.id}, 'staging', 'authenticated', 'role', 'table', 'public.projects',
           'read', false, null, 'supabase/migrations/003.sql', '{}'::jsonb, ${t1})`;

      const page1 = (await invoke(ctxFor(app, readToken, NOW), 'ciem.list', {
        repo: 'acme/hub',
        limit: 2,
      })) as { items: Record<string, unknown>[]; next_cursor: string | null };
      expect(page1.items).toHaveLength(2);
      expect(page1.next_cursor).not.toBeNull();
      expect((page1.next_cursor ?? '').length).toBeLessThanOrEqual(512);
      expect(page1.items[0]).toMatchObject({
        repo: 'acme/hub',
        principal: { untrusted: true, text: 'anon' },
        resource_name: { untrusted: true, text: 'public.inventory_items' },
        overly_permissive: true,
        risk_reason: { untrusted: true, text: 'Broad write grant to anon' },
      });

      const page2 = (await invoke(ctxFor(app, readToken, NOW), 'ciem.list', {
        repo: 'acme/hub',
        limit: 2,
        cursor: page1.next_cursor,
      })) as { items: Record<string, unknown>[]; next_cursor: string | null };
      expect(page2.items).toHaveLength(1);
      expect(page2.next_cursor).toBeNull();

      const onlyRisky = (await invoke(ctxFor(app, readToken, NOW), 'ciem.list', {
        overly_permissive: true,
        q: 'Missing search_path',
      })) as { items: Record<string, unknown>[] };
      expect(onlyRisky.items).toHaveLength(1);

      const summary = (await invoke(ctxFor(app, readToken, NOW), 'ciem.summary', {
        repo: 'acme/hub',
      })) as {
        total_entries: number;
        overly_permissive_count: number;
        latest_snapshot_at: Date;
        top_risks: { privilege: string }[];
      };
      expect(summary.total_entries).toBe(3);
      expect(summary.overly_permissive_count).toBe(2);
      expect(summary.latest_snapshot_at).toEqual(NOW);
      // bypass_rls sorts above write in top_risks
      expect(summary.top_risks.map((r) => r.privilege)).toEqual(['bypass_rls', 'write']);

      // Scope check & adversarial cursors
      await expectCode(invoke(ctxFor(app, runToken, NOW), 'ciem.list', {}), 'forbidden');
      for (const bad of ADVERSARIAL_CURSORS) {
        await expectCode(
          invoke(ctxFor(app, readToken, NOW), 'ciem.list', { cursor: bad }),
          'invalid_input'
        );
      }
      expect(ciemCapabilities.every((c) => exposedOverMcp(c))).toBe(true);
    }));
});

describe('DSPM capabilities', () => {
  it('enforces admin accountOnly on dspm.classify and lists classifications with counts and cursor checks', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, adminToken } = await setupActors(owner);
      expect(exposedOverMcp(dspmClassify)).toBe(false);
      expect(dspmCapabilities).toHaveLength(2);

      // Non-admin and token callers cannot classify
      const input = {
        resource_kind: 'column',
        resource_key: 'public.customers.stripe_customer_id',
        data_class: 'financial',
        exposure: 'authenticated',
        encryption: 'unknown',
        reason: 'Reviewed Stripe customer identifier column',
      };
      await expectCode(invoke(ctxFor(app, member, NOW), 'dspm.classify', input), 'forbidden');
      await expectCode(invoke(ctxFor(app, adminToken, NOW), 'dspm.classify', input), 'forbidden');
      await expectCode(invoke(ctxFor(app, SYSTEM, NOW), 'dspm.classify', input), 'forbidden');

      // Preserve repo/asset_key on update when omitted
      await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/hub',
        url: 'https://github.com/acme/hub.git',
      });
      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/hub',
        name: 'acme/hub',
      });
      const initialLinked = (await invoke(ctxFor(app, admin, NOW), 'dspm.classify', {
        ...input,
        repo: 'acme/hub',
        asset_key: 'repo:acme/hub',
      })) as { repo: string | null; asset_key: string | null };
      expect(initialLinked).toMatchObject({
        repo: 'acme/hub',
        asset_key: 'repo:acme/hub',
      });

      const updatedWithoutRefs = (await invoke(ctxFor(app, admin, NOW), 'dspm.classify', {
        ...input,
        exposure: 'private',
      })) as { repo: string | null; asset_key: string | null };
      expect(updatedWithoutRefs).toMatchObject({
        repo: 'acme/hub',
        asset_key: 'repo:acme/hub',
      });

      const saved = (await invoke(ctxFor(app, admin, NOW), 'dspm.classify', input)) as {
        id: string;
        data_class: string;
        manual_override: boolean;
        source: string;
        resource_key: { untrusted: boolean; text: string };
      };
      expect(saved).toMatchObject({
        data_class: 'financial',
        manual_override: true,
        source: 'manual',
        resource_key: { untrusted: true, text: 'public.customers.stripe_customer_id' },
      });

      await invoke(ctxFor(app, admin, new Date(NOW.getTime() + 1000)), 'dspm.classify', {
        resource_kind: 'bucket',
        resource_key: 'bucket:org-files',
        data_class: 'pii',
        exposure: 'public',
        encryption: 'encrypted',
        reason: 'Flagged public exposure pending bucket review',
      });

      const list = (await invoke(ctxFor(app, readToken, NOW), 'dspm.list', {})) as {
        items: Record<string, unknown>[];
        counts: { data_class: string; total: number; exposed_public: number }[];
      };
      expect(list.items).toHaveLength(2);
      expect(list.counts.find((c) => c.data_class === 'pii')).toEqual({
        data_class: 'pii',
        total: 1,
        exposed_public: 1,
      });
      expect(list.counts.find((c) => c.data_class === 'financial')).toEqual({
        data_class: 'financial',
        total: 1,
        exposed_public: 0,
      });

      // Demoted admin with stale scope is refused at point of use
      await owner`update accounts set role = 'member' where id = ${admin.id}`;
      await expectCode(invoke(ctxFor(app, admin, NOW), 'dspm.classify', input), 'forbidden');

      for (const bad of ADVERSARIAL_CURSORS) {
        await expectCode(
          invoke(ctxFor(app, readToken, NOW), 'dspm.list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));
});

describe('Hosted baseline capabilities', () => {
  it('validates HTTPS public target URLs, records baselines, joins latest drift check and enforces admin accountOnly', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, adminToken } = await setupActors(owner);
      expect(exposedOverMcp(hostedBaselineSet)).toBe(false);
      expect(hostedCapabilities).toHaveLength(2);

      // Refuses non-HTTPS, IP literals, loopback, local/internal, non-443 ports, fragments, credentials
      for (const badUrl of [
        'http://ops.example.test',
        'https://127.0.0.1/',
        'https://169.254.169.254/latest/meta-data',
        'https://[::1]/',
        'https://localhost/',
        'https://ops.internal/',
        'https://ops.home.arpa/',
        'https://ops.example.test:8443/',
        'https://ops.example.test/#frag',
        'https://user:pass@ops.example.test/',
      ]) {
        await expectCode(
          invoke(ctxFor(app, admin, NOW), 'hosted.baseline_set', {
            provider: 'netlify_headers',
            target_key: 'ops.example.test',
            target_url: badUrl,
            expected: { require_csp: true },
          }),
          'invalid_input'
        );
      }

      const validInput = {
        provider: 'netlify_headers',
        target_key: 'ops.example.test',
        target_url: 'https://ops.example.test',
        expected: { require_csp: true, require_hsts_subdomains: true },
      };
      await expectCode(
        invoke(ctxFor(app, member, NOW), 'hosted.baseline_set', validInput),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(app, adminToken, NOW), 'hosted.baseline_set', validInput),
        'forbidden'
      );

      const created = (await invoke(
        ctxFor(app, admin, NOW),
        'hosted.baseline_set',
        validInput
      )) as {
        baseline: { id: string; provider: string; target_key: string };
        created: boolean;
      };
      expect(created.created).toBe(true);

      await app`
        insert into hosted_drift_checks (baseline_id, provider, target_key, status, diffs, observed, checked_at)
        values (${created.baseline.id}, 'netlify_headers', 'ops.example.test', 'drifted',
                '[{"field":"content-security-policy"}]'::jsonb, '{"has_csp":false}'::jsonb, ${NOW})`;

      const listed = (await invoke(ctxFor(app, readToken, NOW), 'hosted.baselines_list', {
        provider: 'netlify_headers',
      })) as {
        items: {
          target_key: string;
          latest_check: { status: string; diffs: { untrusted: boolean; text: string } } | null;
        }[];
      };
      expect(listed.items).toHaveLength(1);
      expect(listed.items[0]?.latest_check).toMatchObject({
        status: 'drifted',
        diffs: { untrusted: true, text: '[{"field":"content-security-policy"}]' },
      });

      for (const bad of ADVERSARIAL_CURSORS) {
        await expectCode(
          invoke(ctxFor(app, readToken, NOW), 'hosted.baselines_list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));
});

describe('Compliance framework coverage & mapping overrides', () => {
  it('starts unverified on an empty desk, aggregates open findings across all four frameworks, and honors DB overrides', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, adminToken } = await setupActors(owner);
      expect(exposedOverMcp(controlsMappingSet)).toBe(false);
      expect(frameworkCoverageCapabilities).toHaveLength(2);

      // Empty DB must be honest: zero passing controls, all unverified
      const empty = (await invoke(
        ctxFor(app, readToken, NOW),
        'controls.framework_coverage',
        {}
      )) as {
        frameworks: {
          framework: string;
          total_controls: number;
          failing_controls: number;
          passing_controls: number;
          unverified_controls: number;
        }[];
      };
      expect(empty.frameworks.map((f) => f.framework)).toEqual([
        'soc2',
        'iso27001',
        'nist_csf_2',
        'cis',
        'owasp_asvs',
        'owasp_llm',
        'cnsa2_pqc',
      ]);
      for (const fw of empty.frameworks) {
        expect(fw.total_controls).toBeGreaterThan(0);
        expect(fw.failing_controls).toBe(0);
        expect(fw.passing_controls).toBe(0);
        expect(fw.unverified_controls).toBe(fw.total_controls);
      }

      // Seed active repo asset and findings across rule families
      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/hub',
        name: 'acme/hub',
      });
      for (const item of [
        {
          source: 'posture',
          rule_id: 'ciem:table_missing_rls',
          severity: 'high',
          title: 'Missing RLS',
        },
        {
          source: 'posture',
          rule_id: 'hosted_drift:missing_csp',
          severity: 'high',
          title: 'Ops missing CSP',
        },
        {
          source: 'scanner',
          rule_id: 'opengrep:sql-injection',
          severity: 'critical',
          title: 'SQLi',
        },
        { source: 'posture', rule_id: 'dspm:exposed_pii', severity: 'high', title: 'Exposed PII' },
        // Second identical rule/source and a fixed historical finding to verify SQL GROUP BY
        // counts active open findings accurately and ignores closed rows.
        {
          source: 'posture',
          rule_id: 'ciem:table_missing_rls',
          severity: 'high',
          title: 'Missing RLS on second table',
          anchor: 'table-2',
        },
        {
          source: 'posture',
          rule_id: 'ciem:table_missing_rls',
          severity: 'medium',
          title: 'Historical fixed RLS finding',
          anchor: 'table-fixed',
        },
      ]) {
        await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
          ...item,
          asset_key: 'repo:acme/hub',
        });
      }
      await app`update findings set status = 'fixed' where title = 'Historical fixed RLS finding'`;

      // Record approved desk control evidence for CM-8
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        revision: 0,
        action: 'submit',
        reference: 'Review-2026-Q4',
        summary: 'Verified component inventory',
        valid_through: '2027-06-01',
      });
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        revision: 1,
        action: 'approve',
        slot: 1,
        review_note: 'Approved for Q4',
      });

      const soc2 = (await invoke(ctxFor(app, readToken, NOW), 'controls.framework_coverage', {
        framework: 'soc2',
      })) as {
        frameworks: {
          open_findings: number;
          controls: {
            control_id: string;
            status: string;
            open_findings: number;
            desk_control_id: string | null;
            desk_approved_evidence: number;
          }[];
        }[];
      };
      const controls = soc2.frameworks[0]!.controls;
      expect(soc2.frameworks[0]!.open_findings).toBe(5);
      expect(controls.find((c) => c.control_id === 'CC6.1')).toMatchObject({
        status: 'failing',
        open_findings: 2,
      });
      expect(controls.find((c) => c.control_id === 'CC6.6')).toMatchObject({
        status: 'failing',
        open_findings: 1,
      });
      expect(controls.find((c) => c.control_id === 'CC6.7')).toMatchObject({
        status: 'failing',
        open_findings: 1,
      });
      expect(controls.find((c) => c.control_id === 'CC7.1')).toMatchObject({
        status: 'failing',
        open_findings: 1,
      });
      // CC8.1 links to CM-8 which has approved desk evidence and zero open findings -> passing
      expect(controls.find((c) => c.control_id === 'CC8.1')).toMatchObject({
        status: 'passing',
        open_findings: 0,
        desk_control_id: 'CM-8',
        desk_approved_evidence: 1,
      });

      // DB override: non-admin/token refused; admin can disable a built-in prefix
      await expectCode(
        invoke(ctxFor(app, member, NOW), 'controls.mapping_set', {
          framework: 'soc2',
          control_id: 'CC6.1',
          control_title: 'Logical access',
          rule_prefix: 'ciem:',
          enabled: false,
        }),
        'forbidden'
      );
      await expectCode(
        invoke(ctxFor(app, adminToken, NOW), 'controls.mapping_set', {
          framework: 'soc2',
          control_id: 'CC6.1',
          control_title: 'Logical access',
          rule_prefix: 'ciem:',
          enabled: false,
        }),
        'forbidden'
      );
      await invoke(ctxFor(app, admin, NOW), 'controls.mapping_set', {
        framework: 'soc2',
        control_id: 'CC6.1',
        control_title: 'Logical access security and least privilege',
        desk_control_id: 'DE.CM-09',
        rule_prefix: 'ciem:',
        finding_source: 'posture',
        enabled: false,
        notes: 'Temporarily remapped to custom control',
      });
      const afterOverride = (await invoke(
        ctxFor(app, readToken, NOW),
        'controls.framework_coverage',
        { framework: 'soc2' }
      )) as typeof soc2;
      expect(
        afterOverride.frameworks[0]!.controls.find((c) => c.control_id === 'CC6.1')
      ).toMatchObject({ open_findings: 0, status: 'unverified' });
    }));
});

describe('scans.launch for parity kinds', () => {
  it('queues deduplicated opt-in parity jobs for ciem, dspm, probe, hosted_drift, crawl and liveness', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await setupActors(owner);
      await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/hub',
        url: 'https://github.com/acme/hub.git',
        branches: ['main', 'staging'],
      });
      for (const [kind, expectedKind, needsRepo] of [
        ['ciem', 'ciem.scan', true],
        ['dspm', 'dspm.scan', true],
        ['probe', 'probe.functions', false],
        ['hosted_drift', 'drift.hosted', false],
        ['crawl', 'crawl.site', false],
        ['liveness', 'secrets.liveness', false],
      ] as const) {
        const first = (await invoke(ctxFor(app, admin, NOW), 'scans.launch', {
          kind,
          ...(needsRepo ? { repo: 'acme/hub' } : {}),
        })) as { jobs: { kind: string; deduplicated: boolean }[] };
        expect(first.jobs).toHaveLength(1);
        expect(first.jobs[0]).toMatchObject({ kind: expectedKind, deduplicated: false });
        const second = (await invoke(ctxFor(app, admin, NOW), 'scans.launch', {
          kind,
          ...(needsRepo ? { repo: 'acme/hub' } : {}),
        })) as { jobs: { kind: string; deduplicated: boolean }[] };
        expect(second.jobs[0]?.deduplicated).toBe(true);
      }
    }));
});
