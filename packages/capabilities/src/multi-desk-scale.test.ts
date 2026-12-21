import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  evaluateRundownDualClocks,
  DEFAULT_WORKFLOW_DAYS,
  type EffectiveClockSlaRule,
} from './clock-policy.js';
import { complianceEvidenceExport } from './compliance-v2.js';
import { controlsCapabilities } from './controls.js';
import type { Actor } from './define.js';
import { governanceGrants, governanceScopeGet, governanceScopeSet } from './governance.js';
import { intakeApply, intakeCapabilities, intakePreview } from './intake.js';
import { resolveInstallationIdentity } from './installation.js';
import { invokeWith } from './invoke.js';
import { findingsGroups } from './refined.js';
import { reportsPosture } from './reports.js';
import { rundownList } from './rundown.js';
import { servicesCapabilities } from './services.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';
import { viewsCapabilities } from './views.js';

const HOUR = 3_600_000;
const DAY = 24 * HOUR;
const ago = (ms: number, from = NOW) => new Date(from.getTime() - ms);

function accountActor(id: string, role: 'admin' | 'member'): Actor {
  return {
    kind: 'account',
    id,
    scopes: role === 'admin' ? ['admin'] : ['read', 'triage', 'run'],
  };
}

const readerToken: Actor = tokenActor('00000000-0000-4000-8000-0000000000c1', ['read']);

describe('multi-desk scale, dual-clock rundown, services preview, governance & installation identity', () => {
  it(
    'handles 1,020 unassigned multi-workspace findings across repeated workflow paths, exact group totals, filters, and saved findings views',
    () =>
      withRuntimeTestDb(async (db: Sql) => {
        const adminId = await insertAccount(db, { role: 'admin' });
        const memberId = await insertAccount(db, { role: 'member' });
        const admin = accountActor(adminId, 'admin');
        const member = accountActor(memberId, 'member');

        // 4 repos + 1 PR asset across 6 distinct workspaces sharing .github/workflows/ci.yml
        const repoConfigs = [
          {
            key: 'repo:northwind/api-gateway',
            name: 'northwind/api-gateway',
            branch: 'main',
            workspaces: ['apps/api', 'packages/auth'],
          },
          {
            key: 'repo:northwind/web-portal',
            name: 'northwind/web-portal',
            branch: 'release/2027-q1',
            workspaces: ['apps/web'],
          },
          {
            key: 'repo:acme/billing-core',
            name: 'acme/billing-core',
            branch: 'main',
            workspaces: ['apps/billing', '.'],
          },
          {
            key: 'repo:acme/infra-ops',
            name: 'acme/infra-ops',
            branch: 'prod',
            workspaces: ['infra/prod'],
          },
        ] as const;

        const assetIds = new Map<string, string>();
        for (const cfg of repoConfigs) {
          const [asset] = await db<{ id: string }[]>`
          insert into assets(key, kind, name)
          values(${cfg.key}, 'repo', ${cfg.name})
          returning id`;
          if (!asset) throw new Error('asset insert failed');
          assetIds.set(cfg.key, asset.id);
        }

        const [prAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name, parent_id)
        values('pull:northwind/api-gateway#42', 'pull_request', 'northwind/api-gateway#42', ${assetIds.get('repo:northwind/api-gateway') ?? null})
        returning id`;
        if (!prAsset) throw new Error('pr asset insert failed');

        // Seed 1,020 unassigned findings in batches across the 4 repos, 6 workspaces, and PR asset,
        // all hitting repeated .github/workflows/ci.yml paths plus distinct rules.
        const totalTarget = 1020;
        const rowsToInsert: {
          asset_id: string;
          fingerprint: string;
          source: string;
          rule_id: string;
          severity: string;
          title: string;
          status: string;
          first_seen_at: Date;
          last_seen_at: Date;
          location: Record<string, string | number>;
        }[] = [];

        // First 6 showcase rows: repeated .github/workflows/ci.yml across all 6 workspaces + PR asset
        // Row 0: high-severity finding seen 2 days ago -> due in 28 days (next month), sits in `this_week`!
        rowsToInsert.push({
          asset_id: assetIds.get('repo:northwind/api-gateway')!,
          fingerprint: 'scale-showcase-0',
          source: 'scanner',
          rule_id: 'gh-actions:unpinned-action',
          severity: 'high',
          title: 'Unpinned GitHub Action in CI workflow',
          status: 'open',
          first_seen_at: ago(2 * DAY),
          last_seen_at: ago(2 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 14,
            branch: 'main',
            workspace: 'apps/api',
          },
        });
        // Row 1: same workflow path on PR asset `pull:northwind/api-gateway#42`
        rowsToInsert.push({
          asset_id: prAsset.id,
          fingerprint: 'scale-showcase-1',
          source: 'scanner',
          rule_id: 'gh-actions:unpinned-action',
          severity: 'critical',
          title: 'Unpinned GitHub Action in PR workflow',
          status: 'open',
          first_seen_at: ago(1 * DAY),
          last_seen_at: ago(1 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 14,
            workspace: 'packages/auth',
          },
        });
        // Row 2: overdue high finding on acme/billing-core
        rowsToInsert.push({
          asset_id: assetIds.get('repo:acme/billing-core')!,
          fingerprint: 'scale-showcase-2',
          source: 'scanner',
          rule_id: 'gh-actions:unpinned-action',
          severity: 'high',
          title: 'Overdue workflow permission leak',
          status: 'open',
          first_seen_at: ago(35 * DAY),
          last_seen_at: ago(1 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 22,
            branch: 'main',
            workspace: 'apps/billing',
          },
        });
        // Row 3: high finding on northwind/web-portal release branch
        rowsToInsert.push({
          asset_id: assetIds.get('repo:northwind/web-portal')!,
          fingerprint: 'scale-showcase-3',
          source: 'scanner',
          rule_id: 'gh-actions:unpinned-action',
          severity: 'high',
          title: 'Release workflow token scope too broad',
          status: 'open',
          first_seen_at: ago(3 * DAY),
          last_seen_at: ago(1 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 19,
            branch: 'release/2027-q1',
            workspace: 'apps/web',
          },
        });
        // Row 4: medium finding due within 4 days on acme/infra-ops
        rowsToInsert.push({
          asset_id: assetIds.get('repo:acme/infra-ops')!,
          fingerprint: 'scale-showcase-4',
          source: 'scanner',
          rule_id: 'gh-actions:unpinned-action',
          severity: 'medium',
          title: 'Infra workflow write-all permission',
          status: 'open',
          first_seen_at: ago(86 * DAY),
          last_seen_at: ago(1 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 9,
            branch: 'prod',
            workspace: 'infra/prod',
          },
        });
        // Row 5: low finding with no near deadline on repo root workspace `.`
        rowsToInsert.push({
          asset_id: assetIds.get('repo:acme/billing-core')!,
          fingerprint: 'scale-showcase-5',
          source: 'scanner',
          rule_id: 'gh-actions:cache-poisoning',
          severity: 'low',
          title: 'Workflow cache key lacks lockfile hash',
          status: 'open',
          first_seen_at: ago(5 * DAY),
          last_seen_at: ago(1 * DAY),
          location: {
            path: '.github/workflows/ci.yml',
            line: 31,
            branch: 'main',
            workspace: '.',
          },
        });

        // Remaining 1,014 unassigned findings distributed across the 4 repos, 6 workspaces, and 25 rules
        const workspaceTriples: { assetKey: string; branch: string; workspace: string }[] = [
          { assetKey: 'repo:northwind/api-gateway', branch: 'main', workspace: 'apps/api' },
          { assetKey: 'repo:northwind/api-gateway', branch: 'main', workspace: 'packages/auth' },
          {
            assetKey: 'repo:northwind/web-portal',
            branch: 'release/2027-q1',
            workspace: 'apps/web',
          },
          { assetKey: 'repo:acme/billing-core', branch: 'main', workspace: 'apps/billing' },
          { assetKey: 'repo:acme/billing-core', branch: 'main', workspace: '.' },
          { assetKey: 'repo:acme/infra-ops', branch: 'prod', workspace: 'infra/prod' },
        ];
        const severities = ['medium', 'low', 'info', 'high'] as const;

        for (let idx = rowsToInsert.length; idx < totalTarget; idx += 1) {
          const target = workspaceTriples[idx % workspaceTriples.length]!;
          const sev = severities[idx % severities.length]!;
          const ruleNum = idx % 20;
          const path =
            idx % 3 === 0
              ? '.github/workflows/ci.yml'
              : `${target.workspace}/src/module-${ruleNum}.ts`;
          rowsToInsert.push({
            asset_id: assetIds.get(target.assetKey)!,
            fingerprint: `scale-bulk-${idx}`,
            source: 'scanner',
            rule_id: `sec:rule-${String(ruleNum).padStart(2, '0')}`,
            severity: sev,
            title: `Synthetic multi-workspace rule ${ruleNum}`,
            status: 'open',
            first_seen_at: ago(1 * DAY),
            last_seen_at: ago(1 * DAY),
            location: {
              path,
              line: 10 + (idx % 50),
              branch: target.branch,
              workspace: target.workspace,
            },
          });
        }

        // Batch insert all 1,020 rows cleanly
        for (let start = 0; start < rowsToInsert.length; start += 200) {
          const slice = rowsToInsert.slice(start, start + 200);
          await db`
          insert into findings ${db(
            slice.map((r) => ({
              asset_id: r.asset_id,
              fingerprint: r.fingerprint,
              source: r.source,
              rule_id: r.rule_id,
              severity: r.severity,
              title: r.title,
              status: r.status,
              owner_account_id: null,
              first_seen_at: r.first_seen_at,
              last_seen_at: r.last_seen_at,
              location: db.json(r.location),
            }))
          )}`;
        }

        // 1. Verify rundown.list at 1,020 scale
        const page = rundownList.output.parse(
          await invokeWith([rundownList], ctxFor(db, member, NOW), 'rundown.list', {
            limit: 25,
            owner: 'unassigned',
          })
        );
        expect(page.totals.open).toBe(1020);
        expect(page.totals.unassigned).toBe(1020);
        expect(page.can_triage).toBe(true);
        expect(page.items).toHaveLength(25);

        // Read-only token gets can_triage = false
        const readOnlyPage = rundownList.output.parse(
          await invokeWith([rundownList], ctxFor(db, readerToken, NOW), 'rundown.list', {
            limit: 5,
          })
        );
        expect(readOnlyPage.can_triage).toBe(false);

        // Verify WHERE enrichment distinguishes repeated .github/workflows/ci.yml across repos, branches, PRs, and workspaces
        const prRow = page.items.find(
          (item) => item.asset_key?.text === 'pull:northwind/api-gateway#42'
        );
        expect(prRow).toBeDefined();
        expect(prRow?.repo?.text).toBe('northwind/api-gateway');
        expect(prRow?.branch_or_pr?.text).toBe('PR #42');
        expect(prRow?.workspace?.text).toBe('packages/auth');
        expect(prRow?.source_path?.text).toBe('.github/workflows/ci.yml');

        const nextMonthHigh = page.items.find(
          (item) =>
            item.repo?.text === 'northwind/api-gateway' &&
            item.workspace?.text === 'apps/api' &&
            item.source_path?.text === '.github/workflows/ci.yml'
        );
        expect(nextMonthHigh).toBeDefined();
        expect(nextMonthHigh?.segment).toBe('this_week');
        expect(nextMonthHigh?.branch_or_pr?.text).toBe('main');
        expect(nextMonthHigh?.due_at).not.toBeNull();
        const expectedDueDate = nextMonthHigh!.due_at!.toISOString().slice(0, 10);
        // Plain-English segment_reason explains BOTH why it sits in This Week AND its exact future due date!
        expect(nextMonthHigh?.segment_reason).toContain('In This Week:');
        expect(nextMonthHigh?.segment_reason).toContain('High-severity finding awaiting triage');
        expect(nextMonthHigh?.segment_reason).toContain(expectedDueDate);

        // Verify owner/due/repo filters on rundown.list
        const repoFiltered = rundownList.output.parse(
          await invokeWith([rundownList], ctxFor(db, member, NOW), 'rundown.list', {
            repo: 'acme/infra-ops',
            due: 'week',
            limit: 10,
          })
        );
        expect(repoFiltered.items.length).toBeGreaterThanOrEqual(1);
        expect(repoFiltered.items.every((item) => item.repo?.text === 'acme/infra-ops')).toBe(true);
        expect(repoFiltered.items[0]?.workspace?.text).toBe('infra/prod');

        const overdueFiltered = rundownList.output.parse(
          await invokeWith([rundownList], ctxFor(db, member, NOW), 'rundown.list', {
            due: 'overdue',
            limit: 10,
          })
        );
        expect(overdueFiltered.totals.open).toBe(1);
        expect(overdueFiltered.items[0]?.repo?.text).toBe('acme/billing-core');

        const mineFiltered = rundownList.output.parse(
          await invokeWith([rundownList], ctxFor(db, member, NOW), 'rundown.list', {
            owner: 'mine',
            limit: 10,
          })
        );
        expect(mineFiltered.totals.open).toBe(0);

        // 2. Verify findings.groups exact total_groups & total_findings under 20-item severity-first paging!
        const groupsPage = findingsGroups.output.parse(
          await invokeWith([findingsGroups], ctxFor(db, member, NOW), 'findings.groups', {
            limit: 20,
          })
        );
        expect(groupsPage.items).toHaveLength(20);
        expect(groupsPage.next_cursor).not.toBeNull();
        expect(groupsPage.total_findings).toBe(1020);
        expect(groupsPage.total_groups).toBeGreaterThan(20);

        // Branch-scoped findings.groups filter
        const releaseBranchGroups = findingsGroups.output.parse(
          await invokeWith([findingsGroups], ctxFor(db, member, NOW), 'findings.groups', {
            repo: 'northwind/web-portal',
            branch: 'release/2027-q1',
            limit: 20,
          })
        );
        expect(releaseBranchGroups.total_findings).toBeGreaterThan(100);
        expect(
          releaseBranchGroups.items.every((g) => g.asset_key === 'repo:northwind/web-portal')
        ).toBe(true);

        // 3. Verify saved scoped findings filters via views.* (zero DB migrations + RBAC)
        const savedFindingView = await invokeWith(
          viewsCapabilities,
          ctxFor(db, member, NOW),
          'views.save',
          {
            brief: {
              name: 'Web portal release high/critical',
              definition: {
                kind: 'findings',
                repo: 'northwind/web-portal',
                branch: 'release/2027-q1',
                workspace: 'apps/web',
                severity: 'high',
                status: 'open',
                source: 'scanner',
                family: '',
                q: 'gh-actions',
                overdue: false,
                group_by: 'groups',
              },
            },
          }
        );
        expect(savedFindingView).toMatchObject({
          kind: 'findings',
          mine: true,
          shared: false,
        });

        // Listed under kind:'findings', NOT leaked into kind:'search'
        const findingsViews = (await invokeWith(
          viewsCapabilities,
          ctxFor(db, member, NOW),
          'views.list',
          { kind: 'findings', limit: 20 }
        )) as { items: { id: string; kind: string; revision: number }[] };
        expect(findingsViews.items).toHaveLength(1);
        expect(findingsViews.items[0]?.kind).toBe('findings');

        const searchViews = (await invokeWith(
          viewsCapabilities,
          ctxFor(db, member, NOW),
          'views.list',
          { kind: 'search', limit: 20 }
        )) as { items: unknown[] };
        expect(searchViews.items).toHaveLength(0);

        // RBAC: member cannot share with team; read-only token cannot save
        await expectCode(
          invokeWith(viewsCapabilities, ctxFor(db, member, NOW), 'views.share', {
            id: findingsViews.items[0]!.id,
            revision: findingsViews.items[0]!.revision,
            shared: true,
          }),
          'forbidden'
        );
        await expectCode(
          invokeWith(viewsCapabilities, ctxFor(db, readerToken, NOW), 'views.save', {
            brief: {
              name: 'Should fail for token',
              definition: {
                kind: 'findings',
                repo: '',
                branch: '',
                workspace: '',
                severity: '',
                status: '',
                source: '',
                family: '',
                q: '',
                overdue: false,
                group_by: 'groups',
              },
            },
          }),
          'forbidden'
        );

        // Admin can save and share a team findings filter
        const adminSaved = (await invokeWith(
          viewsCapabilities,
          ctxFor(db, admin, NOW),
          'views.save',
          {
            brief: {
              name: 'Team prod infra',
              definition: {
                kind: 'findings',
                repo: 'acme/infra-ops',
                branch: 'prod',
                workspace: 'infra/prod',
                severity: '',
                status: '',
                source: '',
                family: '',
                q: '',
                overdue: true,
                group_by: 'all',
              },
            },
          }
        )) as { id: string; revision: number };
        const shared = (await invokeWith(viewsCapabilities, ctxFor(db, admin, NOW), 'views.share', {
          id: adminSaved.id,
          revision: adminSaved.revision,
          shared: true,
        })) as { shared: boolean };
        expect(shared.shared).toBe(true);
      }),
    30_000
  );

  it('reconciles dual clocks across triaged, awaiting_promotion (24h retest), reopened, dismissed, and PR-only records', () =>
    withRuntimeTestDb(async (db: Sql) => {
      const memberId = await insertAccount(db, { role: 'member' });
      const member = accountActor(memberId, 'member');

      const [repoAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name)
        values('repo:northwind/payments', 'repo', 'northwind/payments')
        returning id`;
      const [prAsset] = await db<{ id: string }[]>`
        insert into assets(key, kind, name, parent_id)
        values('pull:northwind/payments#99', 'pull_request', 'northwind/payments#99', ${repoAsset!.id})
        returning id`;

      // 1. Triaged critical finding seen 60h ago:
      //    - workflow_policy = 7d (168h) -> NOT overdue
      //    - compliance_sla_rules = 72h remediate / 80% (57.6h) escalation -> AT RISK!
      //    - earliest_applicable_due_at = framework_sla (+72h), governing_clock = 'framework_sla', divergence warning = true
      await db`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
          owner_account_id, first_seen_at, last_seen_at, location)
        values(${repoAsset!.id}, 'dc-triaged', 'scanner', 'auth:bypass', 'critical',
          'Triaged critical auth bypass', 'triaged', ${memberId}, ${ago(60 * HOUR)}, ${ago(2 * HOUR)},
          ${db.json({ path: 'src/auth.ts', branch: 'main', workspace: 'apps/payments' })})`;

      // 2. Awaiting promotion (fixed pending verification) critical finding -> 24h retest window!
      await db`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
          owner_account_id, first_seen_at, last_seen_at, verified_absent_at, location)
        values(${repoAsset!.id}, 'dc-retest', 'scanner', 'sql:injection', 'critical',
          'Critical SQLi awaiting promotion', 'awaiting_promotion', ${memberId},
          ${ago(40 * HOUR)}, ${ago(10 * HOUR)}, ${ago(6 * HOUR)},
          ${db.json({ path: 'src/query.ts', branch: 'staging', workspace: 'apps/payments' })})`;

      // 3. Reopened critical finding: first_seen_at 90h ago (breached 72h SLA, still inside 7d workflow clock!)
      await db`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
          owner_account_id, first_seen_at, last_seen_at, reopened_at, location)
        values(${repoAsset!.id}, 'dc-reopened', 'scanner', 'crypto:weak-iv', 'critical',
          'Reopened weak IV usage', 'open', ${memberId},
          ${ago(90 * HOUR)}, ${ago(1 * HOUR)}, ${ago(3 * HOUR)},
          ${db.json({ path: 'src/crypto.ts', branch: 'main', workspace: 'apps/payments' })})`;

      // 4. PR-only critical finding (`pull:northwind/payments#99`)
      await db`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
          first_seen_at, last_seen_at, location)
        values(${prAsset!.id}, 'dc-pr', 'scanner', 'secrets:token-leak', 'critical',
          'Hardcoded token in PR #99', 'open', ${ago(12 * HOUR)}, ${ago(1 * HOUR)},
          ${db.json({ path: '.github/workflows/ci.yml', workspace: 'apps/payments' })})`;

      // 5. Dismissed / closed statuses must NEVER appear in rundown
      for (const closedStatus of ['false_positive', 'accepted_risk', 'retired', 'fixed'] as const) {
        await db`
          insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
            first_seen_at, last_seen_at)
          values(${repoAsset!.id}, ${'dc-closed-' + closedStatus}, 'scanner', 'misc:closed', 'critical',
            ${'Closed ' + closedStatus}, ${closedStatus}, ${ago(100 * HOUR)}, ${ago(1 * HOUR)})`;
      }

      const result = rundownList.output.parse(
        await invokeWith([rundownList], ctxFor(db, member, NOW), 'rundown.list', { limit: 20 })
      );

      // Header policy divergence surfaces 7d (168h) vs 72h critical disagreement clearly
      expect(result.clock_policy.work_queue_deadline.critical_days).toBe(7);
      expect(result.clock_policy.framework_remediation_sla.critical_hours).toBe(72);
      const critDivergence = result.policy_divergences.find((d) => d.severity === 'critical');
      expect(critDivergence?.diverges).toBe(true);
      expect(critDivergence?.sla_remediate_hours).toBe(72);
      expect(critDivergence?.sla_retest_hours).toBe(24);
      expect(critDivergence?.sla_escalate_at_pct).toBe(80);
      expect(critDivergence?.sla_at_risk_hours).toBe(57.6);

      // Dismissed/closed rows excluded -> exactly 4 active items
      expect(result.totals.open).toBe(4);
      expect(result.items).toHaveLength(4);

      const triaged = result.items.find((i) => i.title.text === 'Triaged critical auth bypass')!;
      expect(triaged.dual_clocks.workflow_clock.overdue).toBe(false);
      expect(triaged.dual_clocks.framework_sla_clock.at_risk).toBe(true);
      expect(triaged.dual_clocks.framework_sla_clock.breached).toBe(false);
      expect(triaged.dual_clocks.governing_clock).toBe('framework_sla');
      expect(triaged.dual_clocks.policy_divergence_warning).toBe(true);
      expect(triaged.dual_clocks.earliest_applicable_due_at?.toISOString()).toBe(
        triaged.dual_clocks.framework_sla_clock.due_at?.toISOString()
      );
      expect(triaged.dual_clocks.lifecycle_note).toContain('Triaged');

      const retest = result.items.find((i) => i.title.text === 'Critical SQLi awaiting promotion')!;
      expect(retest.dual_clocks.framework_sla_clock.retest_within_hours).toBe(24);
      expect(retest.dual_clocks.framework_sla_clock.retest_due_at).not.toBeNull();
      expect(retest.dual_clocks.lifecycle_note).toContain('24h');

      const reopened = result.items.find((i) => i.title.text === 'Reopened weak IV usage')!;
      expect(reopened.dual_clocks.workflow_clock.overdue).toBe(false);
      expect(reopened.dual_clocks.framework_sla_clock.breached).toBe(true);
      expect(reopened.dual_clocks.lifecycle_note).toContain('Reopened');
      expect(reopened.dual_clocks.lifecycle_note).toContain('original first_seen_at');

      const prItem = result.items.find((i) => i.asset_key?.text === 'pull:northwind/payments#99')!;
      expect(prItem.branch_or_pr?.text).toBe('PR #99');
      expect(prItem.dual_clocks.workflow_clock.inclusion_rule).toContain(
        'pull:northwind/payments#99'
      );
      expect(prItem.dual_clocks.framework_sla_clock.inclusion_rule).toContain(
        'pull:northwind/payments#99'
      );

      // Direct unit check on dismissed/retired statuses in evaluateRundownDualClocks
      const slaMap = new Map<
        'critical' | 'high' | 'medium' | 'low' | 'info',
        EffectiveClockSlaRule
      >([
        [
          'critical',
          {
            framework: null,
            severity: 'critical',
            remediate_within_hours: 72,
            retest_within_hours: 24,
            escalate_at_pct: 80,
          },
        ],
      ]);
      for (const dismissedStatus of ['false_positive', 'accepted_risk', 'retired'] as const) {
        const evalResult = evaluateRundownDualClocks(
          {
            kind: 'finding',
            severity: 'critical',
            status: dismissedStatus,
            opened_at: ago(100 * HOUR),
            due_at: null,
            asset_key: 'repo:northwind/payments',
          },
          DEFAULT_WORKFLOW_DAYS,
          slaMap,
          NOW
        );
        expect(evalResult.workflow_clock.included).toBe(false);
        expect(evalResult.framework_sla_clock.included).toBe(false);
        expect(evalResult.governing_clock).toBe('none');
        expect(evalResult.workflow_clock.exclusion_reason).toContain(dismissedStatus);
        expect(evalResult.framework_sla_clock.exclusion_reason).toContain(dismissedStatus);
      }
    }));

  it('returns guided service mapping preview for empty services, allows admin mapping, and blocks viewer writes', () =>
    withRuntimeTestDb(async (db: Sql) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const memberId = await insertAccount(db, { role: 'member' });
      const admin = accountActor(adminId, 'admin');
      const member = accountActor(memberId, 'member');

      // 1. Import a real CI intake receipt workspace (`northwind/checkout`, `apps/api`) with 2 active findings
      const intakeInput = {
        repository: 'northwind/checkout',
        workspace: 'apps/api',
        branch: 'main',
        commit_sha: '1'.repeat(40),
        report: JSON.stringify({
          format: 'issues-v1',
          tool: 'Quality',
          issues: [
            { rule: 'ci:xss', path: 'src/checkout.ts', line: 12, severity: 'high' },
            { rule: 'ci:csrf', path: 'src/checkout.ts', line: 24, severity: 'critical' },
          ],
        }),
      };
      const intakePrev = intakePreview.output.parse(
        await invokeWith(
          intakeCapabilities,
          ctxFor(db, admin, NOW),
          intakePreview.name,
          intakeInput
        )
      );
      await invokeWith(intakeCapabilities, ctxFor(db, admin, NOW), intakeApply.name, {
        ...intakeInput,
        digest: intakePrev.digest,
      });

      // 2. Seed a findings-only repo without an intake receipt (`acme/ledger-worker`, workspace `jobs/sync`)
      const [assetOnly] = await db<{ id: string }[]>`
        insert into assets(key, kind, name)
        values('repo:acme/ledger-worker', 'repo', 'acme/ledger-worker')
        returning id`;
      await db`
        insert into findings(asset_id, fingerprint, source, rule_id, severity, title, status,
          first_seen_at, last_seen_at, location)
        values(${assetOnly!.id}, 'svc-f3', 'scanner', 'ci:dep', 'medium', 'Outdated dep', 'open',
          ${ago(3 * DAY)}, ${ago(1 * HOUR)}, ${db.json({ workspace: 'jobs/sync' })})`;

      // Read-only member can inspect services.mapping_preview cleanly
      const preview = (await invokeWith(
        servicesCapabilities,
        ctxFor(db, member, NOW),
        'services.mapping_preview',
        { limit: 25 }
      )) as {
        registered_services: number;
        unmapped_workspaces: number;
        unmapped_active_findings: number;
        items: {
          repository: { text: string };
          workspace: { text: string };
          suggested_service_name: { text: string };
          source: string;
          can_register_with_workspace: boolean;
          active: number;
          urgent: number;
        }[];
      };
      expect(preview.registered_services).toBe(0);
      expect(preview.unmapped_workspaces).toBe(2);
      expect(preview.unmapped_active_findings).toBe(3);

      const intakeItem = preview.items.find((i) => i.repository.text === 'northwind/checkout');
      expect(intakeItem?.workspace.text).toBe('apps/api');
      expect(intakeItem?.source).toBe('intake_report');
      expect(intakeItem?.can_register_with_workspace).toBe(true);
      expect(intakeItem?.active).toBe(2);
      expect(intakeItem?.urgent).toBe(2);
      expect(intakeItem?.suggested_service_name.text).toBe('Checkout - Api');

      const assetItem = preview.items.find((i) => i.repository.text === 'acme/ledger-worker');
      expect(assetItem?.workspace.text).toBe('jobs/sync');
      expect(assetItem?.source).toBe('findings_asset');
      expect(assetItem?.can_register_with_workspace).toBe(false);
      expect(assetItem?.active).toBe(1);

      // RBAC: member/viewer CANNOT register a service
      await expectCode(
        invokeWith(servicesCapabilities, ctxFor(db, member, NOW), 'services.register', {
          name: 'Checkout API',
          owner_account_id: adminId,
          criticality: 'high',
          sensitivity: 'internal',
          initial_workspace: { repository: 'northwind/checkout', workspace: 'apps/api' },
        }),
        'forbidden'
      );

      // Admin CAN register and map the intake workspace in one step
      await invokeWith(servicesCapabilities, ctxFor(db, admin, NOW), 'services.register', {
        name: intakeItem!.suggested_service_name.text,
        owner_account_id: adminId,
        criticality: 'high',
        sensitivity: 'internal',
        initial_workspace: { repository: 'northwind/checkout', workspace: 'apps/api' },
      });

      // Mapped workspace disappears from preview; only unmapped findings-only workspace remains
      const afterPreview = (await invokeWith(
        servicesCapabilities,
        ctxFor(db, admin, NOW),
        'services.mapping_preview',
        { limit: 25 }
      )) as typeof preview;
      expect(afterPreview.registered_services).toBe(1);
      expect(afterPreview.unmapped_workspaces).toBe(1);
      expect(afterPreview.items[0]?.repository.text).toBe('acme/ledger-worker');
    }));

  it('surfaces explicit unconfigured governance access-review state and preserves admin-only writes', () =>
    withRuntimeTestDb(async (db: Sql) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const memberId = await insertAccount(db, { role: 'member' });
      const admin = accountActor(adminId, 'admin');
      const member = accountActor(memberId, 'member');

      const scope = governanceScopeGet.output.parse(
        await invokeWith([governanceScopeGet], ctxFor(db, member, NOW), 'governance.scope_get', {})
      );
      expect(scope.selected).toBe(0);
      expect(scope.review_days).toBe(90);
      expect(scope.configured).toBe(false);
      expect(scope.unconfigured_reason).toContain('No user or API key identities are selected');

      const grants = governanceGrants.output.parse(
        await invokeWith([governanceGrants], ctxFor(db, member, NOW), 'governance.grants', {})
      );
      expect(grants.configured).toBe(false);
      expect(grants.export_enabled).toBe(false);
      expect(grants.export_disabled_reason).toContain('0 identities are selected');

      // Insert an active user identity and verify RBAC on governance.scope_set
      const [identity] = await db<{ id: string }[]>`
        insert into identities(kind, external_id, display_name, role, plan, org_ids, attrs)
        values('user', 'usr_northwind_1', 'Northwind Operator', 'member', 'team', '{}',
          ${db.json({ active: true })})
        returning id`;

      await expectCode(
        invokeWith([governanceScopeSet], ctxFor(db, member, NOW), 'governance.scope_set', {
          version: scope.version,
          review_days: 90,
          identity_ids: [identity!.id],
        }),
        'forbidden'
      );

      // Admin configures scope -> configured becomes true and export_enabled becomes true
      const updatedScope = governanceScopeSet.output.parse(
        await invokeWith([governanceScopeSet], ctxFor(db, admin, NOW), 'governance.scope_set', {
          version: scope.version,
          review_days: 90,
          identity_ids: [identity!.id],
        })
      );
      expect(updatedScope.configured).toBe(true);
      expect(updatedScope.unconfigured_reason).toBeNull();

      const afterGrants = governanceGrants.output.parse(
        await invokeWith([governanceGrants], ctxFor(db, member, NOW), 'governance.grants', {})
      );
      expect(afterGrants.configured).toBe(true);
      expect(afterGrants.export_enabled).toBe(true);
      expect(afterGrants.export_disabled_reason).toBeNull();
      expect(afterGrants.matching).toBe(1);
    }));

  it('embeds safe installation identity across reports, compliance exports (JSON/CSV/MD/OSCAL), and control packets with zero secrets', () =>
    withRuntimeTestDb(async (db: Sql) => {
      const adminId = await insertAccount(db, { role: 'admin' });
      const admin = accountActor(adminId, 'admin');

      // Sanitization unit checks: rejects credentialed URLs and strips paths/queries
      const secretUrlIdentity = resolveInstallationIdentity({
        PANOPTES_INSTANCE_NAME: 'Acme\nProd\tDesk',
        PANOPTES_PUBLIC_URL: 'https://user:topsecret@desk.example.com/path?key=leak',
      });
      expect(secretUrlIdentity).toEqual({
        instance_name: 'Acme Prod Desk',
        public_origin: null,
        host: null,
      });

      const env: Record<string, string> = {
        PANOPTES_INSTANCE_NAME: 'Northwind Desk Staging',
        PANOPTES_PUBLIC_URL: 'https://staging.northwind.example.com/internal?token=DO_NOT_LEAK',
        DATABASE_URL: 'postgres://postgres:SUPER_SECRET_DB_PASS@127.0.0.1:5432/panoptes',
        PANOPTES_AUTH_SECRET: 'SUPER_SECRET_AUTH_KEY',
      };
      const ctx = { ...ctxFor(db, admin, NOW), env };

      // 1. reports.posture (JSON + Markdown)
      const posture = reportsPosture.output.parse(
        await invokeWith([reportsPosture], ctx, 'reports.posture', { days: 30 })
      );
      expect(posture.installation).toEqual({
        instance_name: 'Northwind Desk Staging',
        public_origin: 'https://staging.northwind.example.com',
        host: 'staging.northwind.example.com',
      });
      expect(posture.markdown.text).toContain(
        'Installation: Northwind Desk Staging (staging.northwind.example.com)'
      );
      expect(posture.markdown.text).not.toContain('DO_NOT_LEAK');
      expect(posture.markdown.text).not.toContain('SUPER_SECRET');

      // 2. compliance.evidence_export in JSON, CSV, Markdown, and OSCAL
      for (const format of ['json', 'csv', 'markdown', 'oscal_summary'] as const) {
        const exported = complianceEvidenceExport.output.parse(
          await invokeWith([complianceEvidenceExport], ctx, 'compliance.evidence_export', {
            framework: 'soc2',
            format,
          })
        );
        expect(exported.installation).toEqual({
          instance_name: 'Northwind Desk Staging',
          public_origin: 'https://staging.northwind.example.com',
          host: 'staging.northwind.example.com',
        });
        expect(exported.content.text).toContain('Northwind Desk Staging');
        expect(exported.content.text).toContain('staging.northwind.example.com');
        expect(exported.content.text).not.toContain('DO_NOT_LEAK');
        expect(exported.content.text).not.toContain('SUPER_SECRET');
      }

      // 3. controls.packet
      const packet = (await invokeWith(controlsCapabilities, ctx, 'controls.packet', {
        framework: 'NIST CSF 2.0',
      })) as { json: { untrusted: true; text: string }; day: string };
      const parsedPacket = JSON.parse(packet.json.text) as { installation: unknown };
      expect(parsedPacket.installation).toEqual({
        instance_name: 'Northwind Desk Staging',
        public_origin: 'https://staging.northwind.example.com',
        host: 'staging.northwind.example.com',
      });
      expect(packet.json.text).not.toContain('DO_NOT_LEAK');
      expect(packet.json.text).not.toContain('SUPER_SECRET');
    }));
});
