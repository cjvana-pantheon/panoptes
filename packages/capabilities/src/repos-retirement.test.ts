// Exhaustive tests for exact repository + linked/detached PR scope, watch/retirement
// separation, drift checks, idempotent retries, report/compliance accounting, permissions,
// and pagination against real PostgreSQL.

import { randomUUID } from 'node:crypto';
import type { FindingStatus, Severity } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import type { Actor } from './define.js';
import { invoke, invokeMcpTool, mcpTools } from './index.js';
import { overviewGet } from './overview.js';
import {
  classifyRepoAsset,
  computeRetirementScopeDigest,
  matchesDetachedPullAssetKey,
  matchesRepoAsset,
  parsePullAssetNumber,
} from './repo-scope.js';
import { reposRetireFindings, reposRetirementPreview } from './repos-retirement.js';
import {
  NOW,
  SYSTEM,
  auditRows,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const DAY_MS = 86_400_000;

async function createActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  return { admin, member };
}

async function seedAsset(
  db: Sql,
  opts: { kind: 'repo' | 'pull_request' | 'package'; key: string; name: string; parentId?: string }
): Promise<string> {
  const [row] = await db<{ id: string }[]>`
    insert into assets (kind, key, name, parent_id, first_seen_at, last_seen_at)
    values (${opts.kind}, ${opts.key}, ${opts.name}, ${opts.parentId ?? null}, ${NOW}, ${NOW})
    returning id`;
  return row!.id;
}

async function seedFinding(
  db: Sql,
  opts: {
    assetId: string;
    title: string;
    severity?: Severity;
    status?: FindingStatus;
    ruleId?: string;
    source?: 'scanner' | 'posture' | 'pqc';
    firstSeenAt?: Date;
    lastSeenAt?: Date;
    resolvedAt?: Date | null;
    suppressedReason?: string | null;
  }
): Promise<string> {
  const firstSeen = opts.firstSeenAt ?? NOW;
  const lastSeen = opts.lastSeenAt ?? firstSeen;
  const status = opts.status ?? 'open';
  const resolvedAt =
    opts.resolvedAt !== undefined
      ? opts.resolvedAt
      : ['fixed', 'false_positive', 'accepted_risk', 'retired'].includes(status)
        ? lastSeen
        : null;
  const [row] = await db<{ id: string }[]>`
    insert into findings (
      asset_id, fingerprint, source, rule_id, severity, title, status,
      first_seen_at, last_seen_at, resolved_at, suppressed_reason
    )
    values (
      ${opts.assetId},
      ${randomUUID()},
      ${opts.source ?? 'scanner'},
      ${opts.ruleId ?? 'opengrep:sample-rule'},
      ${opts.severity ?? 'high'},
      ${opts.title},
      ${status},
      ${firstSeen},
      ${lastSeen},
      ${resolvedAt},
      ${opts.suppressedReason ?? null}
    )
    returning id`;
  return row!.id;
}

describe('repo-scope pure anti-collision helpers', () => {
  it('never collides similarly named repos or regex metacharacters', () => {
    expect(parsePullAssetNumber('pull:org/app#1', 'org/app')).toBe(1);
    expect(parsePullAssetNumber('pull:org/app#42', 'org/app')).toBe(42);
    expect(parsePullAssetNumber('pull:org/app.v1#9', 'org/app.v1')).toBe(9);

    for (const nonMatch of [
      'pull:org/app-web#1',
      'pull:org/app2#1',
      'pull:org/app/sub#1',
      'pull:other/org/app#1',
      'pull:org/app#',
      'pull:org/app#1a',
      'pull:org/app#1#2',
      'repo:org/app',
    ]) {
      expect(parsePullAssetNumber(nonMatch, 'org/app'), nonMatch).toBeNull();
      expect(matchesDetachedPullAssetKey(nonMatch, 'org/app'), nonMatch).toBe(false);
    }

    // Literal dot must not act as regex wildcard.
    expect(parsePullAssetNumber('pull:org/appXv1#9', 'org/app.v1')).toBeNull();

    expect(
      classifyRepoAsset('org/app', { key: 'repo:org/app', kind: 'repo', parent_key: null })
    ).toBe('repo');
    expect(
      classifyRepoAsset('org/app', {
        key: 'pull:org/app#3',
        kind: 'pull_request',
        parent_key: 'repo:org/app',
      })
    ).toBe('linked_pull');
    expect(
      classifyRepoAsset('org/app', {
        key: 'pull:org/app#42',
        kind: 'pull_request',
        parent_key: null,
      })
    ).toBe('detached_pull');
    expect(
      classifyRepoAsset('org/app', {
        key: 'pull:org/app#42',
        kind: 'pull_request',
        parent_key: 'repo:other/repo',
      })
    ).toBeNull();
    expect(
      matchesRepoAsset(
        'org/app',
        { key: 'pull:org/app#42', kind: 'pull_request', parent_key: null },
        false
      )
    ).toBe(false);
    expect(
      matchesRepoAsset('org/app', { key: 'repo:org/app-web', kind: 'repo', parent_key: null }, true)
    ).toBe(false);

    // Scope digest is order-independent and bound to repo + include_pulls.
    const a = computeRetirementScopeDigest('org/app', true, ['b', 'a']);
    const b = computeRetirementScopeDigest('org/app', true, ['a', 'b']);
    const c = computeRetirementScopeDigest('org/app', false, ['a', 'b']);
    const d = computeRetirementScopeDigest('org/app-web', true, ['a', 'b']);
    expect(a).toBe(b);
    expect(a).not.toBe(c);
    expect(a).not.toBe(d);
  });
});

describe('repository and pull request finding retirement', () => {
  it('enforces strict anti-collision isolation across similarly named repos and their PRs', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);

      const postshowRepo = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/postshow',
        name: 'acme/postshow',
      });
      const postshowLinkedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow#1',
        name: 'acme/postshow#1',
        parentId: postshowRepo,
      });
      const postshowDetachedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow#12',
        name: 'acme/postshow#12',
      });

      const webRepo = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/postshow-web',
        name: 'acme/postshow-web',
      });
      const webPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow-web#1',
        name: 'acme/postshow-web#1',
        parentId: webRepo,
      });
      const webDetachedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow-web#9',
        name: 'acme/postshow-web#9',
      });
      const repo2 = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/postshow2',
        name: 'acme/postshow2',
      });
      const subRepo = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/postshow/sub',
        name: 'acme/postshow/sub',
      });
      const otherOrg = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:other/acme/postshow',
        name: 'other/acme/postshow',
      });

      const targetIds = [
        await seedFinding(app, { assetId: postshowRepo, title: 'Target repo finding' }),
        await seedFinding(app, { assetId: postshowLinkedPr, title: 'Target linked PR finding' }),
        await seedFinding(app, {
          assetId: postshowDetachedPr,
          title: 'Target detached PR finding',
        }),
      ];
      const siblingIds = [
        await seedFinding(app, { assetId: webRepo, title: 'Sibling postshow-web repo' }),
        await seedFinding(app, { assetId: webPr, title: 'Sibling postshow-web PR' }),
        await seedFinding(app, {
          assetId: webDetachedPr,
          title: 'Sibling postshow-web detached PR',
        }),
        await seedFinding(app, { assetId: repo2, title: 'Sibling postshow2' }),
        await seedFinding(app, { assetId: subRepo, title: 'Sibling postshow/sub' }),
        await seedFinding(app, { assetId: otherOrg, title: 'Sibling other/acme/postshow' }),
      ];

      // findings.search and workflow.tickets with repo='acme/postshow' match ONLY the 3 target items.
      const searched = (await invoke(ctxFor(app, admin, NOW), 'findings.search', {
        repo: 'acme/postshow',
      })) as { items: { id: string }[] };
      expect(searched.items.map((i) => i.id).sort()).toEqual([...targetIds].sort());

      const tickets = (await invoke(ctxFor(app, admin, NOW), 'workflow.tickets', {
        queue: 'all',
        repo: 'acme/postshow',
      })) as { items: { id: string }[] };
      expect(tickets.items.map((i) => i.id).sort()).toEqual([...targetIds].sort());

      // Preview & retire acme/postshow.
      const preview = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
          repo: 'acme/postshow',
        })
      );
      expect(preview.counts).toEqual({
        repo_active: 1,
        pull_active: 2,
        detached_pull_active: 1,
        total_active: 3,
        overdue_active: 0,
        already_closed: 0,
        already_retired: 0,
      });

      const retired = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/postshow',
          reason: 'Decommissioned acme/postshow after migration to acme/postshow-web',
          expected_scope_digest: preview.scope_digest,
        })
      );
      expect(retired.retired_count).toBe(3);
      expect([...retired.retired_finding_ids].sort()).toEqual([...targetIds].sort());

      // All 6 sibling findings remain 100% open and untouched.
      const siblings = await app<{ id: string; status: string; resolved_at: Date | null }[]>`
        select id, status, resolved_at from findings where id = any(${siblingIds}::uuid[])`;
      expect(siblings).toHaveLength(siblingIds.length);
      expect(siblings.every((row) => row.status === 'open' && row.resolved_at === null)).toBe(true);
    }));

  it('keeps repos.remove separate from closing findings and retires repo, linked PR, and detached PR findings post-unwatch', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);

      // Watch acme/postshow and seed inventory + repo + linked PR + detached PR findings.
      const added = (await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/postshow',
        url: 'https://github.com/acme/postshow.git',
        branches: ['main'],
      })) as { id: string };
      await app`
        insert into inventory_items (repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path, scope)
        values (${added.id}, 'main', ${'a'.repeat(40)}, 'npm', 'dependency', 'demo-pkg', '1.0.0', 'pnpm-lock.yaml', 'prod')`;

      const repoAsset = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/postshow',
        name: 'acme/postshow',
      });
      const linkedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow#7',
        name: 'acme/postshow#7',
        parentId: repoAsset,
      });
      const detachedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/postshow#42',
        name: 'acme/postshow#42',
      });

      const old = new Date(NOW.getTime() - 45 * DAY_MS);
      const fRepo = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Repo overdue critical',
        severity: 'critical',
        firstSeenAt: old,
      });
      const fLinkedPr = await seedFinding(app, {
        assetId: linkedPr,
        title: 'Linked PR finding',
        severity: 'high',
        status: 'triaged',
        firstSeenAt: NOW,
      });
      const fDetachedPr = await seedFinding(app, {
        assetId: detachedPr,
        title: 'Detached PR overdue finding',
        severity: 'critical',
        status: 'awaiting_promotion',
        firstSeenAt: old,
      });

      // Remove watch: MUST leave 100% of findings open/active!
      const removed = await invoke(ctxFor(app, admin, NOW), 'repos.remove', {
        name: 'acme/postshow',
      });
      expect(removed).toEqual({ name: 'acme/postshow', inventory_items: 1 });

      const afterUnwatch = await app<{ id: string; status: string }[]>`
        select id, status from findings order by title`;
      expect(
        afterUnwatch.every((r) => ['open', 'triaged', 'awaiting_promotion'].includes(r.status))
      ).toBe(true);

      // Post-unwatch: findings.search and workflow.tickets STILL find repo + linked PR + detached PR!
      const searchAll = (await invoke(ctxFor(app, admin, NOW), 'findings.search', {
        repo: 'acme/postshow',
      })) as { items: { id: string }[] };
      expect(searchAll.items.map((i) => i.id).sort()).toEqual(
        [fRepo, fLinkedPr, fDetachedPr].sort()
      );

      const searchRepoOnly = (await invoke(ctxFor(app, admin, NOW), 'findings.search', {
        repo: 'acme/postshow',
        include_pulls: false,
      })) as { items: { id: string }[] };
      expect(searchRepoOnly.items.map((i) => i.id)).toEqual([fRepo]);

      const ticketsAll = (await invoke(ctxFor(app, admin, NOW), 'workflow.tickets', {
        queue: 'all',
        repo: 'acme/postshow',
      })) as { items: { id: string }[] };
      expect(ticketsAll.items.map((i) => i.id).sort()).toEqual(
        [fRepo, fLinkedPr, fDetachedPr].sort()
      );

      const ticketsRepoOnly = (await invoke(ctxFor(app, admin, NOW), 'workflow.tickets', {
        queue: 'all',
        repo: 'acme/postshow',
        include_pulls: false,
      })) as { items: { id: string }[] };
      expect(ticketsRepoOnly.items.map((i) => i.id)).toEqual([fRepo]);

      // Post-unwatch preview reflects watched=false and catches detached PR #42 explicitly.
      const preview = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
          repo: 'acme/postshow',
        })
      );
      expect(preview.watched).toBe(false);
      expect(preview.watch_enabled).toBeNull();
      expect(preview.counts).toEqual({
        repo_active: 1,
        pull_active: 2,
        detached_pull_active: 1,
        total_active: 3,
        overdue_active: 2,
        already_closed: 0,
        already_retired: 0,
      });
      expect(preview.by_severity).toEqual({
        critical: 2,
        high: 1,
        medium: 0,
        low: 0,
        info: 0,
      });
      expect(preview.linked_pulls).toEqual([
        {
          asset_key: 'pull:acme/postshow#7',
          pull_number: 7,
          detached: false,
          active_count: 1,
          overdue_count: 0,
        },
        {
          asset_key: 'pull:acme/postshow#42',
          pull_number: 42,
          detached: true,
          active_count: 1,
          overdue_count: 1,
        },
      ]);
      expect([...preview.overdue_finding_ids].sort()).toEqual([fRepo, fDetachedPr].sort());
      expect(preview.overdue_truncated).toBe(false);

      // Retire all 3 active findings post-unwatch.
      const retired = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/postshow',
          reason: 'Repository archived and decommissioned in December 2026',
          expected_scope_digest: preview.scope_digest,
        })
      );
      expect(retired.retired_count).toBe(3);
      expect(retired.skipped_already_closed).toBe(0);
      expect(retired.replayed).toBe(false);

      // Zero active workflow tickets remain for acme/postshow!
      const remainingTickets = (await invoke(ctxFor(app, admin, NOW), 'workflow.tickets', {
        queue: 'all',
        repo: 'acme/postshow',
      })) as { items: unknown[] };
      expect(remainingTickets.items).toHaveLength(0);
    }));

  it('preserves already-closed findings untouched and counts skipped_already_closed accurately', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);
      const repoAsset = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/mixed',
        name: 'acme/mixed',
      });
      const prAsset = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/mixed#5',
        name: 'acme/mixed#5',
      });

      const earlier = new Date(NOW.getTime() - 5 * DAY_MS);
      const activeOpen = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Active open',
        status: 'open',
      });
      const activeTriaged = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Active triaged',
        status: 'triaged',
      });
      const activeAwaiting = await seedFinding(app, {
        assetId: prAsset,
        title: 'Active awaiting promotion',
        status: 'awaiting_promotion',
      });

      const closedFixed = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Already fixed',
        status: 'fixed',
        firstSeenAt: earlier,
        resolvedAt: earlier,
      });
      const closedFp = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Already false positive',
        status: 'false_positive',
        firstSeenAt: earlier,
        resolvedAt: earlier,
        suppressedReason: 'Verified false positive',
      });
      const closedAccepted = await seedFinding(app, {
        assetId: repoAsset,
        title: 'Already accepted risk',
        status: 'accepted_risk',
        firstSeenAt: earlier,
        resolvedAt: earlier,
        suppressedReason: 'Approved risk exception',
      });
      const closedRetired = await seedFinding(app, {
        assetId: prAsset,
        title: 'Already retired earlier',
        status: 'retired',
        firstSeenAt: earlier,
        resolvedAt: earlier,
        suppressedReason: 'Earlier retirement pass',
      });

      const preview = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
          repo: 'acme/mixed',
        })
      );
      expect(preview.counts).toEqual({
        repo_active: 2,
        pull_active: 1,
        detached_pull_active: 1,
        total_active: 3,
        overdue_active: 0,
        already_closed: 4,
        already_retired: 1,
      });

      const retired = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/mixed',
          reason: 'Service sunset and decommissioned',
          expected_scope_digest: preview.scope_digest,
        })
      );
      expect(retired.retired_count).toBe(3);
      expect(retired.skipped_already_closed).toBe(4);
      expect([...retired.retired_finding_ids].sort()).toEqual(
        [activeOpen, activeTriaged, activeAwaiting].sort()
      );

      // Every already-closed finding keeps its original status, resolved_at, and suppressed_reason.
      const closedRows = await app<
        { id: string; status: string; resolved_at: Date; suppressed_reason: string | null }[]
      >`
        select id, status, resolved_at, suppressed_reason
        from findings
        where id = any(${[closedFixed, closedFp, closedAccepted, closedRetired]}::uuid[])
        order by title`;
      expect(closedRows).toEqual([
        {
          id: closedAccepted,
          status: 'accepted_risk',
          resolved_at: earlier,
          suppressed_reason: 'Approved risk exception',
        },
        {
          id: closedFp,
          status: 'false_positive',
          resolved_at: earlier,
          suppressed_reason: 'Verified false positive',
        },
        {
          id: closedFixed,
          status: 'fixed',
          resolved_at: earlier,
          suppressed_reason: null,
        },
        {
          id: closedRetired,
          status: 'retired',
          resolved_at: earlier,
          suppressed_reason: 'Earlier retirement pass',
        },
      ]);

      // Comments were added ONLY to the 3 newly retired findings.
      const commented = await app<{ finding_id: string }[]>`
        select finding_id from finding_comments order by finding_id`;
      expect(commented.map((r) => r.finding_id).sort()).toEqual(
        [activeOpen, activeTriaged, activeAwaiting].sort()
      );
    }));

  it('rejects scope drift on stale digest and replays idempotent retries safely without duplicate comments or transitions', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);
      const repoAsset = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/drift',
        name: 'acme/drift',
      });
      const f1 = await seedFinding(app, { assetId: repoAsset, title: 'Initial finding' });

      const preview1 = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, { repo: 'acme/drift' })
      );

      // New finding arrives after preview -> drift!
      const detachedPr = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/drift#88',
        name: 'acme/drift#88',
      });
      const f2 = await seedFinding(app, { assetId: detachedPr, title: 'Late PR finding' });

      await expectCode(
        invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/drift',
          reason: 'Decommissioned repo with stale preview',
          expected_scope_digest: preview1.scope_digest,
          idempotency_key: 'retire-drift-attempt-1',
        }),
        'conflict'
      );

      // Zero findings changed and no retirement run was stored on drift conflict.
      expect(await app`select status from findings where id in (${f1}, ${f2})`).toEqual([
        { status: 'open' },
        { status: 'open' },
      ]);
      expect(await app`select id from repo_retirement_runs`).toHaveLength(0);

      // Re-preview and execute with idempotency_key.
      const preview2 = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, { repo: 'acme/drift' })
      );
      expect(preview2.scope_digest).not.toBe(preview1.scope_digest);

      const firstRun = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/drift',
          reason: 'Decommissioned after fresh preview verification',
          expected_scope_digest: preview2.scope_digest,
          idempotency_key: 'retire-drift-attempt-1',
        })
      );
      expect(firstRun.replayed).toBe(false);
      expect(firstRun.retired_count).toBe(2);

      // Exact replay returns replayed=true with same run_id and ZERO duplicate comments/history/runs.
      const replay = reposRetireFindings.output.parse(
        await invoke(
          ctxFor(app, admin, new Date(NOW.getTime() + 60_000)),
          reposRetireFindings.name,
          {
            repo: 'acme/drift',
            reason: 'Decommissioned after fresh preview verification',
            expected_scope_digest: preview2.scope_digest,
            idempotency_key: 'retire-drift-attempt-1',
          }
        )
      );
      expect(replay).toEqual({ ...firstRun, replayed: true });
      expect(await app`select id from repo_retirement_runs`).toHaveLength(1);
      expect(await app`select id from finding_comments`).toHaveLength(2);
      expect(
        await app`select id from report_finding_history where transition = 'retired'`
      ).toHaveLength(2);

      // Reusing same idempotency_key with changed parameters fails closed with conflict.
      await expectCode(
        invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/drift',
          reason: 'Different reason for the same idempotency key',
          expected_scope_digest: preview2.scope_digest,
          idempotency_key: 'retire-drift-attempt-1',
        }),
        'conflict'
      );
      await expectCode(
        invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/drift',
          include_pulls: false,
          reason: 'Decommissioned after fresh preview verification',
          expected_scope_digest: preview2.scope_digest,
          idempotency_key: 'retire-drift-attempt-1',
        }),
        'conflict'
      );
    }));

  it('tracks retired findings distinctly in reports, history, compliance, and CTEM without counting as fixed', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);
      const retiredRepo = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/retired-svc',
        name: 'acme/retired-svc',
      });
      const liveRepo = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/live-svc',
        name: 'acme/live-svc',
      });

      const old = new Date(NOW.getTime() - 10 * DAY_MS);
      const r1 = await seedFinding(app, {
        assetId: retiredRepo,
        title: 'Retired secret finding',
        ruleId: 'gitleaks:generic-api-key',
        severity: 'critical',
        firstSeenAt: old,
      });
      const r2 = await seedFinding(app, {
        assetId: retiredRepo,
        title: 'Retired SAST finding',
        ruleId: 'opengrep:sql-injection',
        severity: 'high',
        firstSeenAt: old,
      });
      const fixedOne = await seedFinding(app, {
        assetId: liveRepo,
        title: 'Genuinely fixed finding',
        ruleId: 'opengrep:xss-sink',
        severity: 'medium',
        firstSeenAt: old,
      });

      // Fix only fixedOne; retire r1 and r2.
      await invoke(ctxFor(app, admin, NOW), 'findings.triage', {
        id: fixedOne,
        status: 'fixed',
        reason: 'Sanitized output in PR #100',
      });

      // Before retiring, SOC 2 scorecard observes the open critical gitleaks finding as a breach.
      const beforeScorecard = (await invoke(ctxFor(app, admin, NOW), 'compliance.scorecard_get', {
        framework: 'soc2',
      })) as {
        frameworks: { open_findings: number; sla_breaches: number }[];
      };
      expect(beforeScorecard.frameworks[0]?.open_findings).toBeGreaterThanOrEqual(1);
      expect(beforeScorecard.frameworks[0]?.sla_breaches).toBeGreaterThanOrEqual(1);

      const preview = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
          repo: 'acme/retired-svc',
        })
      );
      await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
        repo: 'acme/retired-svc',
        reason: 'Legacy service decommissioned after cutover',
        expected_scope_digest: preview.scope_digest,
      });

      // Transition history records 'retired' with decommission reason and NEVER 'fixed' for r1/r2.
      const history = await app<
        { finding_id: string; transition: string; reason: string | null }[]
      >`
        select finding_id, transition, reason
        from report_finding_history
        where finding_id in (${r1}, ${r2}) and transition <> 'opened'
        order by finding_id`;
      expect(history).toEqual(
        [r1, r2].sort().map((id) => ({
          finding_id: id,
          transition: 'retired',
          reason: 'Legacy service decommissioned after cutover',
        }))
      );

      // Operations posture report counts retired=2 distinctly from fixed=1, resolution only counts fixed=1.
      const posture = (await invoke(ctxFor(app, admin, NOW), 'reports.posture', { days: 30 })) as {
        total: { opened: number; fixed: number; retired: number };
        resolution: { severity: string; fixed: number }[];
        open: number;
        overdue: number;
        markdown: { text: string };
      };
      expect(posture.total.opened).toBe(3);
      expect(posture.total.fixed).toBe(1);
      expect(posture.total.retired).toBe(2);
      expect(posture.resolution).toHaveLength(1);
      expect(posture.resolution[0]).toMatchObject({ severity: 'medium', fixed: 1 });
      expect(posture.open).toBe(0);
      expect(posture.overdue).toBe(0);
      expect(posture.markdown.text).toContain('| Retired |');

      // Compliance scorecard & framework coverage treat retired findings as neither open/breached nor resolved fixes.
      const scorecard = (await invoke(ctxFor(app, admin, NOW), 'compliance.scorecard_get', {
        framework: 'soc2',
      })) as {
        frameworks: { open_findings: number; sla_breaches: number }[];
      };
      expect(scorecard.frameworks[0]?.open_findings).toBe(0);
      expect(scorecard.frameworks[0]?.sla_breaches).toBe(0);

      const coverage = (await invoke(ctxFor(app, admin, NOW), 'controls.framework_coverage', {
        framework: 'soc2',
      })) as {
        frameworks: { open_findings: number; failing_controls: number }[];
      };
      expect(coverage.frameworks[0]?.open_findings).toBe(0);
      expect(coverage.frameworks[0]?.failing_controls).toBe(0);

      // CTEM recompute & priority list exclude retired findings.
      await invoke(ctxFor(app, admin, NOW), 'ctem.recompute', {});
      const ctemQueue = (await invoke(ctxFor(app, admin, NOW), 'ctem.priorities_list', {})) as {
        items: unknown[];
      };
      expect(ctemQueue.items).toHaveLength(0);
    }));

  it('shows retired findings as closed in the overview trend', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);
      const assetId = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/retired-svc',
        name: 'acme/retired-svc',
      });
      const opened = new Date(NOW.getTime() - 2 * DAY_MS);
      for (const title of ['First', 'Second', 'Third'])
        await seedFinding(app, { assetId, title, firstSeenAt: opened });

      const preview = reposRetirementPreview.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
          repo: 'acme/retired-svc',
        })
      );
      const retired = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, {
          repo: 'acme/retired-svc',
          reason: 'Legacy service decommissioned after cutover',
          expected_scope_digest: preview.scope_digest,
        })
      );
      expect(retired.retired_count).toBe(3);

      const overview = overviewGet.output.parse(
        await invoke(ctxFor(app, admin, NOW), overviewGet.name, { days: 7 })
      );
      expect(overview.metrics.open).toBe(0);
      const today = NOW.toISOString().slice(0, 10);
      expect(overview.trend.filter((day) => day.opened > 0 || day.closed > 0)).toEqual([
        { day: opened.toISOString().slice(0, 10), opened: 3, closed: 0 },
        { day: today, opened: 0, closed: 3 },
      ]);
    }));

  it('enforces admin-session-only write authorization while exposing preview to read-only MCP tokens', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member } = await createActors(owner);
      const repoAsset = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/authz',
        name: 'acme/authz',
      });
      await seedFinding(app, { assetId: repoAsset, title: 'Authz test finding' });

      // repos.retirement_preview is exposed over MCP; repos.retire_findings is NEVER exposed over MCP.
      expect(mcpTools.has('repos_retirement_preview')).toBe(true);
      expect(mcpTools.has('repos_retire_findings')).toBe(false);

      const readToken = tokenActor(randomUUID(), ['read'], { ownerAccountId: admin.id });
      const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
      const runOnlyToken = tokenActor(randomUUID(), ['run'], { ownerAccountId: admin.id });

      // Read-only MCP token CAN run repos_retirement_preview.
      const preview = reposRetirementPreview.output.parse(
        await invokeMcpTool(ctxFor(app, readToken, NOW), 'repos_retirement_preview', {
          repo: 'acme/authz',
        })
      );
      expect(preview.counts.total_active).toBe(1);

      // Token without read scope is denied preview.
      await expectCode(
        invokeMcpTool(ctxFor(app, runOnlyToken, NOW), 'repos_retirement_preview', {
          repo: 'acme/authz',
        }),
        'forbidden'
      );

      // Non-admin member, read token, admin token, and SYSTEM are ALL denied repos.retire_findings.
      const payload = {
        repo: 'acme/authz',
        reason: 'Attempted unauthorized retirement',
        expected_scope_digest: preview.scope_digest,
      };
      for (const deniedActor of [member, readToken, adminToken, SYSTEM]) {
        await expectCode(
          invoke(ctxFor(app, deniedActor, NOW), reposRetireFindings.name, payload),
          'forbidden'
        );
      }

      // Disabled admin is denied inside transaction as well.
      await owner`update accounts set disabled_at = ${NOW} where id = ${admin.id}`;
      await expectCode(
        invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, payload),
        'forbidden'
      );
      await owner`update accounts set disabled_at = null where id = ${admin.id}`;

      // Active signed-in admin succeeds and records audit_log entry.
      const ok = reposRetireFindings.output.parse(
        await invoke(ctxFor(app, admin, NOW), reposRetireFindings.name, payload)
      );
      expect(ok.retired_count).toBe(1);

      const audits = await auditRows(owner);
      expect(
        audits.filter((row) => row.capability === reposRetireFindings.name && row.outcome === 'ok')
      ).toHaveLength(1);
      expect(
        audits.filter(
          (row) => row.capability === reposRetireFindings.name && row.outcome === 'denied'
        )
      ).toHaveLength(5);
    }));

  it('paginates > 50 active findings across repo and multiple PRs with exact uniqueness and consistent scope_digest', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin } = await createActors(owner);
      const repoAsset = await seedAsset(app, {
        kind: 'repo',
        key: 'repo:acme/big-sunset',
        name: 'acme/big-sunset',
      });
      const pr1 = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/big-sunset#10',
        name: 'acme/big-sunset#10',
        parentId: repoAsset,
      });
      const pr2 = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/big-sunset#11',
        name: 'acme/big-sunset#11',
        parentId: repoAsset,
      });
      const prDetached = await seedAsset(app, {
        kind: 'pull_request',
        key: 'pull:acme/big-sunset#99',
        name: 'acme/big-sunset#99',
      });

      const severities: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info'];
      const assets = [repoAsset, pr1, pr2, prDetached] as const;
      const seededIds: string[] = [];

      for (let i = 0; i < 55; i += 1) {
        const assetId = assets[i % assets.length]!;
        const severity = severities[i % severities.length]!;
        const seenAt = new Date(NOW.getTime() - (i + 1) * 60_000);
        const id = await seedFinding(app, {
          assetId,
          title: `Sunset finding #${i + 1}`,
          severity,
          firstSeenAt: seenAt,
          lastSeenAt: seenAt,
        });
        seededIds.push(id);
      }

      const collectedIds: string[] = [];
      const digests = new Set<string>();
      const pageSizes: number[] = [];
      let cursor: string | undefined;

      do {
        const page = reposRetirementPreview.output.parse(
          await invoke(ctxFor(app, admin, NOW), reposRetirementPreview.name, {
            repo: 'acme/big-sunset',
            limit: 20,
            ...(cursor ? { cursor } : {}),
          })
        );
        expect(page.counts.total_active).toBe(55);
        digests.add(page.scope_digest);
        pageSizes.push(page.items.length);
        collectedIds.push(...page.items.map((item) => item.id));
        cursor = page.next_cursor ?? undefined;
      } while (cursor !== undefined);

      expect(pageSizes).toEqual([20, 20, 15]);
      expect(digests.size).toBe(1);
      expect(new Set(collectedIds).size).toBe(55);
      expect([...collectedIds].sort()).toEqual([...seededIds].sort());
    }));
});
