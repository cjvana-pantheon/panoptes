// Workspace finding suppression and auto-triage capabilities & matcher tests (real Postgres).

import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb, withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, exposedOverMcp } from './define.js';
import { fileFinding, invoke, repositoryAsset } from './index.js';
import {
  isFixtureManifestPath,
  isProtectedCriticalCandidate,
  loadActiveSuppressions,
  loweredSeverity,
  matchWorkspaceSuppression,
  matchesPathGlob,
  matchesRulePattern,
  recordSuppressionHits,
} from './suppressions-match.js';
import {
  suppressionsCapabilities,
  suppressionsCreate,
  suppressionsList,
  suppressionsPreview,
  suppressionsRevoke,
} from './suppressions.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const otherAdmin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
  return { admin, otherAdmin, member, adminToken };
}

describe('suppression pure matcher', () => {
  it('matches exact and wildcard rule patterns and bounded path globs without ReDoS', () => {
    expect(matchesRulePattern('gitleaks:generic-api-key', 'gitleaks:generic-api-key')).toBe(true);
    expect(matchesRulePattern('gitleaks:generic-api-key', 'gitleaks:jwt')).toBe(false);
    expect(matchesRulePattern('gitleaks:*', 'gitleaks:generic-api-key')).toBe(true);
    expect(matchesRulePattern('panoptes:workflow-*', 'panoptes:workflow-permissions')).toBe(true);
    expect(matchesRulePattern('panoptes:workflow-*', 'panoptes:ai-key-unused')).toBe(false);

    expect(
      matchesPathGlob('scripts/opengrep/rules/**', 'scripts/opengrep/rules/detected-slack.yaml')
    ).toBe(true);
    expect(
      matchesPathGlob(
        'scripts/opengrep/rules/**',
        'scripts/opengrep/rules/nested/sub/detected-slack.yaml'
      )
    ).toBe(true);
    expect(matchesPathGlob('**/fixtures/**', 'fixtures/req.txt')).toBe(true);
    expect(
      matchesPathGlob('**/fixtures/**', 'apps/scanner/src/inventory/fixtures/requirements-dev.txt')
    ).toBe(true);
    expect(
      matchesPathGlob(
        'apps/hub/src/features/*/data/*.ts',
        'apps/hub/src/features/catalog/data/itemsCatalog.ts'
      )
    ).toBe(true);
    expect(
      matchesPathGlob(
        'apps/hub/src/features/*/data/*.ts',
        'apps/hub/src/features/a/b/data/itemsCatalog.ts'
      )
    ).toBe(false);
    expect(matchesPathGlob('apps/hub/data/', 'apps/hub/data/sub/items.ts')).toBe(true);

    // Pathological glob must finish quickly and return false cleanly.
    const started = performance.now();
    expect(matchesPathGlob('a*a*a*a*a*a*a*a*a*a*b', 'a'.repeat(500))).toBe(false);
    expect(performance.now() - started).toBeLessThan(200);
  });

  it('identifies fixture manifest paths and protects critical, stripe live, and private-key hits by default', () => {
    expect(isFixtureManifestPath('apps/scanner/src/inventory/fixtures/requirements-dev.txt')).toBe(
      true
    );
    expect(isFixtureManifestPath('fixtures/package.json')).toBe(true);
    expect(isFixtureManifestPath('pkg/__fixtures__/requirements.txt')).toBe(true);
    expect(isFixtureManifestPath('tools/testdata/go.mod')).toBe(true);
    expect(isFixtureManifestPath('apps/web/package.json')).toBe(false);
    expect(isFixtureManifestPath(null)).toBe(false);

    expect(isProtectedCriticalCandidate({ ruleId: 'gitleaks:private-key', severity: 'high' })).toBe(
      true
    );
    expect(
      isProtectedCriticalCandidate({ ruleId: 'history:rsa-private-key', severity: 'medium' })
    ).toBe(true);
    expect(
      isProtectedCriticalCandidate({
        ruleId: 'gitleaks:stripe-access-token',
        severity: 'high',
        secretFormat: 'stripe_live_secret',
      })
    ).toBe(true);
    expect(
      isProtectedCriticalCandidate({ ruleId: 'github.dependabot', severity: 'critical' })
    ).toBe(true);
    expect(
      isProtectedCriticalCandidate({ ruleId: 'gitleaks:generic-api-key', severity: 'medium' })
    ).toBe(false);

    const safeRule = {
      id: randomUUID(),
      name: 'broad',
      repo_name: 'acme.example',
      source: 'scanner',
      rule_pattern: 'gitleaks:*',
      path_glob: null,
      action: 'suppress_at_scan' as const,
      target_severity: null,
      reason: 'noise reduction',
      expires_at: new Date(NOW.getTime() + 86_400_000),
      allow_critical: false,
    };
    expect(
      matchWorkspaceSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:private-key',
          path: 'src/key.pem',
          severity: 'high',
        },
        [safeRule],
        NOW
      )
    ).toBeNull();
    expect(
      matchWorkspaceSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:stripe-access-token',
          path: 'src/pay.ts',
          severity: 'high',
          secretFormat: 'stripe_live_secret',
        },
        [safeRule],
        NOW
      )
    ).toBeNull();
    expect(
      matchWorkspaceSuppression(
        {
          repoName: 'acme.example',
          source: 'scanner',
          ruleId: 'gitleaks:private-key',
          path: 'src/key.pem',
          severity: 'high',
        },
        [{ ...safeRule, allow_critical: true }],
        NOW
      )?.id
    ).toBe(safeRule.id);

    expect(loweredSeverity('high', 'low')).toBe('low');
    expect(loweredSeverity('info', 'low')).toBe('info');
  });
});

describe('suppressions.* capabilities', () => {
  it('supports admin preview with HMAC stamp, create, list, revoke, and audit logging', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, otherAdmin, member, adminToken } = await setupActors(owner);
      expect(suppressionsCapabilities).toHaveLength(4);
      expect(exposedOverMcp(suppressionsList)).toBe(true);
      expect(exposedOverMcp(suppressionsPreview)).toBe(true);
      expect(exposedOverMcp(suppressionsCreate)).toBe(false);
      expect(exposedOverMcp(suppressionsRevoke)).toBe(false);

      await app.begin(async (tx) => {
        await repositoryAsset(tx, 'acme.example', NOW);
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'gitleaks:generic-api-key',
            asset_key: 'repo:acme.example',
            title: 'Catalog data false positive',
            severity: 'medium',
            anchor: 'apps/hub/src/features/catalog/data/itemsCatalog.ts#a',
            location: { path: 'apps/hub/src/features/catalog/data/itemsCatalog.ts' },
          },
          true
        );
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'gitleaks:private-key',
            asset_key: 'repo:acme.example',
            title: 'Private key in catalog folder',
            severity: 'high',
            anchor: 'apps/hub/src/features/catalog/data/priv.pem#b',
            location: { path: 'apps/hub/src/features/catalog/data/priv.pem' },
          },
          true
        );
        await fileFinding(
          tx,
          NOW,
          {
            source: 'scanner',
            rule_id: 'gitleaks:stripe-access-token',
            asset_key: 'repo:acme.example',
            title: 'Live Stripe key',
            severity: 'high',
            anchor: 'apps/hub/src/features/catalog/data/pay.ts#c',
            location: { path: 'apps/hub/src/features/catalog/data/pay.ts' },
            evidence: { secret_format: 'stripe_live_secret' },
          },
          true
        );
      });

      const draft = {
        name: 'Suppress AV hardware catalog generic keys',
        repo_name: 'acme.example',
        source: 'scanner',
        rule_pattern: 'gitleaks:*',
        path_glob: 'apps/hub/src/features/*/data/**',
        action: 'auto_false_positive' as const,
        reason: 'Hardware model catalog identifiers look like generic API keys.',
        expires_days: 90,
        allow_critical: false,
      };

      // Non-admin refused.
      await expectCode(
        invoke(ctxFor(app, member, NOW), 'suppressions.preview', draft),
        'forbidden'
      );
      await expectCode(invoke(ctxFor(app, member, NOW), 'suppressions.list', {}), 'forbidden');

      // Invalid scopes, catch-all wildcards & max 365-day expiry enforced.
      for (const badDraft of [
        { name: 'Too broad star', rule_pattern: '*' },
        { name: 'Too broad colon', rule_pattern: '*:*' },
        { name: 'Too broad qmark', rule_pattern: '*?*' },
        { name: 'Too broad glob', rule_pattern: '*', path_glob: '**' },
        { name: 'Too broad slash glob', rule_pattern: '*:*', path_glob: '/**' },
      ]) {
        await expectCode(
          invoke(ctxFor(app, admin, NOW), 'suppressions.preview', {
            ...badDraft,
            action: 'suppress_at_scan',
            reason: 'Should be rejected for lack of scope',
            expires_days: 30,
          }),
          'invalid_input'
        );
      }
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.preview', { ...draft, expires_days: 366 }),
        'invalid_input'
      );
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.preview', {
          ...draft,
          action: 'lower_severity',
        }),
        'invalid_input'
      );

      // Preview excludes private-key and stripe_live_secret when allow_critical is false.
      const preview = (await invoke(ctxFor(app, admin, NOW), 'suppressions.preview', draft)) as {
        count: number;
        stamp: string;
        sample: { rule_id: string }[];
      };
      expect(preview.count).toBe(1);
      expect(preview.sample.map((s) => s.rule_id)).toEqual(['gitleaks:generic-api-key']);

      // With allow_critical: true, all 3 match in preview.
      const critPreview = (await invoke(ctxFor(app, admin, NOW), 'suppressions.preview', {
        ...draft,
        allow_critical: true,
      })) as { count: number };
      expect(critPreview.count).toBe(3);

      // Create enforces HMAC stamp binding (tampered draft, different admin, expired stamp, token actor).
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.create', {
          ...draft,
          name: 'Tampered name',
          stamp: preview.stamp,
        }),
        'conflict'
      );
      await expectCode(
        invoke(ctxFor(app, otherAdmin, NOW), 'suppressions.create', {
          ...draft,
          stamp: preview.stamp,
        }),
        'conflict'
      );
      await expectCode(
        invoke(ctxFor(app, admin, new Date(NOW.getTime() + 600_000)), 'suppressions.create', {
          ...draft,
          stamp: preview.stamp,
        }),
        'conflict'
      );
      await expectCode(
        invoke(ctxFor(app, adminToken, NOW), 'suppressions.create', {
          ...draft,
          stamp: preview.stamp,
        }),
        'forbidden'
      );

      // Valid create succeeds and writes audit_log.
      const created = (await invoke(ctxFor(app, admin, NOW), 'suppressions.create', {
        ...draft,
        stamp: preview.stamp,
      })) as {
        id: string;
        name: { untrusted: true; text: string };
        expires_at: Date;
        allow_critical: boolean;
        revoked_at: Date | null;
      };
      expect(created.name).toEqual({
        untrusted: true,
        text: 'Suppress AV hardware catalog generic keys',
      });
      expect(created.allow_critical).toBe(false);
      expect(created.revoked_at).toBeNull();
      expect(created.expires_at.getTime()).toBe(NOW.getTime() + 90 * 86_400_000);

      // Replaying the same preview stamp / creating a duplicate active name returns conflict.
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.create', {
          ...draft,
          stamp: preview.stamp,
        }),
        'conflict'
      );

      // List returns created rule.
      const listed = (await invoke(ctxFor(app, admin, NOW), 'suppressions.list', {})) as {
        items: { id: string }[];
      };
      expect(listed.items.map((item) => item.id)).toEqual([created.id]);

      // Revoke soft-revokes rule and writes audit_log.
      const revoked = (await invoke(ctxFor(app, admin, NOW), 'suppressions.revoke', {
        id: created.id,
        reason: 'Catalog migrated to typed fixtures',
      })) as { id: string; revoked_at: Date | null; revoked_by: string | null };
      expect(revoked.revoked_at).toEqual(NOW);
      expect(revoked.revoked_by).toBe(admin.id);

      // Second revoke returns not_found.
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.revoke', { id: created.id }),
        'not_found'
      );

      // Default list excludes revoked; include_revoked: true shows it.
      const activeOnly = (await invoke(ctxFor(app, admin, NOW), 'suppressions.list', {})) as {
        items: unknown[];
      };
      expect(activeOnly.items).toHaveLength(0);
      const withRevoked = (await invoke(ctxFor(app, admin, NOW), 'suppressions.list', {
        include_revoked: true,
      })) as { items: { id: string }[] };
      expect(withRevoked.items.map((i) => i.id)).toEqual([created.id]);

      // Audit log captured both create and revoke.
      const audits = await owner<{ capability: string; outcome: string }[]>`
        select capability, outcome from audit_log
        where capability in ('suppressions.create', 'suppressions.revoke')
          and outcome = 'ok'
        order by id asc`;
      expect(audits.map((a) => a.capability)).toEqual([
        'suppressions.create',
        'suppressions.revoke',
      ]);

      // Demoted admin with stale scopes is refused via FOR SHARE check.
      await owner`update accounts set role = 'member' where id = ${admin.id}`;
      await expectCode(
        invoke(ctxFor(app, admin, NOW), 'suppressions.revoke', { id: created.id }),
        'forbidden'
      );
    }));

  it('lets panoptes_scanner read active suppressions and increment hit_count/last_hit_at only', () =>
    withScannerTestDb(async (scanner, owner) => {
      const adminId = await insertAccount(owner);
      const [inserted] = await owner<{ id: string }[]>`
        insert into finding_suppressions
          (name, repo_name, source, rule_pattern, path_glob, action, reason, expires_at, created_by)
        values
          ('Active rule', 'acme.example', 'scanner', 'gitleaks:generic-api-key', 'apps/**',
           'suppress_at_scan', 'Noise in generated catalog', ${new Date(NOW.getTime() + 86_400_000)}, ${adminId}),
          ('Expired rule', 'acme.example', 'scanner', 'gitleaks:*', null,
           'suppress_at_scan', 'Old rule', ${new Date(NOW.getTime() - 1000)}, ${adminId})
        returning id`;

      const rules = await loadActiveSuppressions(scanner, NOW);
      expect(rules).toHaveLength(1);
      expect(rules[0]?.id).toBe(inserted?.id);

      await recordSuppressionHits(scanner, new Map([[inserted!.id, 3]]), NOW);
      const [after] = await owner<{ hit_count: number; last_hit_at: Date | null }[]>`
        select hit_count, last_hit_at from finding_suppressions where id = ${inserted!.id}`;
      expect(after).toEqual({ hit_count: 3, last_hit_at: NOW });

      // Scanner role cannot modify non-granted columns like reason.
      await expect(
        scanner`update finding_suppressions set reason = 'tampered' where id = ${inserted!.id}`
      ).rejects.toThrow();
    }));
});
