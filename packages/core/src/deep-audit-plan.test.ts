import { describe, expect, it } from 'vitest';
import {
  classifyAuditFile,
  parseUnauthenticatedSupabaseFunctions,
  planAuditUnits,
  rankAuditUnits,
  selectUnitsForBudget,
} from './deep-audit-plan.js';

describe('deep audit deterministic planner and ranker', () => {
  it('excludes vendored, generated, minified, binary, test, doc and lockfile paths while keeping steering and source files', () => {
    const excluded = [
      { path: 'node_modules/pkg/index.js', bytes: 200 },
      { path: 'vendor/third/lib.ts', bytes: 200 },
      { path: 'dist/bundle.min.js', bytes: 200 },
      { path: 'src/app.min.js', bytes: 200 },
      { path: 'assets/logo.png', bytes: 200 },
      { path: 'src/auth.test.ts', bytes: 200 },
      { path: '__tests__/login.ts', bytes: 200 },
      { path: 'docs/architecture.md', bytes: 200 },
      { path: 'README.md', bytes: 200 },
      { path: 'pnpm-lock.yaml', bytes: 200 },
      { path: 'Cargo.lock', bytes: 200 },
      { path: 'src/big.json', bytes: 40_000 },
      { path: 'src/gen.ts', bytes: 100, content: '// @generated\nexport const x = 1;\n' },
      { path: 'src/minified.js', bytes: 1000, content: 'a'.repeat(1000) },
      { path: 'src/bin.ts', bytes: 20, content: 'abc\0def' },
      {
        path: 'src/lfs.ts',
        bytes: 80,
        content: 'version https://git-lfs.github.com/spec/v1\noid sha256:abc\n',
      },
    ];
    for (const file of excluded) {
      expect(classifyAuditFile(file).review, file.path).toBe(false);
    }

    const included = [
      { path: '.github/workflows/deploy.yml', bytes: 400 },
      { path: 'AGENTS.md', bytes: 600 },
      { path: 'supabase/config.toml', bytes: 500 },
      { path: 'supabase/functions/share-verify/index.ts', bytes: 1200 },
      { path: 'supabase/migrations/20260101_rls.sql', bytes: 900 },
      { path: 'apps/hub/src/features/billing/stripe.ts', bytes: 1500 },
      { path: 'Dockerfile', bytes: 300 },
    ];
    for (const file of included) {
      expect(classifyAuditFile(file).review, file.path).toBe(true);
    }
  });

  it('groups files deterministically into bounded u001..uNNN packets and skips unchanged units with stale-only', () => {
    const files = [
      { path: 'src/a/one.ts', bytes: 400, oid: '1'.repeat(40), content: 'export const one = 1;\n' },
      { path: 'src/a/two.ts', bytes: 400, oid: '2'.repeat(40), content: 'export const two = 2;\n' },
      {
        path: 'src/b/three.ts',
        bytes: 700,
        oid: '3'.repeat(40),
        content: 'export const three = 3;\n',
      },
      {
        path: 'src/c/huge.ts',
        bytes: 1500,
        oid: '4'.repeat(40),
        content: 'export const huge = 4;\n',
      },
    ];
    const first = planAuditUnits(files, { maxFiles: 2, maxBytes: 1000 });
    const reversed = planAuditUnits([...files].reverse(), { maxFiles: 2, maxBytes: 1000 });

    // Input order never changes unit IDs or blob hashes.
    expect(first.units.map((u) => [u.unitId, u.blobHash])).toEqual(
      reversed.units.map((u) => [u.unitId, u.blobHash])
    );
    expect(first.units.map((u) => u.unitId)).toEqual(['u001', 'u002', 'u003']);
    expect(first.units[0]?.files.map((f) => f.path)).toEqual(['src/a/one.ts', 'src/a/two.ts']);
    expect(first.units[1]?.files.map((f) => f.path)).toEqual(['src/b/three.ts']);
    expect(first.units[2]?.files.map((f) => f.path)).toEqual(['src/c/huge.ts']);
    expect(first.units.every((u) => u.stale)).toBe(true);

    // Baseline skips u001 and u003 while keeping modified u002 stale.
    const prior = new Set([first.units[0]!.blobHash, first.units[2]!.blobHash]);
    const updatedFiles = files.map((f) =>
      f.path === 'src/b/three.ts' ? { ...f, oid: '9'.repeat(40) } : f
    );
    const incremental = planAuditUnits(updatedFiles, {
      maxFiles: 2,
      maxBytes: 1000,
      priorReviewedBlobs: prior,
      staleOnly: true,
    });
    expect(incremental.units.map((u) => [u.unitId, u.stale])).toEqual([
      ['u001', false],
      ['u002', true],
      ['u003', false],
    ]);
  });

  it('ranks units by platform security signals so highest-risk surfaces review first', () => {
    const configToml = `
[functions.public-share]
verify_jwt = false

[functions.internal-job]
verify_jwt = true
`;
    expect([...parseUnauthenticatedSupabaseFunctions(configToml)]).toEqual(['public-share']);

    const { units } = planAuditUnits(
      [
        {
          path: 'apps/web/src/ui/format.ts',
          bytes: 500,
          oid: 'a'.repeat(40),
          content: 'export const fmt = (s: string) => s;\n',
        },
        {
          path: '.github/workflows/release.yml',
          bytes: 500,
          oid: 'b'.repeat(40),
          content: 'name: release\n',
        },
        {
          path: 'supabase/migrations/001_policies.sql',
          bytes: 600,
          oid: 'c'.repeat(40),
          content:
            'create function f() returns void security definer as $$ begin end $$ language plpgsql;\n',
        },
        {
          path: 'supabase/functions/public-share/index.ts',
          bytes: 800,
          oid: 'd'.repeat(40),
          content:
            'export async function handleShare(req: Request) { return verify_share(req); }\n',
        },
        { path: 'supabase/config.toml', bytes: 300, oid: 'e'.repeat(40), content: configToml },
      ],
      { maxFiles: 1, maxBytes: 10_000 }
    );

    const ranked = rankAuditUnits(units, {
      openFindings: [{ severity: 'critical', path: 'supabase/functions/public-share/index.ts' }],
      changedFiles: new Set(['supabase/migrations/001_policies.sql']),
    });

    const topPaths = ranked.map((u) => u.files[0]?.path);
    expect(topPaths[0]).toBe('supabase/functions/public-share/index.ts');
    expect(ranked[0]?.riskReasons).toEqual(
      expect.arrayContaining([
        'verify_jwt_false',
        'public_edge_function',
        'billing_webhooks_exports_shares',
        'open_findings:1_critical',
      ])
    );
    expect(topPaths.indexOf('supabase/migrations/001_policies.sql')).toBeLessThan(
      topPaths.indexOf('apps/web/src/ui/format.ts')
    );
    expect(topPaths.indexOf('.github/workflows/release.yml')).toBeLessThan(
      topPaths.indexOf('apps/web/src/ui/format.ts')
    );
    expect(topPaths[topPaths.length - 1]).toBe('apps/web/src/ui/format.ts');

    // A non-supabase directory suffix (foo-supabase/config.toml) must not be misread as supabase/config.toml.
    const { units: decoyUnits } = planAuditUnits(
      [
        {
          path: 'foo-supabase/config.toml',
          bytes: 300,
          oid: 'f'.repeat(40),
          content: '[functions.decoy-fn]\nverify_jwt = false\n',
        },
        {
          path: 'supabase/functions/decoy-fn/index.ts',
          bytes: 300,
          oid: '1'.repeat(40),
          content: 'export const handler = () => null;\n',
        },
      ],
      { maxFiles: 1, maxBytes: 10_000 }
    );
    const rankedDecoy = rankAuditUnits(decoyUnits);
    const decoyFn = rankedDecoy.find(
      (u) => u.files[0]?.path === 'supabase/functions/decoy-fn/index.ts'
    );
    expect(decoyFn?.riskReasons).not.toContain('verify_jwt_false');
  });

  it('reserves verification sessions before selecting additional units under a hard budget cap', () => {
    const { units } = planAuditUnits(
      Array.from({ length: 5 }, (_, i) => ({
        path: `src/mod${i}/handler.ts`,
        bytes: 400,
        oid: String(i + 1).repeat(40),
      })),
      { maxFiles: 1, maxBytes: 10_000 }
    );
    const ranked = rankAuditUnits(units);

    // Budget = $1.00; unit = $0.35, verify = $0.25 -> 2 units ($0.70) + 1 verify ($0.25) = $0.95 <= $1.00.
    // A 3rd unit would need $1.05 + $0.25 = $1.30 > $1.00, so units 3..5 stay skipped_budget.
    const plan = selectUnitsForBudget(ranked, {
      budgetMicros: 1_000_000,
      estimatedUnitMicros: 350_000,
      estimatedVerifyMicros: 250_000,
    });
    expect(plan.selectedUnits).toBe(2);
    expect(plan.skippedBudgetUnits).toBe(3);
    expect(plan.reservedVerifySessions).toBe(1);
    expect(plan.estimatedTotalMicros).toBe(950_000);
    expect(plan.estimatedTotalMicros).toBeLessThanOrEqual(plan.budgetMicros);
  });
});
