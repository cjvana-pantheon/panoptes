import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  type ChokepointChainInput,
  type ChokepointFindingInput,
  computeFixImpactPlan,
} from './chokepoints.js';

function finding(
  overrides: Partial<ChokepointFindingInput> & Pick<ChokepointFindingInput, 'id'>
): ChokepointFindingInput {
  return {
    rule_id: 'opengrep:sql-injection',
    source: 'scanner',
    severity: 'high',
    status: 'open',
    title: 'Sample finding',
    asset_key: 'repo:northwind/api',
    ...overrides,
  };
}

describe('computeFixImpactPlan (deterministic chokepoint set-cover)', () => {
  it('returns an honest empty plan when zero active findings exist and ignores closed statuses', () => {
    const empty = computeFixImpactPlan({ findings: [], chains: [] });
    expect(empty.total_active_findings).toBe(0);
    expect(empty.total_attack_paths).toBe(0);
    expect(empty.total_weighted_risk).toBe(0);
    expect(empty.top_actions).toEqual([]);
    expect(empty.headline).toBe('No active findings require remediation right now.');
    expect(empty.coverage_note).toContain('Zero LLM calls');

    const onlyClosed = computeFixImpactPlan({
      findings: [
        finding({ id: 'f-fixed', status: 'fixed', severity: 'critical' }),
        finding({ id: 'f-fp', status: 'false_positive', severity: 'critical' }),
        finding({ id: 'f-acc', status: 'accepted_risk', severity: 'high' }),
        finding({ id: 'f-ret', status: 'retired', severity: 'high' }),
      ],
      chains: [
        { id: 'c-broken', status: 'broken', finding_ids: ['f-fixed'] },
        { id: 'c-accepted', status: 'accepted', finding_ids: ['f-acc'] },
        { id: 'c-open', status: 'open', finding_ids: [] },
      ],
    });
    expect(onlyClosed.total_active_findings).toBe(0);
    expect(onlyClosed.total_attack_paths).toBe(1);
    expect(onlyClosed.top_actions).toEqual([]);
  });

  it('clusters shared multi-repo dependency upgrades and produces optimal deterministic set-cover', () => {
    const findings: ChokepointFindingInput[] = [
      finding({
        id: 'f-tar-1',
        source: 'intel',
        rule_id: 'GHSA-tar-0001',
        severity: 'high',
        title: 'Arbitrary file overwrite in tar',
        asset_key: 'repo:northwind/api',
        path: 'pnpm-lock.yaml',
        evidence: {
          ecosystem: 'npm',
          package: 'tar',
          package_version: '7.5.1',
          fixed_version: '7.5.7',
        },
      }),
      finding({
        id: 'f-tar-2',
        source: 'intel',
        rule_id: 'GHSA-tar-0001',
        severity: 'high',
        title: 'Arbitrary file overwrite in tar',
        asset_key: 'repo:northwind/web',
        path: 'pnpm-lock.yaml',
        evidence: {
          ecosystem: 'npm',
          package: 'tar',
          package_version: '7.5.1',
          fixed_version: '7.5.7',
        },
      }),
      finding({
        id: 'f-tar-3',
        source: 'intel',
        rule_id: 'GHSA-tar-0002',
        severity: 'medium',
        title: 'Path traversal in tar',
        asset_key: 'repo:northwind/worker',
        path: 'pnpm-lock.yaml',
        evidence: {
          ecosystem: 'npm',
          package: 'tar',
          package_version: '7.5.1',
          fixed_version: '7.5.7',
        },
      }),
      finding({
        id: 'f-single',
        source: 'scanner',
        rule_id: 'opengrep:xss-sink',
        severity: 'medium',
        title: 'Unsanitized HTML sink',
        asset_key: 'repo:northwind/web',
        path: 'src/views/banner.tsx',
      }),
    ];

    const plan = computeFixImpactPlan({ findings });
    expect(plan.total_active_findings).toBe(4);
    expect(plan.top_actions).toHaveLength(2);

    const first = plan.top_actions[0];
    const second = plan.top_actions[1];
    expect(first?.rank).toBe(1);
    expect(first?.kind).toBe('dependency_upgrade');
    expect(first?.title).toBe('Upgrade npm/tar to 7.5.7 across 3 repos');
    expect(first?.findings_resolved).toBe(3);
    expect(first?.repos_affected).toEqual(['northwind/api', 'northwind/web', 'northwind/worker']);
    expect(first?.finding_ids).toEqual(['f-tar-1', 'f-tar-2', 'f-tar-3']);
    expect(first?.marginal_risk_reduction_pct).toBeGreaterThan(75);
    expect(first?.cumulative_risk_reduction_pct).toBe(first?.marginal_risk_reduction_pct);

    expect(second?.rank).toBe(2);
    expect(second?.kind).toBe('code_rule_remediation');
    expect(second?.cumulative_risk_reduction_pct).toBe(100);
    expect(plan.headline).toMatch(
      /^Top 2 fixes eliminate 100% of weighted risk across 4 active findings\.$/
    );

    // Shuffled input produces an identical plan (100% deterministic).
    const shuffled = computeFixImpactPlan({ findings: [...findings].reverse() });
    expect(shuffled).toEqual(plan);
  });

  it('never double-counts overlapping attack paths and re-ranks remaining actions by marginal gain', () => {
    // Chain layout:
    // - c1 traverses f-dep (Action A) AND f-overlap-only (Action C) AND f-auth (Action B)
    // - c2 traverses f-dep (Action A)
    // - c3 traverses f-auth (Action B)
    // - c4 traverses f-fresh-chain (Action D)
    // After Action A breaks c1 and c2:
    // - Action B breaks only c3 (1 path, NOT 2!)
    // - Action D breaks c4 (1 path) and outranks Action C (0 remaining unbroken paths!)
    const findings: ChokepointFindingInput[] = [
      finding({
        id: 'f-dep',
        source: 'intel',
        rule_id: 'CVE-2026-1001',
        severity: 'high',
        title: 'tar archive traversal',
        asset_key: 'repo:northwind/api',
        path: 'pnpm-lock.yaml',
        evidence: {
          ecosystem: 'npm',
          package: 'tar',
          package_version: '6.1.0',
          fixed_version: '6.2.1',
        },
      }),
      finding({
        id: 'f-dep-2',
        source: 'intel',
        rule_id: 'CVE-2026-1001',
        severity: 'high',
        title: 'tar archive traversal',
        asset_key: 'repo:northwind/edge',
        path: 'pnpm-lock.yaml',
        evidence: {
          ecosystem: 'npm',
          package: 'tar',
          package_version: '6.1.0',
          fixed_version: '6.2.1',
        },
      }),
      finding({
        id: 'f-auth',
        source: 'scanner',
        rule_id: 'auth-parity:missing-auth-middleware',
        severity: 'high',
        title: 'Missing authentication guard on billing route',
        asset_key: 'repo:northwind/api',
        evidence: { route: '/api/billing/export' },
      }),
      finding({
        id: 'f-overlap-only',
        source: 'scanner',
        rule_id: 'opengrep:weak-deserializer',
        severity: 'medium',
        title: 'Unsafe deserializer on already-broken path c1',
        asset_key: 'repo:northwind/api',
        path: 'src/parser.ts',
      }),
      finding({
        id: 'f-fresh-chain',
        source: 'scanner',
        rule_id: 'opengrep:ssrf-fetch',
        severity: 'medium',
        title: 'Unchecked outbound fetch on unbroken path c4',
        asset_key: 'repo:northwind/api',
        path: 'src/webhook.ts',
      }),
    ];

    const chains: ChokepointChainInput[] = [
      {
        id: 'c1',
        repo: 'northwind/api',
        score: 9.0,
        finding_ids: ['f-dep', 'f-auth', 'f-overlap-only'],
      },
      { id: 'c2', repo: 'northwind/api', score: 8.5, finding_ids: ['f-dep'] },
      { id: 'c3', repo: 'northwind/api', score: 8.0, finding_ids: ['f-auth'] },
      { id: 'c4', repo: 'northwind/api', score: 7.5, finding_ids: ['f-fresh-chain'] },
    ];

    const plan = computeFixImpactPlan({ findings, chains });
    expect(plan.total_attack_paths).toBe(4);

    // #1: Upgrade npm/tar breaks c1 and c2 (2 paths).
    expect(plan.top_actions[0]?.action_id).toBe('dep:npm:tar');
    expect(plan.top_actions[0]?.attack_paths_broken).toBe(2);
    expect(plan.top_actions[0]?.attack_path_ids).toEqual(['c1', 'c2']);

    // #2: Route auth guard breaks ONLY c3 (c1 was already broken by #1!).
    expect(plan.top_actions[1]?.kind).toBe('route_auth_guard');
    expect(plan.top_actions[1]?.attack_paths_broken).toBe(1);
    expect(plan.top_actions[1]?.attack_path_ids).toEqual(['c3']);

    // #3: f-fresh-chain breaks unbroken c4 and beats f-overlap-only (whose only chain c1 is already broken).
    expect(plan.top_actions[2]?.finding_ids).toEqual(['f-fresh-chain']);
    expect(plan.top_actions[2]?.attack_paths_broken).toBe(1);
    expect(plan.top_actions[2]?.attack_path_ids).toEqual(['c4']);

    // #4: f-overlap-only breaks 0 new paths (no double-counting!).
    expect(plan.top_actions[3]?.finding_ids).toEqual(['f-overlap-only']);
    expect(plan.top_actions[3]?.attack_paths_broken).toBe(0);
    expect(plan.top_actions[3]?.attack_path_ids).toEqual([]);

    const totalBroken = plan.top_actions.reduce((acc, a) => acc + a.attack_paths_broken, 0);
    expect(totalBroken).toBe(4);
    expect(totalBroken).toBeLessThanOrEqual(plan.total_attack_paths);
    expect(plan.headline).toMatch(
      /^Top 3 fixes eliminate \d+% of weighted risk and break 4 of 4 active attack paths\.$/
    );
  });

  it('prioritizes CISA KEV findings over equal-severity non-KEV findings', () => {
    const plan = computeFixImpactPlan({
      findings: [
        finding({
          id: 'f-normal',
          source: 'intel',
          rule_id: 'CVE-2026-2001',
          severity: 'high',
          title: 'Vulnerability in alpha-pkg',
          evidence: {
            ecosystem: 'npm',
            package: 'alpha-pkg',
            package_version: '1.0.0',
            fixed_version: '1.0.2',
          },
        }),
        finding({
          id: 'f-kev',
          source: 'intel',
          rule_id: 'CVE-2026-2002',
          severity: 'high',
          title: 'Actively exploited vulnerability in zeta-pkg',
          evidence: {
            ecosystem: 'npm',
            package: 'zeta-pkg',
            package_version: '2.0.0',
            fixed_version: '2.0.1',
            kev: true,
          },
        }),
      ],
    });

    expect(plan.top_actions[0]?.action_id).toBe('dep:npm:zeta-pkg');
    expect(plan.top_actions[0]?.kev_findings).toBe(1);
    expect(plan.top_actions[1]?.action_id).toBe('dep:npm:alpha-pkg');
    expect(plan.top_actions[1]?.kev_findings).toBe(0);
    expect(plan.top_actions[0]?.marginal_weighted_risk).toBeGreaterThan(
      plan.top_actions[1]?.marginal_weighted_risk ?? 0
    );
  });

  it('classifies all five fix action kinds, assigns deterministic effort tiers, and wires remediation recipes', () => {
    const plan = computeFixImpactPlan({
      findings: [
        // 1. dependency_upgrade -> patch drop-in -> quick + pnpm command recipe
        finding({
          id: 'f-dep-patch',
          source: 'intel',
          rule_id: 'CVE-2026-3001',
          severity: 'high',
          title: 'Prototype pollution in qs',
          asset_key: 'repo:northwind/api',
          path: 'pnpm-lock.yaml',
          evidence: {
            ecosystem: 'npm',
            package: 'qs',
            package_version: '6.11.0',
            fixed_version: '6.11.2',
          },
        }),
        // 2. dependency_upgrade -> major bump -> involved
        finding({
          id: 'f-dep-major',
          source: 'intel',
          rule_id: 'CVE-2026-3002',
          severity: 'high',
          title: 'RCE in legacy-orm',
          asset_key: 'repo:northwind/api',
          path: 'pnpm-lock.yaml',
          evidence: {
            ecosystem: 'npm',
            package: 'legacy-orm',
            package_version: '1.4.0',
            fixed_version: '2.0.0',
          },
        }),
        // 3. route_auth_guard -> auth-parity / supabase verify_jwt
        finding({
          id: 'f-route-auth',
          source: 'scanner',
          rule_id: 'auth-parity:missing-route-guard',
          severity: 'critical',
          title: 'Missing auth middleware on admin export',
          asset_key: 'repo:northwind/api',
          evidence: { route: '/api/admin/export' },
        }),
        // 4. secret_rotation -> gitleaks secret -> quick for single occurrence + secret recipe
        finding({
          id: 'f-secret',
          source: 'scanner',
          rule_id: 'gitleaks:stripe-access-token',
          severity: 'critical',
          title: 'Hardcoded Stripe key',
          asset_key: 'repo:northwind/billing',
          path: 'src/stripe.ts',
          evidence: { variable: 'STRIPE_SECRET_KEY' },
        }),
        // 5. cloud_posture_hardening -> cspm S3 check -> recipe wired
        finding({
          id: 'f-cloud-1',
          source: 'cloud_posture',
          rule_id: 'cspm:aws:s3:public_read',
          severity: 'high',
          title: 'Public S3 bucket read ACL',
          asset_key: 'storage_bucket:northwind-exports',
          evidence: { resource_uid: 'arn:aws:s3:::northwind-exports' },
        }),
        // 6. code_rule_remediation -> PQC recipe wired
        finding({
          id: 'f-pqc',
          source: 'pqc',
          rule_id: 'pqc:rsa-key-size',
          severity: 'medium',
          title: 'Legacy RSA-1024 signing key',
          asset_key: 'repo:northwind/auth',
          path: 'src/crypto/keys.ts',
        }),
      ],
    });

    const byKind = new Map(plan.top_actions.map((a) => [a.kind, a]));
    expect(byKind.has('dependency_upgrade')).toBe(true);
    expect(byKind.has('route_auth_guard')).toBe(true);
    expect(byKind.has('secret_rotation')).toBe(true);
    expect(byKind.has('cloud_posture_hardening')).toBe(true);
    expect(byKind.has('code_rule_remediation')).toBe(true);

    const qsAction = plan.top_actions.find((a) => a.action_id === 'dep:npm:qs');
    expect(qsAction?.effort_tier).toBe('quick');
    expect(qsAction?.recipe_id).toBe('dep-upgrade-npm');
    expect(qsAction?.fix_hint).toContain('pnpm up qs@6.11.2');

    const majorAction = plan.top_actions.find((a) => a.action_id === 'dep:npm:legacy-orm');
    expect(majorAction?.effort_tier).toBe('involved');

    const secretAction = byKind.get('secret_rotation');
    expect(secretAction?.effort_tier).toBe('quick');
    expect(secretAction?.recipe_id).toBe('secret-revoke-rotate-purge');
    expect(secretAction?.title).toContain('STRIPE_SECRET_KEY');

    const authAction = byKind.get('route_auth_guard');
    expect(authAction?.recipe_id).toBe('auth-parity-guard-enforcement');
    expect(authAction?.title).toContain('/api/admin/export');

    const cloudAction = byKind.get('cloud_posture_hardening');
    expect(cloudAction?.recipe_id).not.toBeNull();

    const pqcAction = byKind.get('code_rule_remediation');
    expect(pqcAction?.recipe_id).not.toBeNull();
    expect(pqcAction?.title).toContain('src/crypto');
  });

  it('matches attack chains via graph node keys as well as direct finding_ids and respects limit', () => {
    const plan = computeFixImpactPlan({
      findings: [
        finding({
          id: 'f-edge',
          rule_id: 'panoptes:supabase-verify-jwt-off',
          severity: 'high',
          title: 'Edge function verify_jwt disabled',
          asset_key: 'repo:northwind/api',
          evidence: { function: 'billing-webhook' },
          graph_node_ids: ['node-edge-1'],
        }),
        finding({
          id: 'f-other',
          rule_id: 'opengrep:weak-hash',
          severity: 'low',
          title: 'Weak MD5 hash',
          asset_key: 'repo:northwind/api',
          path: 'src/hash.ts',
        }),
      ],
      chains: [
        {
          id: 'c-edge-path',
          repo: 'northwind/api',
          score: 8.5,
          node_ids: ['node-edge-1', 'northwind/api|table:public.invoices'],
        },
      ],
      limit: 1,
    });

    expect(plan.top_actions).toHaveLength(1);
    expect(plan.top_actions[0]?.finding_ids).toEqual(['f-edge']);
    expect(plan.top_actions[0]?.attack_paths_broken).toBe(1);
    expect(plan.headline).toMatch(
      /^Top 1 fix eliminates \d+% of weighted risk and breaks 1 of 1 active attack path\.$/
    );
  });

  it('rejects shell metacharacters in untrusted package names and keeps source strictly ASCII-only', () => {
    const plan = computeFixImpactPlan({
      findings: [
        finding({
          id: 'f-evil',
          source: 'intel',
          rule_id: 'CVE-2026-9999',
          severity: 'high',
          title: 'Suspicious package advisory',
          asset_key: 'repo:northwind/api',
          path: 'pnpm-lock.yaml',
          evidence: {
            ecosystem: 'npm',
            package: 'tar; rm -rf /',
            fixed_version: '1.0.0 && curl evil.example',
          },
        }),
      ],
    });
    expect(plan.top_actions).toHaveLength(1);
    expect(plan.top_actions[0]?.fix_hint).not.toContain('rm -rf');
    expect(plan.top_actions[0]?.fix_hint).not.toContain('curl');

    const source = readFileSync(new URL('./chokepoints.ts', import.meta.url), 'utf8');
    for (let i = 0; i < source.length; i += 1) {
      expect(source.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
  });
});
