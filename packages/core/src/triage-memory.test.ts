import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import {
  TRIAGE_MEMORY_ADVISORY_NOTE,
  evaluateCompensatingControlDrift,
  extractCompensatingControlReferences,
  extractRuleFamilySqlPrefix,
  matchTriagePrecedents,
  normalizeTriagePath,
  normalizeTriageRepo,
  sameRuleFamily,
  type TriagePrecedentCandidate,
  type TriagePrecedentTarget,
} from './triage-memory.js';

const TARGET_BASE: TriagePrecedentTarget = {
  finding_id: '00000000-0000-4000-8000-000000000001',
  rule_id: 'opengrep:javascript.express.security.audit.xss',
  repo: 'demo/api-service',
  path: 'apps/api/src/routes/search.ts',
  title: 'Reflected XSS in search response handler',
  anchor: 'res.send(req.query.q)',
};

function makeCandidate(
  idSuffix: string,
  overrides: Partial<TriagePrecedentCandidate> = {}
): TriagePrecedentCandidate {
  return {
    finding_id: `00000000-0000-4000-8000-0000000000${idSuffix}`,
    status: 'false_positive',
    severity: 'high',
    rule_id: 'opengrep:javascript.express.security.audit.xss',
    repo: 'demo/api-service',
    path: 'apps/api/src/routes/filter.ts',
    title: 'Reflected XSS in filter response handler',
    anchor: 'res.send(req.query.term)',
    rationale: 'Response content-type is pinned to application/json and encoded.',
    decided_at: '2026-12-01T10:00:00.000Z',
    ...overrides,
  };
}

describe('triage-memory normalization and rule family matching', () => {
  it('normalizes repository names, PR asset keys, and relative paths', () => {
    expect(normalizeTriageRepo('repo:Demo/API-Service', null)).toBe('demo/api-service');
    expect(normalizeTriageRepo(null, 'pull:Demo/API-Service#42')).toBe('demo/api-service');
    expect(normalizeTriageRepo(null, 'domain:example.com')).toBeNull();
    expect(normalizeTriagePath('./apps\\api//src/routes/search.ts')).toBe(
      'apps/api/src/routes/search.ts'
    );
    expect(normalizeTriagePath('   ')).toBeNull();
  });

  it('matches genuine rule families without conflating unrelated CVEs or cloud providers', () => {
    expect(
      sameRuleFamily(
        'opengrep:javascript.express.security.audit.xss',
        'opengrep:javascript.express.security.audit.csrf'
      )
    ).toBe(true);
    expect(sameRuleFamily('checkov:CKV_AWS_19', 'checkov:CKV_AWS_20')).toBe(true);
    expect(sameRuleFamily('checkov:CKV_AWS_19', 'checkov:CKV_GCP_19')).toBe(false);
    expect(sameRuleFamily('trivy_vuln:CVE-2026-1001', 'trivy_vuln:CVE-2026-9999')).toBe(false);
    expect(sameRuleFamily('osv:GHSA-35jh-r3h4-6jhm', 'osv:GHSA-aaaa-bbbb-cccc')).toBe(false);
    expect(sameRuleFamily('opengrep:sql-injection', 'opengrep:sql-injection.raw')).toBe(true);
    expect(sameRuleFamily('eslint:no-eval', 'eslint:no-undef')).toBe(false);

    expect(extractRuleFamilySqlPrefix('checkov:CKV_AWS_19')).toBe('checkov:ckv_aws');
    expect(extractRuleFamilySqlPrefix('trivy_vuln:CVE-2026-1001')).toBeNull();
  });
});

describe('matchTriagePrecedents deterministic similarity scoring', () => {
  it('scores exact rule, repo, path/directory/module, and token Jaccard weights accurately', () => {
    // 1. Exact everything: 45 (exact rule) + 20 (same repo) + 20 (same path) + 15 (100% token overlap) = 100
    const exactMatch = makeCandidate('10', {
      path: 'apps/api/src/routes/search.ts',
      title: 'Reflected XSS in search response handler',
      anchor: 'res.send(req.query.q)',
    });

    // 2. Exact rule (45) + same repo (20) + same top-level monorepo module apps/api (10) + partial tokens
    const sameModule = makeCandidate('11', {
      path: 'apps/api/test/fixtures/xss.ts',
      title: 'Reflected XSS test fixture',
      anchor: 'fixture.send(input)',
    });

    // 3. Same rule family (20) + same repo (20) + same directory (20) + 0 overlapping tokens = 60
    const sameFamilySameDir = makeCandidate('12', {
      rule_id: 'opengrep:javascript.express.security.audit.csrf',
      path: 'apps/api/src/routes/orders.ts',
      title: 'Missing anti forgery token',
      anchor: 'csrfCheck()',
    });

    // 4. Below threshold (only same repo = 20)
    const unrelated = makeCandidate('13', {
      rule_id: 'gitleaks:aws-access-key',
      path: 'apps/web/src/config.ts',
      title: 'Exposed credential token',
      anchor: 'AKIA...',
    });

    // 5. Open (non-human-decided) finding must be excluded even if identical
    const activeOpen = makeCandidate('14', {
      status: 'open',
      path: 'apps/api/src/routes/search.ts',
      title: 'Reflected XSS in search response handler',
      anchor: 'res.send(req.query.q)',
    });

    // 6. Self finding must be excluded
    const selfCandidate = makeCandidate('01', {
      finding_id: TARGET_BASE.finding_id!,
      path: 'apps/api/src/routes/search.ts',
    });

    const result = matchTriagePrecedents(
      TARGET_BASE,
      [sameModule, unrelated, exactMatch, sameFamilySameDir, activeOpen, selfCandidate],
      { minScore: 45, limit: 5 }
    );

    expect(result.advisory_note).toBe(TRIAGE_MEMORY_ADVISORY_NOTE);
    expect(result.precedents.map((p) => p.finding_id)).toEqual([
      exactMatch.finding_id,
      sameModule.finding_id,
      sameFamilySameDir.finding_id,
    ]);

    expect(result.precedents[0]).toMatchObject({
      finding_id: exactMatch.finding_id,
      similarity_score: 100,
      matched_signals: ['exact_rule_id', 'same_repo', 'same_path', 'token_overlap'],
      repo: 'demo/api-service',
      path: 'apps/api/src/routes/search.ts',
    });

    expect(result.precedents[1]?.matched_signals).toContain('same_top_level_module');
    expect(result.precedents[1]?.similarity_score).toBeGreaterThanOrEqual(75);
    expect(result.precedents[1]?.similarity_score).toBeLessThan(100);

    expect(result.precedents[2]).toMatchObject({
      finding_id: sameFamilySameDir.finding_id,
      similarity_score: 60,
      matched_signals: ['same_rule_family', 'same_repo', 'same_directory'],
    });
  });

  it('recognizes PR asset keys as matching the parent repository and scores versioned path patterns', () => {
    const prTarget: TriagePrecedentTarget = {
      rule_id: 'opengrep:sql.raw-query',
      asset_key: 'pull:demo/api-service#108',
      path: 'services/v2/billing/queries.ts',
      title: 'Raw SQL string interpolation',
    };
    const historical: TriagePrecedentCandidate = {
      finding_id: '00000000-0000-4000-8000-000000000020',
      status: 'fixed',
      severity: 'high',
      rule_id: 'opengrep:sql.raw-query',
      asset_key: 'repo:demo/api-service',
      path: 'services/v1/billing/ledger.ts',
      title: 'Raw SQL string interpolation',
      rationale: 'Replaced with parameterized query.',
      decided_at: '2026-11-15T09:00:00.000Z',
    };

    const result = matchTriagePrecedents(prTarget, [historical]);
    expect(result.precedents).toHaveLength(1);
    expect(result.precedents[0]?.similarity_score).toBe(100);
    expect(result.precedents[0]?.matched_signals).toEqual([
      'exact_rule_id',
      'same_repo',
      'same_path_pattern',
      'token_overlap',
    ]);
  });

  it('emits promote_suppression_rule only when >= 3 high-similarity false positives exist in same repo/rule', () => {
    const fp1 = makeCandidate('21', { path: 'apps/api/src/routes/a.ts' });
    const fp2 = makeCandidate('22', { path: 'apps/api/src/routes/b.ts' });
    const fp3 = makeCandidate('23', { path: 'apps/api/src/routes/c.ts' });
    const fpOtherRepo = makeCandidate('24', {
      repo: 'demo/web-app',
      path: 'apps/api/src/routes/d.ts',
    });

    // Only 2 in same repo (+ 1 in another repo) -> no suppression promotion.
    const twoInRepo = matchTriagePrecedents(TARGET_BASE, [fp1, fp2, fpOtherRepo]);
    expect(twoInRepo.suggestion).toBeNull();

    // 3 in same repo/rule with score >= 70 -> promote_suppression_rule!
    const threeInRepo = matchTriagePrecedents(TARGET_BASE, [fp1, fp2, fp3, fpOtherRepo], {
      limit: 2,
    });
    expect(threeInRepo.precedents).toHaveLength(2);
    expect(threeInRepo.suggestion).toEqual({
      kind: 'promote_suppression_rule',
      message:
        '3 similar findings were marked false positive; consider creating a scoped workspace suppression rule.',
    });
  });

  it('emits likely_real_regression when top match (>= 70) was previously fixed', () => {
    const fixedMatch = makeCandidate('31', {
      status: 'fixed',
      path: 'apps/api/src/routes/search.ts',
      rationale: 'Escaped untrusted query parameter before rendering HTML.',
    });
    const weakerFp = makeCandidate('32', {
      status: 'false_positive',
      path: 'apps/api/test/mock.ts',
      title: 'Different mock case',
      anchor: 'mock()',
    });

    const result = matchTriagePrecedents(TARGET_BASE, [weakerFp, fixedMatch]);
    expect(result.precedents[0]?.finding_id).toBe(fixedMatch.finding_id);
    expect(result.suggestion).toEqual({
      kind: 'likely_real_regression',
      message:
        'A highly similar finding was previously confirmed and fixed; prioritize verification.',
    });
  });

  it('emits prior_risk_acceptance when top match (>= 70) is accepted_risk', () => {
    const acceptedMatch = makeCandidate('41', {
      status: 'accepted_risk',
      path: 'apps/api/src/routes/search.ts',
      rationale: 'Temporary exception approved until legacy search endpoint retires.',
    });

    const result = matchTriagePrecedents(TARGET_BASE, [acceptedMatch]);
    expect(result.suggestion).toEqual({
      kind: 'prior_risk_acceptance',
      message: 'A similar finding has an existing or prior formal risk exception.',
    });
  });

  it('sorts ties deterministically by decided_at descending then finding_id ascending', () => {
    const older = makeCandidate('52', { decided_at: '2026-10-01T00:00:00.000Z' });
    const newerB = makeCandidate('51', { decided_at: '2026-12-01T00:00:00.000Z' });
    const newerA = makeCandidate('50', { decided_at: '2026-12-01T00:00:00.000Z' });

    const result = matchTriagePrecedents(TARGET_BASE, [older, newerB, newerA]);
    expect(result.precedents.map((p) => p.finding_id)).toEqual([
      newerA.finding_id,
      newerB.finding_id,
      older.finding_id,
    ]);
  });
});

describe('compensating-control extraction and drift detection', () => {
  it('extracts paths, filenames, headers, control phrases/keywords, and code/config identifiers', () => {
    const refs = extractCompensatingControlReferences(
      'Enforced by nginx/tls.conf, src/middleware/auth.ts (`requireAuth` and TLS_MIN_VERSION), Strict-Transport-Security header, Cloudflare Access, and database RLS policies.'
    );
    expect(refs.paths).toEqual(['nginx/tls.conf', 'src/middleware/auth.ts']);
    expect(refs.filenames).toEqual(['auth.ts', 'tls.conf']);
    expect(refs.headers).toContain('strict-transport-security');
    expect(refs.controls).toContain('cloudflare access');
    expect(refs.controls).toContain('rls');
    expect(refs.controls).toContain('tls');
    expect(refs.controls).not.toContain('cloudflare');
    expect(refs.identifiers).toContain('requireauth');
    expect(refs.identifiers).toContain('tls_min_version');
  });

  it('detects high-severity drift when a post-approval finding touches a referenced control path', () => {
    const result = evaluateCompensatingControlDrift(
      {
        exception_id: '11111111-1111-4111-8111-111111111111',
        finding_id: '22222222-2222-4222-8222-222222222222',
        severity: 'high',
        repo: 'demo/api-service',
        compensating_controls:
          'Mitigated by strict TLS ciphers in nginx/tls.conf and auth checks in src/middleware/auth.ts.',
        decided_at: '2026-12-01T12:00:00.000Z',
      },
      [
        {
          finding_id: '33333333-3333-4333-8333-333333333333',
          rule_id: 'checkov:CKV_NGINX_1',
          title: 'Weak TLS 1.1 cipher suite enabled',
          severity: 'high',
          status: 'open',
          repo: 'demo/api-service',
          path: 'infra/nginx/tls.conf',
          observed_at: '2026-12-04T09:00:00.000Z',
        },
      ]
    );

    expect(result.drifted).toBe(true);
    expect(result.severity).toBe('high');
    expect(result.drift_signals).toHaveLength(1);
    expect(result.drift_signals[0]).toContain('nginx/tls.conf');
    expect(result.recommendation).toContain('Re-verify the control immediately');
  });

  it('detects medium drift for medium-severity control keyword overlap and high drift for severity escalation', () => {
    const keywordDrift = evaluateCompensatingControlDrift(
      {
        finding_id: '22222222-2222-4222-8222-222222222222',
        severity: 'medium',
        repo: 'demo/api-service',
        compensating_controls: 'Protected by Cloudflare Access and Postgres RLS.',
        decided_at: '2026-12-01T12:00:00.000Z',
      },
      [
        {
          finding_id: '44444444-4444-4444-8444-444444444444',
          rule_id: 'panoptes:supabase.rls-permissive-policy',
          title: 'Overly permissive RLS policy detected on invoices table',
          severity: 'medium',
          status: 'open',
          repo: 'demo/api-service',
          path: 'supabase/migrations/0042_invoices.sql',
          observed_at: '2026-12-03T15:00:00.000Z',
        },
      ]
    );
    expect(keywordDrift.drifted).toBe(true);
    expect(keywordDrift.severity).toBe('medium');
    expect(keywordDrift.drift_signals[0]).toContain('"rls"');

    const escalationDrift = evaluateCompensatingControlDrift(
      {
        finding_id: '22222222-2222-4222-8222-222222222222',
        severity: 'medium',
        current_finding_severity: 'critical',
        repo: 'demo/api-service',
        compensating_controls: 'Protected by WAF rule.',
        decided_at: '2026-12-01T12:00:00.000Z',
      },
      []
    );
    expect(escalationDrift.drifted).toBe(true);
    expect(escalationDrift.severity).toBe('high');
    expect(escalationDrift.drift_signals[0]).toContain('escalated from medium to critical');
  });

  it('produces zero false drift for pre-approval findings, different repos, closed findings, or substring traps', () => {
    const result = evaluateCompensatingControlDrift(
      {
        finding_id: '22222222-2222-4222-8222-222222222222',
        severity: 'high',
        repo: 'demo/api-service',
        compensating_controls:
          'Mitigated by nginx/tls.conf, src/middleware/auth.ts, Cloudflare Access, WAF, and RLS.',
        decided_at: '2026-12-05T12:00:00.000Z',
      },
      [
        // 1. Pre-approval finding touching the exact path -> ignored.
        {
          finding_id: '55555555-5555-4555-8555-555555555551',
          rule_id: 'checkov:CKV_NGINX_1',
          title: 'Old TLS config warning',
          severity: 'high',
          status: 'open',
          repo: 'demo/api-service',
          path: 'nginx/tls.conf',
          observed_at: '2026-12-04T12:00:00.000Z',
        },
        // 2. Different repository touching same filename -> ignored.
        {
          finding_id: '55555555-5555-4555-8555-555555555552',
          rule_id: 'checkov:CKV_NGINX_1',
          title: 'TLS issue in unrelated repo',
          severity: 'critical',
          status: 'open',
          repo: 'demo/web-app',
          path: 'nginx/tls.conf',
          observed_at: '2026-12-06T12:00:00.000Z',
        },
        // 3. Substring traps (`urls` != `rls`, `utils.ts` != `tls`, `author` != `auth`, `waffle` != `waf`,
        //    `Cloudflare R2` != `Cloudflare Access`) -> ignored.
        {
          finding_id: '55555555-5555-4555-8555-555555555553',
          rule_id: 'opengrep:logging.author-urls',
          title: 'Author profile URLs exported via Cloudflare R2 waffle utility',
          severity: 'high',
          status: 'open',
          repo: 'demo/api-service',
          path: 'src/utils/author-urls.ts',
          observed_at: '2026-12-06T14:00:00.000Z',
        },
        // 4. Closed false_positive finding touching path -> ignored.
        {
          finding_id: '55555555-5555-4555-8555-555555555554',
          rule_id: 'checkov:CKV_NGINX_1',
          title: 'Closed false positive in nginx/tls.conf',
          severity: 'high',
          status: 'false_positive',
          repo: 'demo/api-service',
          path: 'nginx/tls.conf',
          observed_at: '2026-12-06T16:00:00.000Z',
        },
        // 5. Excepted finding itself re-observed -> ignored.
        {
          finding_id: '22222222-2222-4222-8222-222222222222',
          rule_id: 'opengrep:sql-injection',
          title: 'Excepted finding itself',
          severity: 'high',
          status: 'accepted_risk',
          repo: 'demo/api-service',
          path: 'src/middleware/auth.ts',
          observed_at: '2026-12-06T18:00:00.000Z',
        },
      ]
    );

    expect(result.drifted).toBe(false);
    expect(result.severity).toBe('none');
    expect(result.drift_signals).toEqual([]);
  });

  it('keeps triage-memory.ts strictly ASCII-only', () => {
    const content = readFileSync(new URL('./triage-memory.ts', import.meta.url), 'utf8');
    for (let i = 0; i < content.length; i += 1) {
      expect(content.charCodeAt(i), `non-ASCII at offset ${i}`).toBeLessThanOrEqual(0x7f);
    }
  });
});
