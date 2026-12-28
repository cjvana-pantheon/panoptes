import { spawnSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import {
  CiGateUsageError,
  MAX_RESPONSE_BYTES,
  applyRemotePolicyAdjustments,
  computeGitDiffHash,
  detectRiskSignal,
  extractDeterministicSummary,
  fetchRemoteCiPolicy,
  readGithubEventMetadata,
  runBudgetedLlmAudit,
  runCiGateCli,
  validatePanoptesUrl,
  type AdjustableFinding,
  type RemoteCiPolicyResult,
} from './panoptes-ci-gate.mjs';
import { SUBCOMMAND_SCRIPTS, runCli } from './panoptes-cli.mjs';
import { PR_GATE_STICKY_MARKER, formatPrMarkdownReport } from './panoptes-pr-gate.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const CLI_PATH = resolve(import.meta.dirname, 'panoptes-cli.mjs');
const SYNTHETIC_TOKEN = ['panoptes', '_12345678_SyntheticRunToken9876543210ABCDEF'].join('');
const SYNTHETIC_GH_SECRET = ['ghp', '_SyntheticNorthwindLeakToken1234567890ABCD'].join('');

const tempDirs: string[] = [];
const openServers: Server[] = [];

function makeTempDir(prefix = 'panoptes-ci-gate-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function captureStream(): { write(chunk: string): void; text(): string } {
  const chunks: string[] = [];
  return {
    write(chunk: string) {
      chunks.push(chunk);
    },
    text() {
      return chunks.join('');
    },
  };
}

interface MockRequest {
  method: string;
  url: string;
  auth: string | null;
  body: Record<string, unknown>;
}

function startMockPanoptesServer(
  handler: (req: MockRequest) => { status: number; body: unknown; headers?: Record<string, string> }
): Promise<{ url: string; requests: MockRequest[]; close: () => Promise<void> }> {
  const requests: MockRequest[] = [];
  return new Promise((resolveServer, rejectServer) => {
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        const raw = Buffer.concat(chunks).toString('utf8');
        let parsedBody: Record<string, unknown> = {};
        if (raw.trim()) {
          try {
            parsedBody = JSON.parse(raw) as Record<string, unknown>;
          } catch {
            parsedBody = {};
          }
        }
        const entry: MockRequest = {
          method: req.method ?? 'GET',
          url: req.url ?? '/',
          auth: req.headers.authorization ?? null,
          body: parsedBody,
        };
        requests.push(entry);
        const outcome = handler(entry);
        res.writeHead(outcome.status, {
          'Content-Type': 'application/json',
          ...(outcome.headers ?? {}),
        });
        res.end(typeof outcome.body === 'string' ? outcome.body : JSON.stringify(outcome.body));
      });
    });
    server.on('error', rejectServer);
    server.listen(0, '127.0.0.1', () => {
      openServers.push(server);
      const addr = server.address();
      if (!addr || typeof addr === 'string') {
        rejectServer(new Error('Failed to bind ephemeral loopback port.'));
        return;
      }
      resolveServer({
        url: `http://127.0.0.1:${addr.port}`,
        requests,
        close: () =>
          new Promise<void>((resClose) => {
            server.close(() => resClose());
          }),
      });
    });
  });
}

function initGitRepo(dir: string): (args: string[]) => void {
  const gitExec = (args: string[]) => {
    const res = spawnSync('git', args, {
      cwd: dir,
      encoding: 'utf8',
      shell: false,
      env: {
        ...process.env,
        GIT_AUTHOR_NAME: 'Panoptes Test',
        GIT_AUTHOR_EMAIL: 'test@northwind.example',
        GIT_COMMITTER_NAME: 'Panoptes Test',
        GIT_COMMITTER_EMAIL: 'test@northwind.example',
      },
    });
    if (res.status !== 0) {
      throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
    }
  };
  gitExec(['init', '-b', 'main']);
  return gitExec;
}

function samplePolicyResponse(overrides: Record<string, unknown> = {}) {
  return {
    result: {
      repo: 'northwind/api',
      inherited_from_default: false,
      policy: {
        enabled: true,
        engines: ['opengrep', 'gitleaks', 'trivy', 'auth-parity', 'unknown-ignored'],
        fail_on: 'high',
        fail_on_partial_engine: true,
        fail_on_new_attack_paths: true,
        fail_on_toxic_combinations: false,
        fail_on_reachable_only: true,
        honor_risk_exceptions: true,
        honor_vex_not_affected: false,
        post_pr_comment: true,
        include_fix_hints: true,
        llm_audit_mode: 'risk_triggered',
        llm_audit_trigger_label: 'panoptes-audit',
        llm_audit_sensitive_paths: ['auth', 'billing', 'migrations'],
        llm_audit_per_pr_budget_micros: 500_000,
        llm_audit_monthly_budget_micros: 15_000_000,
        llm_audit_block_on: 'confirmed_critical',
        llm_audit_allow_forks: false,
        llm_audit_release_branches: ['main', 'release'],
        monthly_spent_micros: 1_400_000,
        monthly_remaining_micros: 13_600_000,
      },
      active_exceptions: [
        {
          finding_id: '11111111-1111-4111-8111-111111111111',
          rule_id: 'opengrep:sql-concat',
          path: 'src/legacy/report.ts',
          expires_at: '2027-06-01T00:00:00Z',
          reason: 'Compensating parameterized view enforced in DB layer',
        },
        {
          finding_id: '22222222-2222-4222-8222-222222222222',
          rule_id: 'opengrep:expired-rule',
          path: 'src/legacy/old.ts',
          expires_at: '2020-01-01T00:00:00Z',
          reason: 'Expired exception must be ignored',
        },
      ],
      vex_not_affected_ids: ['cve-2026-1001', 'GHSA-abcd-efgh-ijkl', 'CVE-2026-1001'],
      model_ready: true,
      active_provider: 'llamacpp',
      skill_version: 'a1b2c3d4e5f6',
      skill_commit: '0123456789abcdef0123456789abcdef01234567',
      ...overrides,
    },
  };
}

afterEach(async () => {
  while (openServers.length > 0) {
    const server = openServers.pop();
    if (server) {
      await new Promise<void>((res) => server.close(() => res()));
    }
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('Panoptes CI Gate URL validation, policy fetch, and secret hygiene', () => {
  it('enforces HTTPS for remote URLs while allowing loopback HTTP only for local tests', () => {
    expect(validatePanoptesUrl('https://panoptes.example.com/some/path')).toBe(
      'https://panoptes.example.com'
    );
    expect(validatePanoptesUrl('http://127.0.0.1:58080')).toBe('http://127.0.0.1:58080');
    expect(validatePanoptesUrl('http://localhost:8080/')).toBe('http://localhost:8080');

    expect(() => validatePanoptesUrl('http://panoptes.example.com')).toThrow(CiGateUsageError);
    expect(() => validatePanoptesUrl('http://10.0.0.5:8080')).toThrow(CiGateUsageError);
    expect(() => validatePanoptesUrl('https://user:secret@panoptes.example.com')).toThrow(
      CiGateUsageError
    );
    expect(() => validatePanoptesUrl('file:///etc/passwd')).toThrow(CiGateUsageError);
    expect(() => validatePanoptesUrl('https://panoptes.example.com\nX-Injected: 1')).toThrow(
      CiGateUsageError
    );
  });

  it('fetches and normalizes remote CI policy, filters expired exceptions, and never leaks bearer tokens', async () => {
    const server = await startMockPanoptesServer((req) => {
      if (
        req.url === '/api/v1/capabilities/ci_gate.policy_get' &&
        req.body.repo === 'northwind/api'
      ) {
        return { status: 200, body: samplePolicyResponse() };
      }
      if (req.body.repo === 'northwind/oversized') {
        return {
          status: 200,
          headers: { 'Content-Length': String(MAX_RESPONSE_BYTES + 10) },
          body: '{}',
        };
      }
      return {
        status: 500,
        body: {
          error: {
            message: `Upstream failure echoing Authorization: Bearer ${SYNTHETIC_TOKEN}`,
          },
        },
      };
    });

    const policyRes = await fetchRemoteCiPolicy(
      { url: server.url, token: SYNTHETIC_TOKEN, repo: 'northwind/api' },
      { now: new Date('2026-12-21T00:00:00Z') }
    );

    expect(server.requests).toHaveLength(1);
    expect(server.requests[0]?.auth).toBe(`Bearer ${SYNTHETIC_TOKEN}`);
    expect(policyRes.repo).toBe('northwind/api');
    expect(policyRes.inherited_from_default).toBe(false);
    expect(policyRes.policy.engines).toEqual(['opengrep', 'gitleaks', 'trivy', 'auth-parity']);
    expect(policyRes.policy.fail_on).toBe('high');
    expect(policyRes.policy.fail_on_reachable_only).toBe(true);
    expect(policyRes.policy.llm_audit_mode).toBe('risk_triggered');
    expect(policyRes.policy.monthly_spent_micros).toBe(1_400_000);
    expect(policyRes.policy.monthly_remaining_micros).toBe(13_600_000);
    // Expired exception filtered out; only active unexpired remains
    expect(policyRes.active_exceptions).toHaveLength(1);
    expect(policyRes.active_exceptions[0]?.rule_id).toBe('opengrep:sql-concat');
    expect(policyRes.vex_not_affected_ids).toEqual(['CVE-2026-1001', 'GHSA-ABCD-EFGH-IJKL']);
    expect(policyRes.model_ready).toBe(true);
    expect(policyRes.active_provider).toBe('llamacpp');

    // Error must scrub bearer token completely
    await expect(
      fetchRemoteCiPolicy({ url: server.url, token: SYNTHETIC_TOKEN, repo: 'northwind/fail' })
    ).rejects.toSatisfy((err: unknown) => {
      const msg = err instanceof Error ? err.message : String(err);
      return msg.includes('HTTP 500') && !msg.includes(SYNTHETIC_TOKEN);
    });

    // Oversized response rejected via bounded check
    await expect(
      fetchRemoteCiPolicy({ url: server.url, token: SYNTHETIC_TOKEN, repo: 'northwind/oversized' })
    ).rejects.toThrow(/maximum size limit/i);
  });
});

describe('applyRemotePolicyAdjustments (Risk Exceptions, reachability, VEX)', () => {
  const baseFindings: AdjustableFinding[] = [
    {
      engine: 'opengrep',
      ruleId: 'opengrep:sql-concat',
      severity: 'high',
      path: 'src/legacy/report.ts',
      startLine: 42,
      title: 'SQL concatenation',
    },
    {
      engine: 'opengrep',
      ruleId: 'opengrep:expired-rule',
      severity: 'high',
      path: 'src/legacy/old.ts',
      startLine: 11,
      title: 'Expired exception finding',
    },
    {
      engine: 'trivy',
      ruleId: 'trivy_vuln:CVE-2026-2001',
      severity: 'high',
      path: 'package-lock.json',
      startLine: 1,
      title: 'CVE-2026-2001 in test-runner',
      reachability: { status: 'dev_or_test_only' },
    },
    {
      engine: 'osv-scanner',
      ruleId: 'osv:CVE-2026-2002',
      severity: 'critical',
      path: 'pnpm-lock.yaml',
      startLine: 1,
      title: 'CVE-2026-2002 KEV in dev tool',
      reachability: { status: 'dev_or_test_only' },
      kev: true,
    },
    {
      engine: 'trivy',
      ruleId: 'trivy_vuln:CVE-2026-2003',
      severity: 'high',
      path: 'pnpm-lock.yaml',
      startLine: 1,
      title: 'CVE-2026-2003 in express-router',
      reachability: { status: 'direct_prod_imported' },
    },
    {
      engine: 'trivy',
      ruleId: 'trivy_vuln:CVE-2026-1001',
      severity: 'high',
      path: 'pnpm-lock.yaml',
      startLine: 1,
      title: 'CVE-2026-1001 VEX candidate',
      reachability: { status: 'direct_prod_imported' },
    },
    {
      engine: 'opengrep',
      ruleId: 'opengrep:auth-bypass',
      severity: 'high',
      path: 'src/auth/middleware.ts',
      startLine: 18,
      title: 'Missing auth check',
      reachability: { status: 'dev_or_test_only' },
    },
  ];

  const exceptions = [
    {
      finding_id: '11111111-1111-4111-8111-111111111111',
      rule_id: 'opengrep:sql-concat',
      path: 'src/legacy/report.ts',
      expires_at: '2027-06-01T00:00:00Z',
      reason: 'DB view compensating control',
    },
    {
      finding_id: '22222222-2222-4222-8222-222222222222',
      rule_id: 'opengrep:expired-rule',
      path: 'src/legacy/old.ts',
      expires_at: '2025-01-01T00:00:00Z',
      reason: 'Expired',
    },
  ];

  it('honors unexpired risk exceptions, downgrades dev_or_test_only non-KEV SCA only, and annotates VEX without downgrading by default', () => {
    const result = applyRemotePolicyAdjustments({
      findings: baseFindings,
      policy: {
        fail_on: 'high',
        fail_on_reachable_only: true,
        honor_risk_exceptions: true,
        honor_vex_not_affected: false,
      },
      activeExceptions: exceptions,
      vexNotAffectedIds: ['CVE-2026-1001'],
      now: '2026-12-21T00:00:00Z',
    });

    expect(result.totalCount).toBe(7);
    expect(result.acceptedExceptions).toHaveLength(1);
    expect(result.acceptedExceptions[0]?.rule_id).toBe('opengrep:sql-concat');
    expect(result.acceptedExceptions[0]?.expires_at).toBe('2027-06-01T00:00:00Z');

    const sqlFinding = result.findings.find((f) => f.ruleId === 'opengrep:sql-concat');
    expect(sqlFinding?.status).toBe('accepted_risk_exception');
    expect(sqlFinding?.nonBlocking).toBe(true);

    // Expired exception MUST remain blocking
    const expiredFinding = result.findings.find((f) => f.ruleId === 'opengrep:expired-rule');
    expect(expiredFinding?.nonBlocking).toBe(false);

    // dev_or_test_only non-KEV SCA downgraded to advisory
    const devSca = result.findings.find((f) => f.ruleId === 'trivy_vuln:CVE-2026-2001');
    expect(devSca?.nonBlocking).toBe(true);
    expect(devSca?.advisory).toBe(true);
    expect(result.reachabilityDowngradedCount).toBe(1);

    // dev_or_test_only KEV SCA stays BLOCKING
    const kevSca = result.findings.find((f) => f.ruleId === 'osv:CVE-2026-2002');
    expect(kevSca?.nonBlocking).toBe(false);

    // direct_prod_imported SCA stays BLOCKING
    const prodSca = result.findings.find((f) => f.ruleId === 'trivy_vuln:CVE-2026-2003');
    expect(prodSca?.nonBlocking).toBe(false);

    // Non-SCA finding stays BLOCKING even if tagged dev_or_test_only
    const nonSca = result.findings.find((f) => f.ruleId === 'opengrep:auth-bypass');
    expect(nonSca?.nonBlocking).toBe(false);

    // VEX finding annotated but NOT downgraded when honor_vex_not_affected is false
    const vexFinding = result.findings.find((f) => f.ruleId === 'trivy_vuln:CVE-2026-1001');
    expect(vexFinding?.vexAdvisory?.status).toBe('not_affected');
    expect(vexFinding?.vexAdvisory?.matchedIds).toEqual(['CVE-2026-1001']);
    expect(vexFinding?.vexAdvisory?.downgraded).toBe(false);
    expect(vexFinding?.nonBlocking).toBe(false);
    expect(result.vexAnnotatedCount).toBe(1);
    expect(result.vexDowngradedCount).toBe(0);

    // Blocking count: expired + kevSca + prodSca + vexFinding + nonSca = 5
    expect(result.blockingCount).toBe(5);
    expect(result.passed).toBe(false);
  });

  it('downgrades VEX not_affected findings ONLY when honor_vex_not_affected is explicitly true', () => {
    const result = applyRemotePolicyAdjustments({
      findings: [
        {
          engine: 'trivy',
          ruleId: 'trivy_vuln:CVE-2026-1001',
          severity: 'high',
          path: 'pnpm-lock.yaml',
          startLine: 1,
          title: 'CVE-2026-1001',
        },
      ],
      policy: {
        fail_on: 'high',
        honor_vex_not_affected: true,
      },
      vexNotAffectedIds: ['CVE-2026-1001'],
    });

    expect(result.vexAnnotatedCount).toBe(1);
    expect(result.vexDowngradedCount).toBe(1);
    expect(result.findings[0]?.vexAdvisory?.downgraded).toBe(true);
    expect(result.findings[0]?.nonBlocking).toBe(true);
    expect(result.blockingCount).toBe(0);
    expect(result.passed).toBe(true);
  });

  it('blocks medium license violation findings when fail_on_license_violation is true even under fail_on high', () => {
    const licenseFinding = {
      engine: 'osv-scanner',
      ruleId: 'osv:license_AGPL-3.0-only',
      severity: 'medium',
      path: 'go.mod',
      startLine: 1,
      title: 'Restricted AGPL-3.0-only license detected',
    };
    const off = applyRemotePolicyAdjustments({
      findings: [licenseFinding],
      policy: { fail_on: 'high', fail_on_license_violation: false },
    });
    expect(off.passed).toBe(true);
    expect(off.blockingCount).toBe(0);

    const on = applyRemotePolicyAdjustments({
      findings: [licenseFinding],
      policy: { fail_on: 'high', fail_on_license_violation: true },
    });
    expect(on.passed).toBe(false);
    expect(on.blockingCount).toBe(1);
  });
});

describe('computeGitDiffHash determinism and ref injection protection', () => {
  it('computes deterministic SHA-256 hex digest for canonical diff + refs + skillVersion and rejects flag injection', () => {
    const dir = makeTempDir('panoptes-diff-hash-');
    const git = initGitRepo(dir);

    mkdirSync(join(dir, 'src'), { recursive: true });
    writeFileSync(
      join(dir, 'src', 'auth.ts'),
      'export function check() { return true; }\n',
      'utf8'
    );
    git(['add', '.']);
    git(['commit', '-m', 'chore: base']);
    git(['tag', 'v0-base']);

    writeFileSync(
      join(dir, 'src', 'auth.ts'),
      'export function check(user: string) { return Boolean(user); }\n',
      'utf8'
    );
    git(['add', '.']);
    git(['commit', '-m', 'feat: tighten auth check']);

    const hash1 = computeGitDiffHash({
      cwd: dir,
      baseRef: 'v0-base',
      headRef: 'HEAD',
      skillVersion: 'a1b2c3d4e5f6',
    });
    const hash2 = computeGitDiffHash({
      cwd: dir,
      baseRef: 'v0-base',
      headRef: 'HEAD',
      skillVersion: 'a1b2c3d4e5f6',
    });
    const hashDifferentSkill = computeGitDiffHash({
      cwd: dir,
      baseRef: 'v0-base',
      headRef: 'HEAD',
      skillVersion: 'ffffffffffff',
    });

    expect(hash1).toMatch(/^[0-9a-f]{64}$/);
    expect(hash1).toBe(hash2);
    expect(hash1).not.toBe(hashDifferentSkill);

    // Reject leading '-' flags and unsafe ref syntax
    for (const badRef of [
      '--upload-pack=evil',
      '-c',
      '--ext-diff',
      'main..HEAD',
      'HEAD@{0}',
      'main; rm -rf /',
    ]) {
      expect(() =>
        computeGitDiffHash({ cwd: dir, baseRef: badRef, headRef: 'HEAD', skillVersion: 'v1' })
      ).toThrow(/Invalid baseRef/);
      expect(() =>
        computeGitDiffHash({ cwd: dir, baseRef: 'v0-base', headRef: badRef, skillVersion: 'v1' })
      ).toThrow(/Invalid headRef/);
    }
  });
});

describe('runBudgetedLlmAudit lifecycle flows', () => {
  it('returns immediately at $0 for skipped, cached, and budget_exhausted without calling audit_status', async () => {
    for (const action of ['skipped', 'cached', 'budget_exhausted'] as const) {
      const server = await startMockPanoptesServer((req) => {
        if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
          return {
            status: 200,
            body: {
              result: {
                action,
                reason: `${action}_reason`,
                matched_paths: action === 'cached' ? ['src/auth.ts'] : [],
                run_id: action === 'cached' ? '33333333-3333-4333-8333-333333333333' : null,
                verdict:
                  action === 'skipped' ? 'not_run' : action === 'cached' ? 'pass' : 'advisory',
                spent_micros: 0,
                budget_micros: 500_000,
                monthly_spent_micros: action === 'budget_exhausted' ? 15_000_000 : 1_200_000,
                monthly_budget_micros: 15_000_000,
                confirmed_count: 0,
                findings: [],
              },
            },
          };
        }
        throw new Error(`Unexpected call to ${req.url}`);
      });

      const res = await runBudgetedLlmAudit({
        url: server.url,
        token: SYNTHETIC_TOKEN,
        repo: 'northwind/api',
        branch: 'feat/auth',
        baseBranch: 'main',
        isFork: false,
        prLabels: ['security'],
        changedFiles: ['src/auth.ts'],
        diffHash: 'a'.repeat(64),
        hasRiskSignal: true,
        forceMode: 'policy',
        deterministicSummary: [],
      });

      expect(server.requests).toHaveLength(1);
      expect(server.requests[0]?.url).toBe('/api/v1/capabilities/ci_gate.audit_request');
      expect(res.status).toBe(action);
      expect(res.spent_micros).toBe(0);
      expect(res.spent_usd).toBe('0.00');
      await server.close();
    }
  });

  it('polls queued -> running -> done with bounded backoff and returns confirmed verdict + spend', async () => {
    let statusCalls = 0;
    const server = await startMockPanoptesServer((req) => {
      if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
        return {
          status: 200,
          body: {
            result: {
              action: 'queued',
              reason: 'sensitive_path_match',
              matched_paths: ['src/auth/session.ts'],
              run_id: '44444444-4444-4444-8444-444444444444',
              verdict: 'pending',
              spent_micros: 0,
              budget_micros: 500_000,
              monthly_spent_micros: 1_220_000,
              monthly_budget_micros: 15_000_000,
              confirmed_count: 0,
              findings: [],
            },
          },
        };
      }
      if (req.url === '/api/v1/capabilities/ci_gate.audit_status') {
        statusCalls += 1;
        if (statusCalls === 1) {
          return {
            status: 200,
            body: {
              result: {
                run_id: '44444444-4444-4444-8444-444444444444',
                state: 'running',
                verdict: 'pending',
                spent_micros: 80_000,
                budget_micros: 500_000,
                monthly_spent_micros: 1_300_000,
                monthly_budget_micros: 15_000_000,
                block_on: 'confirmed_critical',
                confirmed_count: 0,
                primitive_count: 0,
                refuted_count: 0,
                unclear_count: 0,
                findings: [],
              },
            },
          };
        }
        return {
          status: 200,
          body: {
            result: {
              run_id: '44444444-4444-4444-8444-444444444444',
              state: 'done',
              verdict: 'fail',
              spent_micros: 180_000,
              budget_micros: 500_000,
              monthly_spent_micros: 1_400_000,
              monthly_budget_micros: 15_000_000,
              block_on: 'confirmed_critical',
              confirmed_count: 1,
              primitive_count: 1,
              refuted_count: 2,
              unclear_count: 0,
              findings: [
                {
                  id: 'f-1',
                  verdict: 'confirmed',
                  severity: 'critical',
                  confidence: 'high',
                  title: 'Cross-tenant IDOR on invoice lookup',
                  file_path: 'src/billing/invoices.ts',
                  line: 88,
                  category: 'idor',
                  summary: 'Missing org_id filter allows reading arbitrary tenant invoices.',
                },
                {
                  id: 'f-2',
                  verdict: 'refuted',
                  severity: 'high',
                  confidence: 'low',
                  title: 'Refuted candidate',
                  file_path: 'src/billing/helper.ts',
                  line: 12,
                  category: 'sqli',
                  summary: 'Parameterized query verified in pass 2.',
                },
              ],
            },
          },
        };
      }
      return { status: 404, body: {} };
    });

    const sleeps: number[] = [];
    const res = await runBudgetedLlmAudit(
      {
        url: server.url,
        token: SYNTHETIC_TOKEN,
        repo: 'northwind/api',
        branch: 'feat/billing',
        baseBranch: 'main',
        prNumber: 77,
        changedFiles: ['src/billing/invoices.ts'],
        diffHash: 'b'.repeat(64),
        hasRiskSignal: true,
        forceMode: 'policy',
        deterministicSummary: extractDeterministicSummary([
          {
            engine: 'auth-parity',
            ruleId: 'auth-parity:missing-guard',
            severity: 'high',
            path: 'src/billing/invoices.ts',
            startLine: 80,
          },
        ]),
        timeoutSeconds: 30,
        pollIntervalMs: 10,
      },
      {
        sleep: (ms: number) => {
          sleeps.push(ms);
          return Promise.resolve();
        },
      }
    );

    expect(statusCalls).toBe(2);
    expect(sleeps).toEqual([10]);
    expect(res.status).toBe('done');
    expect(res.verdict).toBe('fail');
    expect(res.spent_usd).toBe('0.18');
    expect(res.confirmed_count).toBe(1);
    expect(res.refuted_count).toBe(2);
    expect(res.primitive_count).toBe(1);
    expect(res.findings).toHaveLength(2);
  });

  it('handles in_progress -> budget_capped and fails open as advisory on polling timeout', async () => {
    // 1. budget_capped terminal state
    const cappedServer = await startMockPanoptesServer((req) => {
      if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
        return {
          status: 200,
          body: {
            result: {
              action: 'in_progress',
              run_id: '55555555-5555-4555-8555-555555555555',
              verdict: 'pending',
              spent_micros: 100_000,
              budget_micros: 500_000,
              monthly_spent_micros: 1_500_000,
              monthly_budget_micros: 15_000_000,
              confirmed_count: 0,
              findings: [],
            },
          },
        };
      }
      return {
        status: 200,
        body: {
          result: {
            run_id: '55555555-5555-4555-8555-555555555555',
            state: 'budget_capped',
            verdict: 'budget_capped',
            spent_micros: 500_000,
            budget_micros: 500_000,
            monthly_spent_micros: 1_900_000,
            monthly_budget_micros: 15_000_000,
            block_on: 'confirmed_high_critical',
            confirmed_count: 0,
            primitive_count: 2,
            refuted_count: 1,
            unclear_count: 1,
            findings: [],
          },
        },
      };
    });

    const capped = await runBudgetedLlmAudit(
      {
        url: cappedServer.url,
        token: SYNTHETIC_TOKEN,
        repo: 'northwind/api',
        branch: 'feat/cap',
        baseBranch: 'main',
        pollIntervalMs: 5,
      },
      { sleep: () => Promise.resolve() }
    );
    expect(capped.status).toBe('budget_capped');
    expect(capped.verdict).toBe('budget_capped');
    expect(capped.spent_usd).toBe('0.50');

    // 2. Timeout fails open as status: 'timeout', verdict: 'advisory'
    const slowServer = await startMockPanoptesServer((req) => {
      if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
        return {
          status: 200,
          body: {
            result: {
              action: 'queued',
              run_id: '66666666-6666-4666-8666-666666666666',
              verdict: 'pending',
              spent_micros: 0,
              budget_micros: 500_000,
              monthly_spent_micros: 1_000_000,
              monthly_budget_micros: 15_000_000,
              confirmed_count: 0,
              findings: [],
            },
          },
        };
      }
      return {
        status: 200,
        body: {
          result: {
            run_id: '66666666-6666-4666-8666-666666666666',
            state: 'running',
            verdict: 'pending',
            spent_micros: 50_000,
            budget_micros: 500_000,
            monthly_spent_micros: 1_050_000,
            monthly_budget_micros: 15_000_000,
            confirmed_count: 0,
            primitive_count: 0,
            refuted_count: 0,
            unclear_count: 0,
            findings: [],
          },
        },
      };
    });

    let fakeNow = 1_000_000;
    const timedOut = await runBudgetedLlmAudit(
      {
        url: slowServer.url,
        token: SYNTHETIC_TOKEN,
        repo: 'northwind/api',
        branch: 'feat/slow',
        baseBranch: 'main',
        timeoutSeconds: 10,
        pollIntervalMs: 4_000,
      },
      {
        nowMs: () => fakeNow,
        sleep: (ms: number) => {
          fakeNow += ms;
          return Promise.resolve();
        },
      }
    );

    expect(timedOut.status).toBe('timeout');
    expect(timedOut.verdict).toBe('advisory');
    expect(timedOut.timed_out).toBe(true);
    expect(timedOut.warning).toContain('timed out');
  });
});

describe('verdicts of another commit', () => {
  const HEAD_1 = '1'.repeat(40);
  const HEAD_2 = '2'.repeat(40);

  async function auditedAs(status: Record<string, unknown>) {
    const runId = '77777777-7777-4777-8777-777777777777';
    const server = await startMockPanoptesServer((req) => ({
      status: 200,
      body: {
        result: req.url.endsWith('ci_gate.audit_request')
          ? { action: 'queued', run_id: runId, verdict: 'pending', budget_micros: 500_000 }
          : { run_id: runId, state: 'done', spent_micros: 180_000, ...status },
      },
    }));
    return runBudgetedLlmAudit(
      {
        url: server.url,
        token: SYNTHETIC_TOKEN,
        repo: 'northwind/api',
        branch: 'feat/auth',
        baseBranch: 'main',
        headSha: HEAD_1,
        pollIntervalMs: 5,
      },
      { sleep: () => Promise.resolve() }
    );
  }
  const finding = {
    id: 'f-1',
    verdict: 'confirmed',
    severity: 'critical',
    confidence: 'high',
    title: 'Cross-tenant IDOR on invoice lookup',
    file_path: 'src/billing/invoices.ts',
    line: 88,
    category: 'idor',
    summary: 'Missing org_id filter.',
  };

  it.each([
    ['pass', []],
    ['fail', [finding]],
  ])('turns a %s verdict for another commit into an advisory one', async (verdict, findings) => {
    const res = await auditedAs({
      commit: HEAD_2,
      verdict,
      findings,
      confirmed_count: findings.length,
    });
    expect(res.verdict).toBe('advisory');
    expect(res.status).toBe('failed');
    expect(res.findings).toEqual([]);
    expect(res.confirmed_count).toBe(0);
    expect(res.warning).toContain(HEAD_2.slice(0, 12));
    // The money was spent all the same.
    expect(res.spent_usd).toBe('0.18');
  });

  it('keeps the verdict for its own commit and from a desk that does not report one', async () => {
    const own = await auditedAs({ commit: HEAD_1, verdict: 'pass', findings: [] });
    expect(own).toMatchObject({ status: 'done', verdict: 'pass' });
    const older = await auditedAs({ verdict: 'fail', findings: [finding], confirmed_count: 1 });
    expect(older).toMatchObject({ status: 'done', verdict: 'fail', confirmed_count: 1 });
  });
});

describe('action-finalize with a gate summary it cannot read', () => {
  async function finalize(
    summary: string | null,
    extra: string[] = [],
    env: Record<string, string> = {}
  ) {
    const dir = makeTempDir('panoptes-summary-');
    const summaryPath = join(dir, 'summary.json');
    const sarifPath = join(dir, 'results.sarif');
    const outPath = join(dir, 'finalize.json');
    const commentPath = join(dir, 'comment.md');
    if (summary !== null) writeFileSync(summaryPath, summary, 'utf8');
    writeFileSync(sarifPath, JSON.stringify({ version: '2.1.0', runs: [] }), 'utf8');
    const exit = await runCiGateCli(
      [
        'action-finalize',
        '--summary-json',
        summaryPath,
        '--sarif',
        sarifPath,
        '--out',
        outPath,
        '--pr-comment-out',
        commentPath,
        ...extra,
      ],
      { env, stdout: captureStream(), stderr: captureStream() }
    );
    expect(exit).toBe(0);
    return {
      result: JSON.parse(readFileSync(outPath, 'utf8')) as Record<string, unknown>,
      comment: readFileSync(commentPath, 'utf8'),
    };
  }

  it.each([
    ['missing', null],
    ['not JSON', '{"passed": tr'],
    ['not an object', '[]'],
  ])('blocks when the summary is %s', async (_case, summary) => {
    const { result, comment } = await finalize(summary);
    expect(result).toMatchObject({ gateResult: 'fail', passed: false, blockingCount: 1 });
    expect(comment).toContain('panoptes:summary-unreadable');
  });

  it('lets no risk exception or severity threshold waive the missing summary', async () => {
    const policyPath = join(makeTempDir('panoptes-policy-'), 'policy.json');
    writeFileSync(
      policyPath,
      JSON.stringify({
        policy: { fail_on: 'none', honor_risk_exceptions: true },
        active_exceptions: [
          {
            id: '99999999-9999-4999-8999-999999999999',
            rule_id: 'panoptes:summary-unreadable',
            path: 'repository',
            reason: 'Accepted',
            approver: 'admin',
            expires_at: '2099-01-01T00:00:00Z',
          },
        ],
      }),
      'utf8'
    );
    const { result } = await finalize(null, ['--remote-policy-json', policyPath]);
    expect(result).toMatchObject({ gateResult: 'fail', acceptedExceptionCount: 0 });
  });

  it('does not report the missing summary to the desk as a risk in the code', async () => {
    const risks: unknown[] = [];
    const server = await startMockPanoptesServer((req) => {
      risks.push(req.body.has_risk_signal);
      return { status: 200, body: { result: { action: 'skipped', reason: 'no_risk_signal' } } };
    });
    const { result } = await finalize(
      null,
      [
        ...['--panoptes-url', server.url, '--repo', 'northwind/api', '--branch', 'feat/report'],
        ...['--base-branch', 'main', '--event-name', 'pull_request', '--is-same-repo-pr', 'true'],
      ],
      { PANOPTES_TOKEN: SYNTHETIC_TOKEN }
    );
    // A risk_triggered policy would otherwise pay for a model audit on this alone.
    expect(risks).toEqual([false]);
    expect(result).toMatchObject({ gateResult: 'fail', blockingCount: 1 });
  });

  it('passes a clean run whose summary it can read', async () => {
    const { result } = await finalize(JSON.stringify({ passed: true, failOn: 'high' }));
    expect(result).toMatchObject({ gateResult: 'pass', blockingCount: 0 });
  });
});

describe('formatPrMarkdownReport deep audit and Risk Exception sections', () => {
  it('renders confirmed-only findings, spend meter, status pills, Honored Formal Risk Exceptions, and strict XSS/Markdown escaping', () => {
    const md = formatPrMarkdownReport({
      passed: true,
      failOn: 'high',
      totalFindings: 1,
      blockingFindings: 0,
      counts: { critical: 0, high: 1, medium: 0, low: 0, info: 0 },
      engineStatuses: [{ engine: 'opengrep', status: 'executed', findings: 1 }],
      findings: [
        {
          engine: 'opengrep',
          ruleId: 'opengrep:sql-concat',
          severity: 'high',
          path: 'src/legacy/report.ts',
          startLine: 42,
          message: 'Exempted by formal risk exception',
        },
      ],
      llmAudit: {
        status: 'done',
        verdict: 'fail',
        run_id: '77777777-7777-4777-8777-777777777777',
        spent_micros: 180_000,
        budget_micros: 500_000,
        monthly_spent_micros: 1_400_000,
        monthly_budget_micros: 15_000_000,
        confirmed_count: 1,
        primitive_count: 2,
        refuted_count: 3,
        unclear_count: 1,
        findings: [
          {
            id: 'c-1',
            verdict: 'confirmed',
            severity: 'critical',
            category: 'idor|broken<script>',
            file_path: 'src/billing/a`b.ts',
            line: 55,
            title: `<img src=x onerror=alert(1)> [phish](https://evil.example) ${SYNTHETIC_GH_SECRET}\u202E`,
          },
          {
            id: 'r-1',
            verdict: 'refuted',
            severity: 'critical',
            category: 'sqli',
            file_path: 'src/refuted.ts',
            line: 10,
            title: 'SECRET_REFUTED_SHOULD_NOT_APPEAR',
          },
          {
            id: 'p-1',
            verdict: 'primitive',
            severity: 'high',
            category: 'ssrf',
            file_path: 'src/primitive.ts',
            line: 20,
            title: 'SECRET_PRIMITIVE_SHOULD_NOT_APPEAR',
          },
        ],
      },
      acceptedExceptions: [
        {
          finding_id: '11111111-1111-4111-8111-111111111111',
          rule_id: 'opengrep:sql-concat',
          path: 'src/legacy/report.ts',
          expires_at: '2027-06-01T00:00:00Z',
          reason: 'Compensating control <script>alert(1)</script>',
        },
      ],
    });

    expect(md.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
    // Failing confirmed LLM audit forces FAIL header even when deterministic passed
    expect(md).toContain('## Panoptes Security Gate: FAIL');
    expect(md).toContain('### Deep Security Audit (`cloudflare/security-audit-skill`)');
    expect(md).toContain('`2-pass verified`');
    expect(md).toContain('$0.18 / $0.50 PR cap | $1.40 / $15.00 monthly repo cap');
    expect(md).toContain('1 confirmed, 2 primitive, 3 refuted, 1 unclear');

    // ONLY confirmed findings appear in table
    expect(md).toContain("src/billing/a'b.ts:55");
    expect(md).not.toContain('SECRET_REFUTED_SHOULD_NOT_APPEAR');
    expect(md).not.toContain('SECRET_PRIMITIVE_SHOULD_NOT_APPEAR');

    // Strict HTML/XSS/Markdown/secret escaping
    expect(md).not.toContain('<script>');
    expect(md).not.toContain('<img src=x');
    expect(md).not.toContain(SYNTHETIC_GH_SECRET);
    expect(md).toContain('&lt;img src=x onerror=alert\\(1\\)&gt;');
    expect(md).toContain('\\[phish\\]\\(https://evil.example\\)');
    expect(md).toContain('\\[REDACTED\\]');

    // Collapsible Honored Formal Risk Exceptions section
    expect(md).toContain('### Honored Formal Risk Exceptions');
    expect(md).toContain('<details>');
    expect(md).toContain('2027-06-01T00:00:00Z');
    expect(md).toContain('&lt;script&gt;alert\\(1\\)&lt;/script&gt;');

    // Pure ASCII output invariant
    for (let i = 0; i < md.length; i += 1) {
      expect(md.charCodeAt(i)).toBeLessThanOrEqual(127);
    }

    // Status pill coverage for cached / skipped / budget_capped / budget_exhausted
    const pills: Array<[string, string]> = [
      ['cached', 'Diff-cached ($0.00)'],
      ['skipped', 'Skipped'],
      ['budget_capped', 'Budget capped'],
      ['budget_exhausted', 'Monthly budget exhausted'],
    ];
    for (const [status, expectedPill] of pills) {
      const rendered = formatPrMarkdownReport({
        passed: true,
        failOn: 'high',
        findings: [],
        llmAudit: { status, verdict: 'advisory', findings: [] },
      });
      expect(rendered, status).toContain(`\`${expectedPill}\``);
    }
  });
});

describe('action.yml remote policy & LLM audit contract and end-to-end finalize flow', () => {
  it('declares backwards-compatible inputs/outputs and zero ${{ inside run: scripts', () => {
    const raw = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
    const parsed = parse(raw) as {
      inputs: Record<string, { default?: string }>;
      outputs: Record<string, { value?: string }>;
      runs: {
        steps: Array<{ id?: string; if?: string; env?: Record<string, string>; run?: string }>;
      };
    };

    expect(parsed.inputs.policy?.default).toBe('local');
    expect(parsed.inputs['llm-audit']?.default).toBe('policy');
    expect(parsed.inputs['llm-audit-timeout-seconds']?.default).toBe('300');

    expect(parsed.outputs['policy-source']?.value).toBe('${{ steps.gate.outputs.policy-source }}');
    expect(parsed.outputs['llm-audit-status']?.value).toBe(
      '${{ steps.gate.outputs.llm-audit-status }}'
    );
    expect(parsed.outputs['llm-audit-verdict']?.value).toBe(
      '${{ steps.gate.outputs.llm-audit-verdict }}'
    );
    expect(parsed.outputs['llm-audit-confirmed-count']?.value).toBe(
      '${{ steps.gate.outputs.llm-audit-confirmed-count }}'
    );
    expect(parsed.outputs['llm-audit-spent-usd']?.value).toBe(
      '${{ steps.gate.outputs.llm-audit-spent-usd }}'
    );
    expect(parsed.outputs['llm-audit-run-id']?.value).toBe(
      '${{ steps.gate.outputs.llm-audit-run-id }}'
    );

    const gateStep = parsed.runs.steps[0];
    expect(gateStep?.env?.PANOPTES_POLICY).toBe('${{ inputs.policy }}');
    expect(gateStep?.env?.PANOPTES_LLM_AUDIT).toBe('${{ inputs.llm-audit }}');
    expect(gateStep?.env?.PANOPTES_LLM_AUDIT_TIMEOUT_SECONDS).toBe(
      '${{ inputs.llm-audit-timeout-seconds }}'
    );
    expect(gateStep?.run).toContain('panoptes-ci-gate.mjs');
    expect(gateStep?.run).toContain('action-policy');
    expect(gateStep?.run).toContain('action-finalize');

    const enforceStep = parsed.runs.steps.find((s) =>
      s.run?.includes('Panoptes security gate failed')
    );
    expect(enforceStep?.env?.LLM_AUDIT_VERDICT).toBe('${{ steps.gate.outputs.llm-audit-verdict }}');
    expect(enforceStep?.run).toContain('LLM_AUDIT_VERDICT');

    for (const step of parsed.runs.steps) {
      if (step.run) {
        expect(step.run).not.toContain('${{');
      }
    }
  });

  it('executes action-policy and action-finalize end-to-end with honored risk exception, GITHUB_EVENT_PATH, and unified PR comment', async () => {
    const dir = makeTempDir('panoptes-action-e2e-');
    const git = initGitRepo(dir);
    mkdirSync(join(dir, 'src', 'legacy'), { recursive: true });
    writeFileSync(join(dir, 'src', 'legacy', 'report.ts'), 'export const a = 1;\n', 'utf8');
    git(['add', '.']);
    git(['commit', '-m', 'chore: base']);
    git(['tag', 'base-ref']);
    writeFileSync(join(dir, 'src', 'legacy', 'report.ts'), 'export const a = 2;\n', 'utf8');
    git(['add', '.']);
    git(['commit', '-m', 'feat: update report']);

    const eventPath = join(dir, 'event.json');
    writeFileSync(
      eventPath,
      JSON.stringify({
        repository: { full_name: 'northwind/api' },
        pull_request: {
          number: 99,
          labels: [{ name: 'panoptes-audit' }],
          base: { ref: 'main', sha: '1'.repeat(40), repo: { full_name: 'northwind/api' } },
          head: { sha: '2'.repeat(40), repo: { full_name: 'northwind/api', fork: false } },
        },
      }),
      'utf8'
    );
    const meta = readGithubEventMetadata(eventPath);
    expect(meta.prNumber).toBe(99);
    expect(meta.prLabels).toEqual(['panoptes-audit']);
    expect(meta.isFork).toBe(false);

    let capturedAuditPayload: Record<string, unknown> = {};
    const server = await startMockPanoptesServer((req) => {
      if (req.url === '/api/v1/capabilities/ci_gate.policy_get') {
        return { status: 200, body: samplePolicyResponse() };
      }
      if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
        capturedAuditPayload = req.body;
        return {
          status: 200,
          body: {
            result: {
              action: 'cached',
              reason: 'diff_hash_cache_hit',
              matched_paths: ['src/legacy/report.ts'],
              run_id: '88888888-8888-4888-8888-888888888888',
              verdict: 'pass',
              spent_micros: 0,
              budget_micros: 500_000,
              monthly_spent_micros: 1_400_000,
              monthly_budget_micros: 15_000_000,
              confirmed_count: 0,
              findings: [],
            },
          },
        };
      }
      return { status: 404, body: {} };
    });

    const remotePolicyPath = join(dir, 'remote-policy.json');
    const summaryPath = join(dir, 'summary.json');
    const sarifPath = join(dir, 'results.sarif');
    const finalizeOutPath = join(dir, 'finalize.json');
    const prCommentOutPath = join(dir, 'pr-comment.md');
    const stepSummaryPath = join(dir, 'step-summary.md');

    writeFileSync(
      summaryPath,
      JSON.stringify({
        passed: false,
        gateResult: 'fail',
        failOn: 'high',
        failOnPartialEngine: true,
        partialEngine: false,
        partialEngineCount: 0,
        partialEngineBlocked: false,
        totalCount: 1,
        blockingCount: 1,
        sarifOutput: 'results.sarif',
        engineStatuses: [{ engine: 'opengrep', status: 'executed', findings: 1 }],
        attackDelta: { status: 'not_run', verdict: 'not_run', passed: true },
      }),
      'utf8'
    );
    writeFileSync(
      sarifPath,
      JSON.stringify({
        version: '2.1.0',
        runs: [
          {
            tool: {
              driver: {
                name: 'Panoptes Gate',
                rules: [
                  {
                    id: 'opengrep:sql-concat',
                    shortDescription: { text: 'SQL concat' },
                  },
                ],
              },
            },
            results: [
              {
                ruleId: 'opengrep:sql-concat',
                ruleIndex: 0,
                level: 'error',
                message: { text: 'SQL concat detected' },
                locations: [
                  {
                    physicalLocation: {
                      artifactLocation: { uri: 'src/legacy/report.ts' },
                      region: { startLine: 42 },
                    },
                  },
                ],
                properties: { engine: 'opengrep', severity: 'high' },
              },
            ],
          },
        ],
      }),
      'utf8'
    );

    const env = {
      PANOPTES_URL: server.url,
      PANOPTES_TOKEN: SYNTHETIC_TOKEN,
      GITHUB_EVENT_PATH: eventPath,
      GITHUB_STEP_SUMMARY: stepSummaryPath,
    };

    const policyExit = await runCiGateCli(
      [
        'action-policy',
        '--repo',
        'northwind/api',
        '--panoptes-url',
        server.url,
        '--out',
        remotePolicyPath,
      ],
      { env, stdout: captureStream(), stderr: captureStream() }
    );
    expect(policyExit).toBe(0);
    const savedPolicy = JSON.parse(readFileSync(remotePolicyPath, 'utf8')) as RemoteCiPolicyResult;
    expect(savedPolicy.active_exceptions).toHaveLength(1);

    const finExit = await runCiGateCli(
      [
        'action-finalize',
        '--summary-json',
        summaryPath,
        '--sarif',
        sarifPath,
        '--out',
        finalizeOutPath,
        '--remote-policy-json',
        remotePolicyPath,
        '--policy-source',
        'remote',
        '--llm-audit',
        'policy',
        '--panoptes-url',
        server.url,
        '--repo',
        'northwind/api',
        '--branch',
        'feat/report',
        '--base-branch',
        'main',
        '--base-ref',
        'base-ref',
        '--git-root',
        dir,
        '--event-name',
        'pull_request',
        '--is-same-repo-pr',
        'true',
        '--pr-comment-out',
        prCommentOutPath,
        '--github-step-summary',
      ],
      { env, stdout: captureStream(), stderr: captureStream() }
    );
    expect(finExit).toBe(0);

    // The single deterministic high finding matched the active Risk Exception -> gate PASSES!
    const finalized = JSON.parse(readFileSync(finalizeOutPath, 'utf8')) as {
      gateResult: string;
      blockingCount: number;
      acceptedExceptionCount: number;
      policySource: string;
      llmAudit: { status: string; verdict: string; spentUsd: string; runId: string };
    };
    expect(finalized.gateResult).toBe('pass');
    expect(finalized.blockingCount).toBe(0);
    expect(finalized.acceptedExceptionCount).toBe(1);
    expect(finalized.policySource).toBe('remote');
    expect(finalized.llmAudit.status).toBe('cached');
    expect(finalized.llmAudit.verdict).toBe('pass');
    expect(finalized.llmAudit.spentUsd).toBe('0.00');
    expect(finalized.llmAudit.runId).toBe('88888888-8888-4888-8888-888888888888');

    // Verify audit_request received PR labels, changed_files, diff_hash, and deterministic_summary
    expect(capturedAuditPayload.pr_number).toBe(99);
    expect(capturedAuditPayload.pr_labels).toEqual(['panoptes-audit']);
    expect(capturedAuditPayload.is_fork).toBe(false);
    expect(capturedAuditPayload.changed_files).toEqual(['src/legacy/report.ts']);
    expect(
      typeof capturedAuditPayload.diff_hash === 'string' ? capturedAuditPayload.diff_hash : ''
    ).toMatch(/^[0-9a-f]{64}$/);
    expect(Array.isArray(capturedAuditPayload.deterministic_summary)).toBe(true);

    // Unified sticky PR comment & step summary both include Deep Audit AND Honored Risk Exceptions
    const prComment = readFileSync(prCommentOutPath, 'utf8');
    const stepSummary = readFileSync(stepSummaryPath, 'utf8');
    for (const doc of [prComment, stepSummary]) {
      expect(doc.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
      expect(doc).toContain('## Panoptes Security Gate: PASS');
      expect(doc).toContain('Diff-cached ($0.00)');
      expect(doc).toContain('### Honored Formal Risk Exceptions');
      expect(doc).toContain('2027-06-01T00:00:00Z');
    }
  });
});

describe('panoptes ci-gate CLI dispatch and standalone commands', () => {
  it('registers ci-gate in SUBCOMMAND_SCRIPTS and dispatches cleanly with --help', async () => {
    expect(SUBCOMMAND_SCRIPTS['ci-gate']).toBe('panoptes-ci-gate.mjs');

    const directRes = spawnSync(process.execPath, [CLI_PATH, 'ci-gate', '--help'], {
      cwd: REPO_ROOT,
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(directRes.status).toBe(0);
    expect(directRes.stdout).toContain('panoptes ci-gate policy');
    expect(directRes.stdout).toContain('panoptes ci-gate audit');

    const helpOut = captureStream();
    const helpCode = await runCli(['--help'], { stdout: helpOut, stderr: captureStream() });
    expect(helpCode).toBe(0);
    expect(helpOut.text()).toContain('ci-gate');
  });

  it('runs panoptes ci-gate policy and audit (with --token rejection and --token-file support)', async () => {
    const dir = makeTempDir('panoptes-cigate-cli-');
    const tokenFile = join(dir, 'run.token');
    writeFileSync(tokenFile, `${SYNTHETIC_TOKEN}\n`, { mode: 0o600 });

    const server = await startMockPanoptesServer((req) => {
      if (req.url === '/api/v1/capabilities/ci_gate.policy_get') {
        return { status: 200, body: samplePolicyResponse() };
      }
      if (req.url === '/api/v1/capabilities/ci_gate.audit_request') {
        const failVerdict = req.body.branch === 'feat/vuln';
        return {
          status: 200,
          body: {
            result: {
              action: 'cached',
              reason: 'diff_hash_cache_hit',
              matched_paths: ['src/auth.ts'],
              run_id: '99999999-9999-4999-8999-999999999999',
              verdict: failVerdict ? 'fail' : 'pass',
              spent_micros: 0,
              budget_micros: 500_000,
              monthly_spent_micros: 1_400_000,
              monthly_budget_micros: 15_000_000,
              confirmed_count: failVerdict ? 1 : 0,
              findings: failVerdict
                ? [
                    {
                      id: 'f-crit',
                      verdict: 'confirmed',
                      severity: 'critical',
                      confidence: 'high',
                      title: 'Confirmed critical auth bypass',
                      file_path: 'src/auth.ts',
                      line: 14,
                      category: 'auth',
                      summary: 'Bypass confirmed.',
                    },
                  ]
                : [],
            },
          },
        };
      }
      return { status: 404, body: {} };
    });

    // 1. Rejects raw --token argument with exit 2
    const tokErr = captureStream();
    const tokCode = await runCiGateCli(
      ['policy', '--repo', 'northwind/api', '--url', server.url, '--token', SYNTHETIC_TOKEN],
      { stdout: captureStream(), stderr: tokErr, env: {} }
    );
    expect(tokCode).toBe(2);
    expect(tokErr.text()).toContain('not accepted on --token');
    expect(tokErr.text()).not.toContain(SYNTHETIC_TOKEN);

    // 2. policy human output via --token-file
    const polOut = captureStream();
    const polErr = captureStream();
    const polCode = await runCiGateCli(
      ['policy', '--repo', 'northwind/api', '--url', server.url, '--token-file', tokenFile],
      { stdout: polOut, stderr: polErr, env: {} }
    );
    expect(polCode).toBe(0);
    expect(polErr.text()).toBe('');
    expect(polOut.text()).toContain('Panoptes Remote CI Gate Policy: northwind/api');
    expect(polOut.text()).toContain('$1.40 spent / $15.00 cap ($13.60 remaining)');
    expect(polOut.text()).not.toContain(SYNTHETIC_TOKEN);

    // 3. audit pass (exit 0) & confirmed fail (exit 1)
    const passOut = captureStream();
    const passCode = await runCiGateCli(
      [
        'audit',
        '--repo',
        'northwind/api',
        '--branch',
        'feat/safe',
        '--base-branch',
        'main',
        '--pr',
        '12',
        '--wait',
        '--url',
        server.url,
        '--token-file',
        tokenFile,
        '--json',
      ],
      { stdout: passOut, stderr: captureStream(), env: {} }
    );
    expect(passCode).toBe(0);
    const passJson = JSON.parse(passOut.text()) as { status: string; verdict: string };
    expect(passJson.status).toBe('cached');
    expect(passJson.verdict).toBe('pass');

    const failOut = captureStream();
    const failCode = await runCiGateCli(
      [
        'audit',
        '--repo',
        'northwind/api',
        '--branch',
        'feat/vuln',
        '--base-branch',
        'main',
        '--wait',
        '--url',
        server.url,
        '--token-file',
        tokenFile,
      ],
      { stdout: failOut, stderr: captureStream(), env: {} }
    );
    expect(failCode).toBe(1);
    expect(failOut.text()).toContain('Confirmed critical auth bypass');

    // 4. Risk signal helper check
    expect(
      detectRiskSignal({
        findings: [
          {
            engine: 'auth-parity',
            ruleId: 'auth-parity:missing',
            severity: 'medium',
            path: 'a.ts',
          },
        ],
      })
    ).toBe(true);
    expect(
      detectRiskSignal({
        findings: [{ engine: 'opengrep', ruleId: 'opengrep:info', severity: 'low', path: 'a.ts' }],
        attackDelta: { verdict: 'pass', newPathCount: 0, newToxicCombinationCount: 0 },
      })
    ).toBe(false);
  });

  it('leaves a license the policy only wants reviewed to the severity threshold', () => {
    const finding = (licenseAction: string) => ({
      engine: 'osv-scanner',
      ruleId: 'osv:license_non-standard',
      severity: 'low',
      path: 'package-lock.json',
      properties: { licenseAction },
    });
    const result = applyRemotePolicyAdjustments({
      findings: [finding('warn'), finding('deny')],
      policy: { fail_on: 'high', fail_on_license_violation: true },
    });
    expect(result.blockingFindings.map((item) => item.properties?.licenseAction)).toEqual(['deny']);
  });
});
