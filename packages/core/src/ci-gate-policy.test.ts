import { describe, expect, it } from 'vitest';
import {
  CI_GATE_FAIL_ON_LEVELS,
  CI_LLM_AUDIT_BLOCK_ON,
  CI_LLM_AUDIT_MODES,
  DEEP_AUDIT_TRIGGER_SOURCES,
  DEFAULT_CI_GATE_ENGINES,
  DEFAULT_CI_GATE_POLICY,
  DEFAULT_RELEASE_BRANCHES,
  DEFAULT_SENSITIVE_PATHS,
  computeAuditDiffHash,
  evaluateCiAuditGateVerdict,
  evaluateLlmAuditTrigger,
} from './ci-gate-policy.js';
import { DEEP_AUDIT_SKILL_VERSION } from './deep-audit.js';

describe('ci-gate-policy deterministic helpers', () => {
  it('exports expected closed vocabularies and safe defaults', () => {
    expect(CI_GATE_FAIL_ON_LEVELS).toEqual(['critical', 'high', 'medium', 'low', 'none']);
    expect(CI_LLM_AUDIT_MODES).toEqual([
      'off',
      'manual_label',
      'risk_triggered',
      'every_pr',
      'release_branch_only',
    ]);
    expect(CI_LLM_AUDIT_BLOCK_ON).toEqual([
      'advisory',
      'confirmed_critical',
      'confirmed_high_critical',
    ]);
    expect(DEEP_AUDIT_TRIGGER_SOURCES).toEqual(['manual', 'schedule', 'ci_gate']);
    expect(DEFAULT_CI_GATE_ENGINES.length).toBeGreaterThanOrEqual(9);
    expect(DEFAULT_SENSITIVE_PATHS).toContain('auth');
    expect(DEFAULT_RELEASE_BRANCHES).toContain('main');
    expect(DEFAULT_CI_GATE_POLICY.llm_audit_mode).toBe('off');
    expect(DEFAULT_CI_GATE_POLICY.llm_audit_allow_forks).toBe(false);
    expect(DEFAULT_CI_GATE_POLICY.llm_audit_block_on).toBe('advisory');
  });

  describe('evaluateLlmAuditTrigger', () => {
    const basePolicy = {
      ...DEFAULT_CI_GATE_POLICY,
    };

    it('refuses when policy is disabled or mode is off', () => {
      expect(
        evaluateLlmAuditTrigger({
          policy: { ...basePolicy, enabled: false, llm_audit_mode: 'every_pr' },
          is_fork: false,
          pr_labels: ['panoptes-audit'],
          target_branch: 'main',
          changed_files: ['src/auth/login.ts'],
          has_risk_signal: true,
        })
      ).toEqual({
        should_run: false,
        reason: 'policy_disabled',
        matched_paths: [],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy: { ...basePolicy, llm_audit_mode: 'off' },
          is_fork: false,
          pr_labels: ['panoptes-audit'],
          target_branch: 'main',
          changed_files: ['src/auth/login.ts'],
          has_risk_signal: true,
        })
      ).toEqual({
        should_run: false,
        reason: 'mode_off',
        matched_paths: [],
      });
    });

    it('strictly rejects fork PRs across all non-off modes unless allow_forks is true', () => {
      for (const mode of [
        'manual_label',
        'risk_triggered',
        'every_pr',
        'release_branch_only',
      ] as const) {
        const denied = evaluateLlmAuditTrigger({
          policy: { ...basePolicy, llm_audit_mode: mode, llm_audit_allow_forks: false },
          is_fork: true,
          pr_labels: ['panoptes-audit'],
          target_branch: 'main',
          changed_files: ['src/auth/oidc.ts'],
          has_risk_signal: true,
        });
        expect(denied, mode).toEqual({
          should_run: false,
          reason: 'fork_pr_disallowed',
          matched_paths: [],
        });

        const allowed = evaluateLlmAuditTrigger({
          policy: { ...basePolicy, llm_audit_mode: mode, llm_audit_allow_forks: true },
          is_fork: true,
          pr_labels: ['panoptes-audit'],
          target_branch: 'main',
          changed_files: ['src/auth/oidc.ts'],
          has_risk_signal: true,
        });
        expect(allowed.should_run, `${mode} allowed`).toBe(true);
      }
    });

    it('handles manual_label mode case-insensitively', () => {
      const policy = {
        ...basePolicy,
        llm_audit_mode: 'manual_label' as const,
        llm_audit_trigger_label: 'panoptes-audit',
      };
      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: ['bug', 'PANOPTES-AUDIT'],
          target_branch: 'staging',
          changed_files: ['README.md'],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: true,
        reason: 'manual_label_matched',
        matched_paths: [],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: ['security'],
          target_branch: 'main',
          changed_files: ['src/auth/login.ts'],
          has_risk_signal: true,
        })
      ).toEqual({
        should_run: false,
        reason: 'manual_label_missing',
        matched_paths: ['src/auth/login.ts'],
      });
    });

    it('handles risk_triggered mode via sensitive paths, risk signal, or manual label override', () => {
      const policy = { ...basePolicy, llm_audit_mode: 'risk_triggered' as const };

      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'staging',
          changed_files: [
            'apps\\hub\\src\\Auth\\session.ts',
            'apps/hub/src/Auth/session.ts',
            'README.md',
          ],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: true,
        reason: 'risk_triggered_sensitive_paths',
        matched_paths: ['apps/hub/src/Auth/session.ts'],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'staging',
          changed_files: ['src/ui/button.tsx'],
          has_risk_signal: true,
        })
      ).toEqual({
        should_run: true,
        reason: 'risk_triggered_signal',
        matched_paths: [],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: ['panoptes-audit'],
          target_branch: 'staging',
          changed_files: ['src/ui/button.tsx'],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: true,
        reason: 'risk_triggered_label',
        matched_paths: [],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'staging',
          changed_files: ['src/ui/button.tsx', 'docs/guide.md'],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: false,
        reason: 'risk_triggered_no_match',
        matched_paths: [],
      });
    });

    it('handles every_pr and release_branch_only modes accurately', () => {
      expect(
        evaluateLlmAuditTrigger({
          policy: { ...basePolicy, llm_audit_mode: 'every_pr' },
          is_fork: false,
          pr_labels: [],
          target_branch: 'feat/docs',
          changed_files: ['README.md'],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: true,
        reason: 'every_pr',
        matched_paths: [],
      });

      const releasePolicy = { ...basePolicy, llm_audit_mode: 'release_branch_only' as const };
      expect(
        evaluateLlmAuditTrigger({
          policy: releasePolicy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'refs/heads/main',
          changed_files: ['src/index.ts'],
          has_risk_signal: false,
        }).should_run
      ).toBe(true);

      expect(
        evaluateLlmAuditTrigger({
          policy: releasePolicy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'release/v1.4',
          changed_files: ['src/index.ts'],
          has_risk_signal: false,
        })
      ).toEqual({
        should_run: true,
        reason: 'release_branch_matched',
        matched_paths: [],
      });

      expect(
        evaluateLlmAuditTrigger({
          policy: releasePolicy,
          is_fork: false,
          pr_labels: [],
          target_branch: 'main-feature',
          changed_files: ['src/auth.ts'],
          has_risk_signal: true,
        })
      ).toEqual({
        should_run: false,
        reason: 'target_branch_not_release',
        matched_paths: ['src/auth.ts'],
      });
    });
  });

  describe('evaluateCiAuditGateVerdict', () => {
    it('enforces the strict confirmed-only blocking invariant across all modes and states', () => {
      // Pending states never block.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'queued',
          findings: [{ verdict: 'confirmed', severity: 'critical' }],
        })
      ).toBe('pending');
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'running',
          findings: [],
        })
      ).toBe('pending');

      // Advisory mode NEVER fails, even on confirmed critical.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'advisory',
          state: 'done',
          findings: [{ verdict: 'confirmed', severity: 'critical' }],
        })
      ).toBe('advisory');
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'advisory',
          state: 'done',
          findings: [],
        })
      ).toBe('pass');

      // confirmed_critical blocks ONLY confirmed critical.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_critical',
          state: 'done',
          findings: [{ verdict: 'confirmed', severity: 'critical' }],
        })
      ).toBe('fail');
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_critical',
          state: 'done',
          findings: [{ verdict: 'confirmed', severity: 'high' }],
        })
      ).toBe('advisory');

      // confirmed_high_critical blocks confirmed critical or high, never medium/low/info.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'done',
          findings: [{ verdict: 'confirmed', severity: 'high' }],
        })
      ).toBe('fail');
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'done',
          findings: [{ verdict: 'confirmed', severity: 'medium' }],
        })
      ).toBe('advisory');

      // Non-confirmed verdicts NEVER produce 'fail', even at critical severity.
      for (const nonBlockingVerdict of [
        'primitive',
        'refuted',
        'not_security',
        'unclear',
      ] as const) {
        expect(
          evaluateCiAuditGateVerdict({
            block_on: 'confirmed_high_critical',
            state: 'done',
            findings: [{ verdict: nonBlockingVerdict, severity: 'critical' }],
          }),
          nonBlockingVerdict
        ).toBe('pass');
      }

      // budget_capped never fails unless a confirmed blocking finding was already verified before cap.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'budget_capped',
          findings: [
            { verdict: 'primitive', severity: 'critical' },
            { verdict: 'unclear', severity: 'high' },
          ],
        })
      ).toBe('budget_capped');

      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'budget_capped',
          findings: [{ verdict: 'confirmed', severity: 'high' }],
        })
      ).toBe('fail');

      // Failed state stays failed when no confirmed blocking finding exists.
      expect(
        evaluateCiAuditGateVerdict({
          block_on: 'confirmed_high_critical',
          state: 'failed',
          findings: [],
        })
      ).toBe('failed');
    });
  });

  describe('computeAuditDiffHash', () => {
    it('is deterministic, normalizes line endings, and resists field boundary collisions', () => {
      const a = computeAuditDiffHash({
        repo: 'acme/api',
        base_sha: 'a'.repeat(40),
        head_sha: 'B'.repeat(40),
        diff_text: '+const x = 1;\r\n-const x = 0;\r\n',
        skill_version: DEEP_AUDIT_SKILL_VERSION,
      });
      const b = computeAuditDiffHash({
        repo: 'acme/api',
        base_sha: 'a'.repeat(40),
        head_sha: 'b'.repeat(40),
        diff_text: '+const x = 1;\n-const x = 0;\n',
      });
      expect(a).toMatch(/^[0-9a-f]{64}$/);
      expect(a).toBe(b);

      // Different skill version or diff text produces a different hash.
      const c = computeAuditDiffHash({
        repo: 'acme/api',
        base_sha: 'a'.repeat(40),
        head_sha: 'b'.repeat(40),
        diff_text: '+const x = 1;\n-const x = 0;\n',
        skill_version: 'ffffffffffff',
      });
      expect(c).not.toBe(a);

      // Length-prefixed encoding prevents boundary collisions.
      const splitA = computeAuditDiffHash({
        repo: 'ab',
        base_sha: 'c',
        head_sha: '',
        diff_text: 'd',
      });
      const splitB = computeAuditDiffHash({
        repo: 'a',
        base_sha: 'bc',
        head_sha: '',
        diff_text: 'd',
      });
      expect(splitA).not.toBe(splitB);
    });
  });
});
