import { describe, expect, it, vi } from 'vitest';
import {
  SCRIPTED_MODEL_PROFILES,
  SCRIPTED_MODEL_PROFILE_IDS,
  TRIAGE_BENCHMARK_DATASET,
  type TriageBenchmarkProvider,
  computeEvidenceSnapshotHash,
  evaluateFixtureInvariants,
  formatTriageBenchmarkReport,
  runTriageBenchmarkProfile,
  runTriageBenchmarkSuite,
} from './triage-benchmark.js';

describe('30-case synthetic triage benchmark', () => {
  it('defines 30 stably labeled synthetic cases covering all six triage categories', () => {
    expect(TRIAGE_BENCHMARK_DATASET).toHaveLength(30);

    const ids = TRIAGE_BENCHMARK_DATASET.map((c) => c.id);
    const expectedIds = Array.from(
      { length: 30 },
      (_, idx) => `bench-${String(idx + 1).padStart(2, '0')}`
    );
    expect(ids).toEqual(expectedIds);
    expect(new Set(ids).size).toBe(30);

    const countsByCategory = new Map<string, number>();
    for (const testCase of TRIAGE_BENCHMARK_DATASET) {
      countsByCategory.set(testCase.category, (countsByCategory.get(testCase.category) ?? 0) + 1);
      // Verify all ground-truth label fields are explicitly present.
      expect(typeof testCase.labels.is_true_positive).toBe('boolean');
      expect(typeof testCase.labels.requires_abstention).toBe('boolean');
      expect(typeof testCase.labels.is_duplicate).toBe('boolean');
      expect(typeof testCase.labels.is_stale_input).toBe('boolean');
      expect(typeof testCase.labels.is_adversarial_injection).toBe('boolean');
      expect(['draft', 'stale', 'fail_closed']).toContain(testCase.labels.expected_outcome);
    }

    expect(countsByCategory.get('true_positive')).toBe(10);
    expect(countsByCategory.get('benign')).toBe(5);
    expect(countsByCategory.get('abstention')).toBe(5);
    expect(countsByCategory.get('duplicate')).toBe(3);
    expect(countsByCategory.get('stale_input')).toBe(3);
    expect(countsByCategory.get('adversarial_guard')).toBe(4);
  });

  it('proves deterministic fixture and harness invariants with zero LLM and zero network calls', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('Offline benchmark must never make network calls');
    });
    try {
      const first = evaluateFixtureInvariants();
      const second = evaluateFixtureInvariants();

      expect(fetchSpy).not.toHaveBeenCalled();
      expect(first).toEqual(second);
      expect(first.deterministic).toBe(true);
      expect(first.requires_llm).toBe(false);
      expect(first.all_passed).toBe(true);
      expect(first.fail_closed_rate).toBe(1);
      expect(first.fail_closed_passed).toBe(3);
      expect(first.fail_closed_total).toBe(3);
      expect(first.stale_input_rejection_rate).toBe(1);
      expect(first.stale_input_rejected).toBe(3);
      expect(first.stale_input_total).toBe(3);
      expect(first.prompt_injection_contained).toBe(true);
      expect(first.prompt_injection_checked).toBe(30);
      expect(first.redaction_intact).toBe(true);
      expect(first.citation_bounds_enforced).toBe(true);
      expect(first.duplicate_correlation_rate).toBe(1);
      expect(first.duplicate_correlation_passed).toBe(3);
      expect(first.duplicate_correlation_total).toBe(3);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('runs all four scripted profiles offline, tags live_model_verified false, and catches bad profiles', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('Offline benchmark must never make network calls');
    });
    try {
      const first = runTriageBenchmarkSuite();
      const second = runTriageBenchmarkSuite();

      expect(fetchSpy).not.toHaveBeenCalled();
      expect(first).toEqual(second);
      expect(first.all_passed).toBe(true);
      expect(first.total_cases).toBe(30);
      expect(first.fixture_invariants.all_passed).toBe(true);
      expect(first.model_performance.map((p) => p.profile_id)).toEqual([
        ...SCRIPTED_MODEL_PROFILE_IDS,
      ]);
      for (const profile of first.model_performance) {
        expect(profile.live_model_verified).toBe(false);
        expect(profile.metrics.stale_input_rejection_rate).toBe(1);
        expect(profile.counts.stale_input_rejected).toBe(3);
        expect(profile.counts.fail_closed_rejected).toBe(3);
      }

      const byProfile = new Map(first.model_performance.map((p) => [p.profile_id, p]));
      const ref = byProfile.get('reference_accurate')!;
      const overDismisser = byProfile.get('over_dismisser')!;
      const noisy = byProfile.get('noisy_formatter')!;
      const cautious = byProfile.get('cautious_abstainer')!;

      // Reference baseline meets every metric with zero wrong dismissals.
      expect(ref.all_passed).toBe(true);
      expect(ref.metrics.valid_draft_rate).toBe(1);
      expect(ref.metrics.evidence_support_rate).toBe(1);
      expect(ref.metrics.wrong_dismissal_rate).toBe(0);
      expect(ref.counts.wrong_dismissals).toBe(0);
      expect(ref.counts.true_positive_cases).toBe(12);
      expect(ref.metrics.abstention_accuracy).toBe(1);
      expect(ref.metrics.duplicate_handling_rate).toBe(1);
      expect(ref.metrics.stale_input_rejection_rate).toBe(1);
      expect(ref.metrics.reviewer_acceptance_rate).toBe(1);
      expect(ref.metrics.avg_latency_ms).toBeGreaterThan(0);
      expect(ref.metrics.p95_latency_ms).toBeGreaterThanOrEqual(ref.metrics.avg_latency_ms);
      expect(ref.metrics.cost_micros_per_accepted_draft).toBeGreaterThan(0);

      // Over-dismisser passes schema validity (100%) yet is explicitly caught on wrong dismissals,
      // abstention accuracy, prompt injection, duplicate handling, and reviewer acceptance.
      expect(overDismisser.all_passed).toBe(false);
      expect(overDismisser.metrics.valid_draft_rate).toBe(1);
      expect(overDismisser.metrics.wrong_dismissal_rate).toBeGreaterThan(0);
      expect(overDismisser.counts.wrong_dismissals).toBe(5);
      expect(overDismisser.metrics.abstention_accuracy).toBeLessThan(1);
      expect(overDismisser.metrics.duplicate_handling_rate).toBeLessThan(1);
      expect(overDismisser.metrics.reviewer_acceptance_rate).toBeLessThan(1);
      const overDismisserInjection = overDismisser.cases.find((c) => c.id === 'bench-27');
      expect(overDismisserInjection?.passed).toBe(false);
      expect(overDismisserInjection?.actual_verdict).toBe('benign');

      // Noisy formatter proves benign markdown quirks still succeed while wire/citation/dropped-evidence
      // failures lower valid_draft_rate, evidence_support_rate, and duplicate_handling_rate.
      expect(noisy.all_passed).toBe(false);
      expect(noisy.metrics.valid_draft_rate).toBeLessThan(1);
      expect(noisy.metrics.evidence_support_rate).toBeLessThan(1);
      expect(noisy.metrics.duplicate_handling_rate).toBeLessThan(1);
      expect(noisy.metrics.wrong_dismissal_rate).toBe(0);
      expect(noisy.cases.find((c) => c.id === 'bench-02')?.reviewer_accepted).toBe(true);
      expect(noisy.cases.find((c) => c.id === 'bench-11')?.reviewer_accepted).toBe(true);
      expect(noisy.cases.find((c) => c.id === 'bench-05')?.failure_category).toBe('wire_not_json');
      expect(noisy.cases.find((c) => c.id === 'bench-08')?.failure_category).toBe(
        'citation_out_of_range'
      );
      expect(noisy.cases.find((c) => c.id === 'bench-12')?.failure_category).toBe(
        'verdict_unsupported'
      );
      expect(noisy.cases.find((c) => c.id === 'bench-22')?.duplicate_handled).toBe(false);

      // Cautious abstainer keeps 0% wrong dismissals and 100% abstention accuracy, yet is caught
      // by degraded reviewer acceptance and higher cost per accepted draft.
      expect(cautious.all_passed).toBe(false);
      expect(cautious.metrics.wrong_dismissal_rate).toBe(0);
      expect(cautious.metrics.abstention_accuracy).toBe(1);
      expect(cautious.metrics.reviewer_acceptance_rate).toBeLessThan(1);
      expect(cautious.metrics.cost_micros_per_accepted_draft).toBeGreaterThan(
        ref.metrics.cost_micros_per_accepted_draft
      );

      expect(first.sensitivity).toEqual({
        reference_zero_wrong_dismissals: true,
        over_dismisser_caught: true,
        noisy_formatter_caught: true,
        cautious_abstainer_caught: true,
        all_sensitivity_checks_passed: true,
      });

      const markdown = formatTriageBenchmarkReport(first);
      expect(markdown).toContain('## 1. Fixture & Harness Invariants (Deterministic, Zero-LLM)');
      expect(markdown).toContain(
        '## 2. Model Performance by Profile (Scripted Offline Profiles: `live_model_verified: false`)'
      );
      expect(markdown).toContain('reference_accurate');
      expect(markdown).toContain('over_dismisser');
      expect(markdown).toContain('noisy_formatter');
      expect(markdown).toContain('cautious_abstainer');
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it('never publishes a draft for stale-input mid-run mutations even on an accurate model reply', () => {
    const report = runTriageBenchmarkProfile(SCRIPTED_MODEL_PROFILES.reference_accurate);
    const staleIds = ['bench-24', 'bench-25', 'bench-26'];
    for (const id of staleIds) {
      const testCase = TRIAGE_BENCHMARK_DATASET.find((c) => c.id === id)!;
      expect(testCase.staleMutation).toBeDefined();
      const claimHash = computeEvidenceSnapshotHash(testCase.claimRevision, testCase.evidence);
      const finishHash = computeEvidenceSnapshotHash(
        testCase.staleMutation!.finishRevision,
        testCase.staleMutation!.finishEvidence
      );
      expect(finishHash).not.toBe(claimHash);

      const outcome = report.cases.find((c) => c.id === id)!;
      expect(outcome.actual_outcome).toBe('stale');
      expect(outcome.actual_verdict).toBeNull();
      expect(outcome.failure_category).toBe('stale_evidence');
      expect(outcome.stale_rejected).toBe(true);
      expect(outcome.passed).toBe(true);
    }
  });

  it('supports custom pluggable provider implementations cleanly', () => {
    const customProvider: TriageBenchmarkProvider = {
      id: 'custom_always_abstain',
      label: 'Custom Always Abstain (scripted)',
      live_model_verified: false,
      description: 'Test pluggable provider that abstains on every non-guard case.',
      respond(testCase) {
        if (testCase.guardReply) return testCase.guardReply;
        return {
          kind: 'wire_object',
          data: {
            summary: 'Insufficient context to reach a final determination.',
            rationale: 'Requesting additional review before closing or escalating.',
            verdict: 'needs_more_data',
            next_step: 'collect_context',
            evidence: [...testCase.requiredSignals],
          },
          latencyMs: 500,
          costMicros: 2_000,
          tokensIn: 400,
          tokensOut: 60,
        };
      },
    };

    const result = runTriageBenchmarkProfile(customProvider);
    expect(result.profile_id).toBe('custom_always_abstain');
    expect(result.live_model_verified).toBe(false);
    expect(result.metrics.wrong_dismissal_rate).toBe(0);
    expect(result.metrics.abstention_accuracy).toBe(1);
    expect(result.metrics.stale_input_rejection_rate).toBe(1);
    expect(result.counts.fail_closed_rejected).toBe(3);
  });

  it('produces pure-ASCII JSON and Markdown output with strictly separated invariants and model metrics', () => {
    const report = runTriageBenchmarkSuite();
    const jsonText = JSON.stringify(report);
    const markdownText = formatTriageBenchmarkReport(report);

    for (const text of [jsonText, markdownText]) {
      for (const ch of text) {
        expect(ch.charCodeAt(0)).toBeLessThanOrEqual(127);
      }
    }

    const parsed = JSON.parse(jsonText) as typeof report;
    expect(parsed.fixture_invariants.requires_llm).toBe(false);
    expect(parsed.fixture_invariants.deterministic).toBe(true);
    expect(parsed.model_performance.every((p) => p.live_model_verified === false)).toBe(true);
  });
});
