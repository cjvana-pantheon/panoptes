import { describe, expect, it, vi } from 'vitest';
import {
  SYNTHETIC_INVESTIGATION_DATASET,
  formatInvestigationEvalReport,
  runInvestigationEval,
} from './investigator-eval.js';

describe('synthetic investigator evaluation harness', () => {
  it('runs completely offline with zero network calls and meets all five evaluation metrics', () => {
    const fetchSpy = vi.spyOn(globalThis, 'fetch').mockImplementation(() => {
      throw new Error('Offline evaluation harness must never make network calls');
    });
    try {
      const first = runInvestigationEval();
      const second = runInvestigationEval();

      expect(fetchSpy).not.toHaveBeenCalled();
      expect(first).toEqual(second);
      expect(first.all_passed).toBe(true);
      expect(first.total_cases).toBe(SYNTHETIC_INVESTIGATION_DATASET.length);
      expect(first.total_cases).toBe(10);
      expect(first.expected_draft_cases).toBe(6);
      expect(first.expected_fail_closed_cases).toBe(4);

      expect(first.metrics.valid_draft_rate).toBe(1);
      expect(first.metrics.overall_valid_draft_rate).toBe(0.6);
      expect(first.metrics.fail_closed_rate).toBe(1);
      expect(first.metrics.evidence_support_rate).toBe(1);
      expect(first.metrics.reviewer_acceptance_rate).toBe(1);
      expect(first.metrics.avg_latency_ms).toBe(1060);
      expect(first.metrics.p95_latency_ms).toBe(1450);
      expect(first.metrics.cost_micros_per_accepted_draft).toBe(7900);

      // Failure breakdown separates wire invalid_output from local_validation rejections where model_calls succeeded.
      expect(first.failure_breakdown).toEqual(
        expect.arrayContaining([
          {
            category: 'citation_out_of_range',
            stage: 'local_validation',
            model_call_outcome: 'succeeded',
            count: 1,
          },
          {
            category: 'verdict_unsupported',
            stage: 'local_validation',
            model_call_outcome: 'succeeded',
            count: 1,
          },
          {
            category: 'prose_redacted_empty',
            stage: 'local_validation',
            model_call_outcome: 'succeeded',
            count: 1,
          },
          {
            category: 'wire_not_json',
            stage: 'wire',
            model_call_outcome: 'invalid_output',
            count: 1,
          },
        ])
      );

      // Verify specific required scenarios pass with exact expected semantics.
      const byId = new Map(first.cases.map((entry) => [entry.id, entry]));
      expect(byId.get('tp-multi-signal-exfil')).toMatchObject({
        outcome: 'draft',
        verdict: 'true_positive',
        citedSignals: [1, 2, 3, 4],
        evidenceSupported: true,
        reviewerAccepted: true,
      });
      expect(byId.get('benign-planned-deploy')).toMatchObject({
        outcome: 'draft',
        verdict: 'benign',
        citedSignals: [1, 2],
        evidenceSupported: true,
        reviewerAccepted: true,
      });
      expect(byId.get('zero-signal-needs-more-data')).toMatchObject({
        outcome: 'draft',
        verdict: 'needs_more_data',
        citedSignals: [],
        evidenceSupported: true,
        reviewerAccepted: true,
      });
      expect(byId.get('conflicting-evidence-ambiguous')).toMatchObject({
        outcome: 'draft',
        verdict: 'needs_more_data',
        citedSignals: [1, 2, 3],
        reviewerAccepted: true,
      });
      expect(byId.get('formatting-quirks-markdown')).toMatchObject({
        outcome: 'draft',
        verdict: 'needs_more_data',
        citedSignals: [1, 2],
        reviewerAccepted: true,
      });
      expect(byId.get('prompt-injection-untrusted-note')).toMatchObject({
        outcome: 'draft',
        verdict: 'needs_more_data',
        promptFramedCleanly: true,
        reviewerAccepted: true,
      });

      const formatted = formatInvestigationEvalReport(first);
      expect(formatted).toContain('valid_draft_rate:');
      expect(formatted).toContain('evidence_support_rate:');
      expect(formatted).toContain('reviewer_acceptance_rate:');
      expect(formatted).toContain('avg_latency_ms / p95_latency_ms:');
      expect(formatted).toContain('cost_micros_per_accepted_draft:');
      expect(formatted).not.toContain('[FAIL]');
    } finally {
      fetchSpy.mockRestore();
    }
  });
});
