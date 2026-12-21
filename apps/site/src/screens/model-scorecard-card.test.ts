import { createElement } from 'react';
import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import {
  ModelScorecardView,
  formatCostPerAcceptedDraft,
  formatScorecardLatency,
  formatScorecardPercent,
  modelScorecardSchema,
  scorecardAcceptanceTone,
  scorecardConfirmationTone,
  scorecardInvalidTone,
} from './model-scorecard-card.js';

describe('model scorecard view helpers and rendering', () => {
  it('formats percentages, latency, local $0.00 cost per accepted draft, and brand tones accurately', () => {
    expect(formatScorecardPercent(null)).toBe('-');
    expect(formatScorecardPercent(80)).toBe('80%');
    expect(formatScorecardPercent(66.7)).toBe('66.7%');

    expect(formatScorecardLatency(null)).toBe('-');
    expect(formatScorecardLatency(420)).toBe('420ms');
    expect(formatScorecardLatency(1850)).toBe('1.9s');

    expect(formatCostPerAcceptedDraft('llamacpp', 0, 4)).toBe('$0.00 local');
    expect(formatCostPerAcceptedDraft('ollama', 0, 2)).toBe('$0.00 local');
    expect(formatCostPerAcceptedDraft('llamacpp', null, 0)).toBe('-');
    expect(formatCostPerAcceptedDraft('openrouter', 25_000, 3)).toBe('$0.03');
    expect(formatCostPerAcceptedDraft('anthropic', 4_500, 1)).toBe('$0.0045');

    expect(scorecardAcceptanceTone(null, 0)).toBe('neutral');
    expect(scorecardAcceptanceTone(80, 5)).toBe('go');
    expect(scorecardAcceptanceTone(60, 5)).toBe('warn');
    expect(scorecardAcceptanceTone(40, 5)).toBe('stop');
    expect(scorecardAcceptanceTone(40, 4)).toBe('warn');

    expect(scorecardInvalidTone(null, 0)).toBe('neutral');
    expect(scorecardInvalidTone(0, 6)).toBe('go');
    expect(scorecardInvalidTone(20, 6)).toBe('warn');
    expect(scorecardInvalidTone(30, 5)).toBe('stop');

    expect(scorecardConfirmationTone(null, 0)).toBe('neutral');
    expect(scorecardConfirmationTone(75, 4)).toBe('go');
    expect(scorecardConfirmationTone(40, 5)).toBe('warn');
    expect(scorecardConfirmationTone(20, 5)).toBe('stop');
  });

  it('validates models.scorecard payloads and renders provider rows, $0.00 local cost, and noisy-model alerts', () => {
    const sample = modelScorecardSchema.parse({
      as_of: '2026-12-21T12:00:00.000Z',
      window_days: 30,
      total_spent_micros: 150_000,
      headline: '2 models tracked over 30 days (12 calls, $0.15 spent; 1 noisy model flagged).',
      models: [
        {
          provider: 'llamacpp',
          model: 'qwen3-32b-q4',
          total_calls: 6,
          total_spent_micros: 0,
          avg_latency_ms: 840,
          investigator_runs: 4,
          drafts_accepted: 4,
          drafts_dismissed: 0,
          drafts_invalid: 0,
          drafts_stale: 0,
          acceptance_rate_pct: 100,
          invalid_rate_pct: 0,
          deep_audit_confirmed: 2,
          deep_audit_refuted: 0,
          deep_audit_primitive: 1,
          confirmation_rate_pct: 100,
          cost_per_accepted_draft_micros: 0,
          noisy_warning: false,
          warning_reason: null,
        },
        {
          provider: 'openrouter',
          model: 'openai/gpt-mini-test',
          total_calls: 6,
          total_spent_micros: 150_000,
          avg_latency_ms: 2100,
          investigator_runs: 6,
          drafts_accepted: 1,
          drafts_dismissed: 4,
          drafts_invalid: 2,
          drafts_stale: 0,
          acceptance_rate_pct: 20,
          invalid_rate_pct: 33.3,
          deep_audit_confirmed: 0,
          deep_audit_refuted: 2,
          deep_audit_primitive: 0,
          confirmation_rate_pct: 0,
          cost_per_accepted_draft_micros: 150_000,
          noisy_warning: true,
          warning_reason:
            'Low reviewer acceptance (20% across 5 reviewed drafts); High invalid draft rate (33.3% across 6 runs).',
        },
      ],
    });

    const html = renderToStaticMarkup(
      createElement(ModelScorecardView, {
        data: sample,
        loading: false,
        error: null,
        days: 30,
      })
    );

    expect(html).toContain('Model Accuracy &amp; Cost Scorecard');
    expect(html).toContain('llama.cpp (local)');
    expect(html).toContain('qwen3-32b-q4');
    expect(html).toContain('$0.00 local');
    expect(html).toContain('840ms');
    expect(html).toContain('OpenRouter');
    expect(html).toContain('openai/gpt-mini-test');
    expect(html).toContain('Noisy model');
    expect(html).toContain('1 noisy model');
    expect(html).toContain('Low reviewer acceptance (20% across 5 reviewed drafts)');
    expect(html).toContain('2.1s');
    expect(html).toContain('$0.15');
  });
});
