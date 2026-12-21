import { describe, expect, it } from 'vitest';
import {
  INVESTIGATOR_BLOCKERS,
  MODEL_CALL_OUTCOMES,
  RUN_FAILURE_CATEGORIES,
  RUN_FAILURE_STAGES,
} from '@panoptes/core/investigator';
import {
  blockerDisplay,
  failureCategoryLabel,
  failureStageLabel,
  failureStageTone,
  formatLatencyMs,
  modelCallOutcomeLabel,
} from './investigation-diagnostics.js';

describe('investigation diagnostics display helpers', () => {
  it('maps every blocker state to a distinct label and honest tone', () => {
    expect(blockerDisplay(null)).toMatchObject({ label: 'Server AI ready', tone: 'go' });
    for (const blocker of INVESTIGATOR_BLOCKERS) {
      const display = blockerDisplay(blocker);
      expect(display.label).toContain('Blocked:');
      expect(display.detail.length).toBeGreaterThan(10);
      expect(display.tone).not.toBe('go');
    }
  });

  it('covers every failure category, stage and model call outcome with ASCII labels', () => {
    const ascii = /^[\x20-\x7e]+$/;
    for (const category of RUN_FAILURE_CATEGORIES) {
      const text = failureCategoryLabel(category);
      expect(text).toMatch(ascii);
      expect(text.length).toBeGreaterThan(3);
    }
    for (const stage of RUN_FAILURE_STAGES) {
      expect(failureStageLabel(stage)).toMatch(ascii);
      expect(['neutral', 'go', 'warn', 'stop', 'signal']).toContain(failureStageTone(stage));
    }
    for (const outcome of MODEL_CALL_OUTCOMES) {
      expect(modelCallOutcomeLabel(outcome)).toMatch(/^call /);
    }
  });

  it('formats latency cleanly for sub-second and multi-second calls', () => {
    expect(formatLatencyMs(null)).toBeNull();
    expect(formatLatencyMs(0)).toBe('0ms');
    expect(formatLatencyMs(420)).toBe('420ms');
    expect(formatLatencyMs(1250)).toBe('1.3s');
  });
});
