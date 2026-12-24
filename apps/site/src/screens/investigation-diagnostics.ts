import { z } from 'zod';
import {
  INVESTIGATOR_BLOCKERS,
  MODEL_CALL_OUTCOMES,
  RUN_FAILURE_CATEGORIES,
  RUN_FAILURE_STAGES,
  type InvestigatorBlocker,
  type ModelCallOutcome,
  type RunFailureCategory,
  type RunFailureStage,
} from '@panoptes/core/investigator';
import type { Tone } from './parity-ui.js';

export const blockerSchema = z.enum(INVESTIGATOR_BLOCKERS).nullable();
export const failureCategorySchema = z.enum(RUN_FAILURE_CATEGORIES).nullable();
export const modelCallOutcomeSchema = z.enum(MODEL_CALL_OUTCOMES).nullable();
export const failureBreakdownItemSchema = z.object({
  category: z.enum(RUN_FAILURE_CATEGORIES),
  stage: z.enum(RUN_FAILURE_STAGES),
  model_call_outcome: modelCallOutcomeSchema,
  count: z.int().positive(),
});

export type FailureBreakdownItem = z.infer<typeof failureBreakdownItemSchema>;

export interface BlockerDisplay {
  readonly label: string;
  readonly shortLabel: string;
  readonly tone: Tone;
  readonly detail: string;
}

export function blockerDisplay(blocker: InvestigatorBlocker | null): BlockerDisplay {
  switch (blocker) {
    case null:
      return {
        label: 'Server AI ready',
        shortLabel: 'Ready',
        tone: 'go',
        detail: 'Ready queued cases dispatch automatically through the active provider.',
      };
    case 'switched_off':
      return {
        label: 'Blocked: AI off',
        shortLabel: 'AI off',
        tone: 'neutral',
        detail: 'Server model use is switched off in Models & budget.',
      };
    case 'zdr_not_enforced':
      return {
        label: 'Blocked: ZDR not confirmed',
        shortLabel: 'ZDR not confirmed',
        tone: 'warn',
        detail:
          'An administrator has not confirmed zero data retention for the active provider and address in Models & budget.',
      };
    case 'key_missing':
      return {
        label: 'Blocked: Missing key',
        shortLabel: 'Missing key',
        tone: 'warn',
        detail: 'No active provider credential is configured on the server.',
      };
    case 'profile_held':
      return {
        label: 'Blocked: Profile held',
        shortLabel: 'Profile held',
        tone: 'stop',
        detail: 'The investigation profile is held after a cost or serving-model anomaly.',
      };
    case 'budget_exceeded':
      return {
        label: 'Blocked: Budget cap reached',
        shortLabel: 'Budget cap',
        tone: 'stop',
        detail: 'Daily, monthly, or provider spend caps prevent new server calls.',
      };
  }
}

const FAILURE_CATEGORY_LABELS: Record<RunFailureCategory, string> = {
  wire_not_json: 'Wire not JSON',
  wire_schema: 'Wire schema mismatch',
  wire_empty: 'Wire empty reply',
  wire_truncated: 'Wire truncated reply',
  wire_filtered: 'Wire filtered reply',
  citation_out_of_range: 'Citation out of range',
  verdict_unsupported: 'Verdict unsupported',
  prose_redacted_empty: 'Prose redacted empty',
  prose_format_invalid: 'Prose format invalid',
  prose_too_long: 'Prose too long',
  schema_invalid: 'Schema invalid',
  provider_unavailable: 'Provider unavailable',
  provider_rate_limited: 'Provider rate limited',
  provider_budget: 'Provider budget cap',
  provider_timeout: 'Provider timeout',
  provider_refused: 'Provider refused',
  stale_evidence: 'Stale evidence',
  lease_expired: 'Lease timed out',
  interrupted: 'Interrupted',
};

export function failureCategoryLabel(category: RunFailureCategory): string {
  return FAILURE_CATEGORY_LABELS[category];
}

const FAILURE_STAGE_LABELS: Record<RunFailureStage, string> = {
  wire: 'Wire',
  local_validation: 'Local validation',
  provider: 'Provider',
  lifecycle: 'Lifecycle',
};

export function failureStageLabel(stage: RunFailureStage): string {
  return FAILURE_STAGE_LABELS[stage];
}

export function failureStageTone(stage: RunFailureStage): Tone {
  switch (stage) {
    case 'wire':
      return 'warn';
    case 'local_validation':
      return 'stop';
    case 'provider':
      return 'warn';
    case 'lifecycle':
      return 'neutral';
  }
}

const MODEL_CALL_OUTCOME_LABELS: Record<ModelCallOutcome, string> = {
  succeeded: 'call succeeded',
  invalid_output: 'call invalid output',
  provider_error: 'call provider error',
  budget_refused: 'call budget refused',
  anomaly: 'call anomaly',
  in_flight: 'call in flight',
  released: 'call released',
};

export function modelCallOutcomeLabel(outcome: ModelCallOutcome): string {
  return MODEL_CALL_OUTCOME_LABELS[outcome];
}

export function formatLatencyMs(ms: number | null): string | null {
  if (ms === null) return null;
  if (ms < 1_000) return `${ms}ms`;
  return `${(ms / 1_000).toFixed(1)}s`;
}
