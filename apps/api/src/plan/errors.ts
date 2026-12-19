import type { PlanProblem } from '@panoptes/core/chatgpt';
export class PlanError extends Error {
  constructor(readonly kind: PlanProblem) {
    super(kind);
  }
}
export function explain(e: unknown): PlanProblem {
  return e instanceof PlanError ? e.kind : 'network';
}
