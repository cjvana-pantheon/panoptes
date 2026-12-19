import type { CaseEvidence } from '@panoptes/core';
import { PlanError } from './errors.js';
import type { PlanTransport } from './wire.js';

type Request = { home: string; model: string; evidence: CaseEvidence };

// A failed turn can omit the reason. Only the structured status from the
// same managed profile can establish a current hold. Never parse diagnostics,
// resubmit the evidence, or count a status lookup as a draft.
export async function managedDraft(
  provider: PlanTransport,
  { home, model, evidence }: Request,
  signal: AbortSignal,
  currentReserve: () => Promise<number | null>
) {
  async function activeReserve(onReadFailure?: 'remote' | 'model') {
    if (signal.aborted) throw new PlanError('changed');
    let reserve;
    try {
      reserve = await currentReserve();
    } catch (error) {
      if (signal.aborted) throw new PlanError('changed');
      // Never turn an unresolved draft into an automatically retryable
      // network error because the local settings could not be read.
      if (onReadFailure) throw new PlanError(onReadFailure);
      throw error;
    }
    if (signal.aborted || reserve === null) throw new PlanError('changed');
    return reserve;
  }

  await activeReserve();
  try {
    return await provider.draft(home, model, evidence, signal);
  } catch (error) {
    if (!(error instanceof PlanError) || (error.kind !== 'remote' && error.kind !== 'unavailable'))
      throw error;
  }

  const reserve = await activeReserve('remote');
  let issue: 'remote' | 'model' | 'limit' = 'remote';
  try {
    const status = await provider.inspect(home, signal, model);
    if (!status.models.some((entry) => entry.slug === model)) issue = 'model';
    else if (status.remaining !== null && status.remaining <= reserve) issue = 'limit';
  } catch (error) {
    // An empty eligible catalog is itself a confirmed hold. A failed read
    // without a known hold leaves the cause unknown until a manual retry.
    if (error instanceof PlanError && (error.kind === 'model' || error.kind === 'limit'))
      issue = error.kind;
  }

  if ((await activeReserve(issue === 'model' ? 'model' : 'remote')) !== reserve)
    throw new PlanError('changed');
  throw new PlanError(issue);
}
