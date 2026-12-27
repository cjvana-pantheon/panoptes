// Server-side case investigator cycle. Runs at most one eligible queued open case per tick
// through the active configured LLM provider (OpenRouter, Anthropic, OpenAI, Gemini, Ollama, llama.cpp, or LiteLLM)
// when model use is on, credentials are present, the investigation profile is not held, ZDR
// policy is satisfied, and budget permits. Silent when disabled or unconfigured.
import {
  runServerInvestigationCycle,
  type ServerInvestigationCycleResult,
} from '@panoptes/capabilities';
import type { Sql } from '@panoptes/db';
import { type Environment } from '@panoptes/models';
import { resolveActiveWorkerProvider } from './models-provider.js';

export async function investigatorCycleWith(
  db: Sql,
  now: Date | (() => Date),
  env: Environment,
  signal?: AbortSignal,
  fetcher?: typeof fetch
): Promise<ServerInvestigationCycleResult> {
  const active = await resolveActiveWorkerProvider(db, env, {
    ...(fetcher ? { fetch: fetcher } : {}),
  });
  if (!active.zdrEnforced) {
    return { ran: false, reason: 'zdr_not_enforced' };
  }
  const clock = typeof now === 'function' ? now : () => now;
  return runServerInvestigationCycle({
    db,
    provider: active.provider,
    now: clock,
    ...(signal ? { signal } : {}),
  });
}

// runOperations passes its tick start time, which stays frozen across the provider call.
// Sample the live clock here so reserve/settle timestamps and lease checks see elapsed time.
export const investigatorCycle: (
  db: Sql,
  now?: Date,
  signal?: AbortSignal
) => Promise<void> = async (db, _now, signal) => {
  if (signal?.aborted) return;
  await investigatorCycleWith(db, () => new Date(), process.env, signal);
};
