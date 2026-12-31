import type { RedteamAgentConfig as ExecutionConfig } from '@panoptes/capabilities';
import { z } from 'zod';
import type { JobHandler } from '../loop.js';
import { readPayload } from '../payload.js';

const payloadSchema = z.strictObject({ workflow_id: z.guid(), agent_run_id: z.guid() });
const handoffSchema = z.object({
  id: z.guid(),
  kind: z.literal('redteam.agent'),
  state: z.enum(['queued', 'claimed', 'done', 'failed']),
  deduplicated: z.boolean(),
});

export type RedteamAgentConfig = Partial<ExecutionConfig>;

export function redteamAgent(config?: RedteamAgentConfig): JobHandler;
export function redteamAgent(): JobHandler {
  return async (job, ctx) => {
    const input = readPayload(job.payload.text, payloadSchema);
    const [receipt] = await ctx.db<
      {
        id: string;
        kind: string;
        state: string;
        deduplicated: boolean;
      }[]
    >`
      select job_id as id, job_kind as kind, job_state as state, deduplicated
      from public.handoff_redteam_agent(${input.workflow_id}, ${input.agent_run_id})`;
    if (!receipt) throw new Error('The red-team agent handoff did not return a receipt.');
    // The scan job is only a delegation receipt. The worker claims the run and owns model output;
    // the run row remains the durable source of truth for the draft and its failure state.
    return { ...handoffSchema.parse(receipt), delegated: true };
  };
}
