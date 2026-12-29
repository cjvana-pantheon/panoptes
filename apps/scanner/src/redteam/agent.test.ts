import { describe, expect, it } from 'vitest';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import type { LoadedModelProvider } from '@panoptes/capabilities';
import {
  untrustedModelObject,
  type Job,
  type ModelOutcome,
  type ModelPreparation,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelRequest,
} from '@panoptes/core';
import { redteamAgent } from './agent.js';
import type { JobContext } from '../loop.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const OLD = new Date('2026-12-05T11:00:00.000Z');
const OUTPUT = {
  assessment: 'needs_evidence',
  summary: 'Synthetic red-team draft',
  note: 'No target request was made by this model.',
  new_surfaces: [],
};

function fakeProvider(boundMicros: number, onSend: () => void = () => {}): ModelProvider {
  return {
    name: 'ollama',
    keyPresent: () => Promise.resolve(true),
    keyStatus: () =>
      Promise.resolve({
        ok: true,
        limitMicros: null,
        limitReset: null,
        usageMonthMicros: null,
        usageDayMicros: null,
      }),
    prepare<T>(request: ModelRequest<T>, profile: ModelProfileSettings): ModelPreparation<T> {
      return {
        ok: true,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: profile.models,
          boundMicros,
          redactions: 0,
          send: async (): Promise<ModelOutcome<T>> => {
            await Promise.resolve();
            onSend();
            const data = request.output?.schema.parse(OUTPUT) as T;
            return {
              ok: true,
              result: {
                modelUsed: profile.models[0] ?? null,
                tokensIn: 1,
                tokensOut: 1,
                tokensCached: null,
                costMicros: boundMicros,
                providerRequestId: null,
                output: { kind: 'object', value: untrustedModelObject(data) },
                finishReason: 'stop',
              },
            };
          },
        },
      };
    },
  };
}

async function seed(owner: Sql, budgetMicros = 1000) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic agent workflow', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, write_acknowledged, execution_mode, budget_micros)
    values (${engagement!.id}, 'Agent workflow', 'internal', 'local', true, 'agents', ${budgetMicros})
    returning id`;
  await owner`update model_settings set enabled = true, active_provider = 'ollama'`;
  const [run] = await owner<{ id: string }[]>`
    insert into redteam_agent_runs (workflow_id, role, state, requested_profile, review_status)
    values (${workflow!.id}, 'recon', 'queued', 'investigation', 'not_required') returning id`;
  return { workflowId: workflow!.id, runId: run!.id };
}

function context(db: Sql): JobContext {
  return { db, signal: new AbortController().signal, heartbeat: () => Promise.resolve() };
}

function job(workflowId: string, runId: string): Job {
  return {
    payload: { text: JSON.stringify({ workflow_id: workflowId, agent_run_id: runId }) },
  } as unknown as Job;
}

async function loaded(provider: ModelProvider): Promise<LoadedModelProvider> {
  await Promise.resolve();
  return {
    name: 'ollama',
    provider,
    zdrEnforced: true,
    endpointUrl: null,
    defaultModel: null,
    saved: { fingerprint: null, endpointUrl: null, boundEndpointUrl: null },
  };
}

describe('red-team model agents', () => {
  it('records a schema-valid draft and reconciles its exact workflow and model-ledger bounds', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(100, () => {
              sends += 1;
            })
          ),
      });
      const result = await handler(job(workflowId, runId), context(scanner));
      expect(result).toMatchObject({ state: 'done', billed_micros: 100 });
      expect(sends).toBe(1);
      const [run] = await scanner`
        select state, billed_micros, model_call_id is not null as has_call, review_status
        from redteam_agent_runs where id = ${runId}`;
      expect(run).toMatchObject({
        state: 'done',
        billed_micros: 100,
        has_call: true,
        review_status: 'pending',
      });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe(100);
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 100 });
      const evidence =
        await scanner`select kind, summary from redteam_evidence where workflow_id = ${workflowId}`;
      expect(evidence).toEqual([{ kind: 'agent', summary: OUTPUT.summary }]);
    }));

  it('refuses a call that exceeds the workflow budget without sending or charging it', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner, 50);
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(100, () => {
              sends += 1;
            })
          ),
      });
      const result = await handler(job(workflowId, runId), context(scanner));
      expect(result).toMatchObject({ state: 'failed', reason: 'workflow_budget_exceeded' });
      expect(sends).toBe(0);
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'failed', billed_micros: 0 });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe(0);
      expect(await scanner`select id from model_calls`).toEqual([]);
    }));

  it('recovers an interrupted run once and settles a possibly-sent call at its bound', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const [stale] = await owner<{ id: string }[]>`
        insert into redteam_agent_runs
          (workflow_id, role, state, requested_profile, review_status, budget_bound_micros, billed_micros,
           started_at, created_at, updated_at)
        values (${workflowId}, 'hunt', 'running', 'investigation', 'not_required', 100, 100, ${OLD}, ${OLD}, ${OLD})
        returning id`;
      await owner`update redteam_workflows set spent_micros = 100 where id = ${workflowId}`;
      await owner`
        insert into model_calls
          (profile, purpose, router, requested_models, provider, state, reserved_micros, actor_kind, reserved_at)
        values ('investigation', ${`redteam:${stale!.id}`}, 'pinned', array['ollama/llama3.2'],
          'ollama', 'reserved', 100, 'system', ${OLD})`;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () => loaded(fakeProvider(100)),
      });
      await handler(job(workflowId, runId), context(scanner));
      const [interrupted] = await scanner`
        select state, billed_micros from redteam_agent_runs where id = ${stale!.id}`;
      expect(interrupted).toEqual({ state: 'failed', billed_micros: 100 });
      const [call] = await scanner`
        select state, cost_micros from model_calls where purpose = ${`redteam:${stale!.id}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 100 });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      // The interrupted 100 remains charged, and the new 100 is added.
      expect(workflow?.spent_micros).toBe(200);
      await handler(job(workflowId, runId), context(scanner));
      const [after] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(after?.spent_micros).toBe(200);
    }));

  it('recovers a stale current run when no model reservation was written', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner`
        update redteam_agent_runs set state = 'running', started_at = ${OLD},
          budget_bound_micros = 75, billed_micros = 75, created_at = ${OLD}, updated_at = ${OLD}
        where id = ${runId}`;
      await owner`update redteam_workflows set spent_micros = 75 where id = ${workflowId}`;
      const handler = redteamAgent({ modelEnv: process.env, now: () => NOW });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        skipped: 1,
        reason: 'interrupted_or_active_run',
      });
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'failed', billed_micros: 0 });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe(0);
    }));
});
