import { describe, expect, it } from 'vitest';
import { withScannerTestDb, type Sql } from '@panoptes/db';
import {
  redteamAgentExecution as redteamAgent,
  type LoadedModelProvider,
} from '@panoptes/capabilities';
import {
  DEFAULT_MODEL_PROFILES,
  untrustedModelObject,
  type Job,
  type ModelOutcome,
  type ModelPreparation,
  type ModelProfileSettings,
  type ModelProvider,
  type ModelRequest,
} from '@panoptes/core';
import { redteamAgent as redteamAgentDelegate } from './agent.js';
import type { JobContext } from '../loop.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const OLD = new Date('2026-12-05T11:00:00.000Z');
const OUTPUT = {
  assessment: 'needs_evidence',
  summary: 'Synthetic red-team draft',
  note: 'No target request was made by this model.',
  new_surfaces: [],
};

function fakeProvider(
  boundMicros: number | ((profile: ModelProfileSettings) => number),
  onSend: () => void | Promise<void> = () => {},
  onRequest: (request: ModelRequest<unknown>) => void = () => {},
  reportedCostMicros?: number,
  unsent = false
): ModelProvider {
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
      const bound = typeof boundMicros === 'function' ? boundMicros(profile) : boundMicros;
      onRequest(request);
      return {
        ok: true,
        call: {
          profile: request.profile,
          purpose: request.purpose,
          router: profile.router,
          requestedModels: profile.models,
          boundMicros: bound,
          redactions: 0,
          send: async (): Promise<ModelOutcome<T>> => {
            await Promise.resolve();
            await onSend();
            if (unsent)
              return {
                ok: false,
                refusal: { kind: 'disabled', reason: 'switched_off' },
                charge: { sent: false },
              };
            const data = request.output?.schema.parse(OUTPUT) as T;
            return {
              ok: true,
              result: {
                modelUsed: profile.models[0] ?? null,
                tokensIn: 1,
                tokensOut: 1,
                tokensCached: null,
                costMicros: reportedCostMicros ?? bound,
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

function context(db: Sql, signal = new AbortController().signal): JobContext {
  return { db, signal, heartbeat: () => Promise.resolve() };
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
      expect(result).toMatchObject({ state: 'done', billed_micros: '100' });
      expect(sends).toBe(1);
      const [run] = await scanner`
        select state, billed_micros, model_call_id is not null as has_call, review_status
        from redteam_agent_runs where id = ${runId}`;
      expect(run).toMatchObject({
        state: 'done',
        billed_micros: '100',
        has_call: true,
        review_status: 'pending',
      });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('100');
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
      expect(run).toEqual({ state: 'failed', billed_micros: '0' });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('0');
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
      expect(interrupted).toEqual({ state: 'failed', billed_micros: '100' });
      const [call] = await scanner`
        select state, cost_micros from model_calls where purpose = ${`redteam:${stale!.id}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 100 });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      // The interrupted 100 remains charged, and the new 100 is added.
      expect(workflow?.spent_micros).toBe('200');
      await handler(job(workflowId, runId), context(scanner));
      const [after] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(after?.spent_micros).toBe('200');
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
      expect(run).toEqual({ state: 'failed', billed_micros: '0' });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('0');
    }));

  it('retains useful context while redacting credential-bearing fields', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner`
        insert into redteam_scope_rules (workflow_id, pattern, note)
        values (${workflowId}, 'example.test', 'Useful scope note')`;
      await owner`
        insert into redteam_evidence
          (workflow_id, kind, summary, request_meta, response_meta, digest_sha256)
        values
          (${workflowId}, 'manual', 'Evidence summary',
           ${owner.json({ authorization: 'synthetic-secret', id: 'metadata-secret', safe: 'visible metadata' })},
           '{}'::jsonb, ${'a'.repeat(64)})`;
      let serialized = '';
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {},
              (request) => {
                const part = request.messages[1]?.content[0];
                if (typeof part === 'object' && part !== null && 'text' in part)
                  serialized = part.text;
              }
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'done',
      });
      expect(serialized).toContain('Agent workflow');
      expect(serialized).toContain('example.test');
      expect(serialized).toContain('Useful scope note');
      expect(serialized).toContain('visible metadata');
      expect(serialized).not.toContain('synthetic-secret');
      expect(serialized).not.toContain('metadata-secret');
      expect(serialized).not.toBe('[redacted]');
    }));

  it('uses the current workflow budget when reserving', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner, 1000);
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: async () => {
          await owner`update redteam_workflows set budget_micros = 0 where id = ${workflowId}`;
          return loaded(
            fakeProvider(100, () => {
              sends += 1;
            })
          );
        },
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'failed',
        reason: 'workflow_budget_exceeded',
      });
      expect(sends).toBe(0);
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('0');
      expect(await scanner`select id from model_calls`).toEqual([]);
    }));

  it('reserves the bound from the preparation that is actually sent', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner, 100);
      const initialProfiles = {
        investigation: { ...DEFAULT_MODEL_PROFILES.investigation, call_cap_micros: 50 },
      };
      await owner`update model_settings set profiles = ${owner.json(initialProfiles)}`;
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: async () => {
          const changedProfiles = {
            investigation: { ...DEFAULT_MODEL_PROFILES.investigation, call_cap_micros: 200 },
          };
          await owner`update model_settings set profiles = ${owner.json(changedProfiles)}`;
          return loaded(
            fakeProvider(
              (profile) => profile.call_cap_micros,
              () => {
                sends += 1;
              }
            )
          );
        },
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'failed',
        reason: 'workflow_budget_exceeded',
      });
      expect(sends).toBe(0);
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('0');
      expect(await scanner`select id from model_calls`).toEqual([]);
    }));

  it('preserves a reported charge above the old red-team ceiling', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {},
              () => {},
              100_000_001
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'done',
        billed_micros: '100000001',
      });
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'done', billed_micros: '100000001' });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('100000001');
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 100_000_001 });
    }));

  it('refuses stale model policy after preparation waits for the spend lock', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      let prepared!: () => void;
      const preparation = new Promise<void>((resolve) => {
        prepared = resolve;
      });
      let release!: () => void;
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      let locked!: () => void;
      const locking = new Promise<void>((resolve) => {
        locked = resolve;
      });
      let blocker: Promise<unknown> | undefined;
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: async () => {
          blocker = owner.begin(async (tx) => {
            await tx`select pg_advisory_xact_lock(hashtextextended('model_calls.spend',0))`;
            locked();
            await gate;
          });
          await locking;
          return loaded(
            fakeProvider(
              100,
              () => {
                sends += 1;
              },
              prepared
            )
          );
        },
      });
      const result = handler(job(workflowId, runId), context(scanner));
      try {
        await preparation;
        await owner`update model_settings set profiles=${owner.json({
          investigation: { ...DEFAULT_MODEL_PROFILES.investigation, call_cap_micros: 1 },
        })}`;
      } finally {
        release();
      }
      await blocker;
      expect(await result).toMatchObject({ state: 'failed', reason: 'provider_error' });
      expect(sends).toBe(0);
      expect(
        await scanner`select spent_micros from redteam_workflows where id=${workflowId}`
      ).toEqual([{ spent_micros: '0' }]);
      expect(await scanner`select id from model_calls`).toEqual([]);
    }));

  it('settles when prior spend plus a large charge exceeds the old aggregate ceiling', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner`update redteam_workflows set spent_micros = 100 where id = ${workflowId}`;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {},
              () => {},
              2_000_000_000
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'done',
        billed_micros: '2000000000',
      });
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'done', billed_micros: '2000000000' });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('2000000100');
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 2_000_000_000 });
    }));

  it('recovers a large settled charge only once', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner`
        update redteam_agent_runs set state = 'running', started_at = ${OLD}, created_at = ${OLD},
          updated_at = ${OLD}, budget_bound_micros = 100, billed_micros = 100 where id = ${runId}`;
      await owner`update redteam_workflows set spent_micros = 200 where id = ${workflowId}`;
      await owner`
        insert into model_calls
          (profile, purpose, router, requested_models, provider, state, reserved_micros,
           cost_micros, cost_source, actor_kind, reserved_at, finished_at)
        values ('investigation', ${`redteam:${runId}`}, 'pinned', array['ollama/llama3.2'],
          'ollama', 'settled', 100, 2000000000, 'reported', 'system', ${OLD}, ${NOW})`;
      const handler = redteamAgent({ modelEnv: process.env, now: () => NOW });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({ skipped: 1 });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({ skipped: 1 });
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'failed', billed_micros: '2000000000' });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('2000000100');
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 2_000_000_000 });
    }));

  it('reconciles the ledger and spend without publishing after cancellation', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const controller = new AbortController();
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(100, () => {
              sends += 1;
              controller.abort();
            })
          ),
      });
      expect(
        await handler(job(workflowId, runId), context(scanner, controller.signal))
      ).toMatchObject({ state: 'failed', reason: 'cancelled', billed_micros: '100' });
      expect(sends).toBe(1);
      const [run] = await scanner`
        select state, output, review_status, billed_micros
        from redteam_agent_runs where id = ${runId}`;
      expect(run).toMatchObject({
        state: 'failed',
        output: null,
        review_status: 'not_required',
        billed_micros: '100',
      });
      expect(
        await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
      ).toEqual([]);
      const [workflow] =
        await scanner`select spent_micros, stage from redteam_workflows where id = ${workflowId}`;
      expect(workflow).toEqual({ spent_micros: '100', stage: 'intake' });
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 100 });
    }));

  it('does not overwrite claim loss or apply its spend adjustment twice', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              async () => {
                await owner`
                  update redteam_agent_runs set state = 'failed', billed_micros = 25,
                    error = 'recovered', finished_at = ${NOW} where id = ${runId}`;
                await owner`update redteam_workflows set spent_micros = 25 where id = ${workflowId}`;
              },
              () => {},
              25
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'failed',
        reason: 'claim_lost',
      });
      const [run] = await scanner`
        select state, output, billed_micros, error from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({
        state: 'failed',
        output: null,
        billed_micros: '25',
        error: 'recovered',
      });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('25');
      expect(
        await scanner`select id from redteam_evidence where workflow_id = ${workflowId}`
      ).toEqual([]);
      const [call] =
        await scanner`select state, cost_micros from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'settled', cost_micros: 25 });
    }));

  it('refunds the workflow reservation when the prepared call is unsent', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {},
              () => {},
              undefined,
              true
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'failed',
        reason: 'disabled',
      });
      const [workflow] =
        await scanner`select spent_micros from redteam_workflows where id = ${workflowId}`;
      expect(workflow?.spent_micros).toBe('0');
      const [run] =
        await scanner`select state, billed_micros from redteam_agent_runs where id = ${runId}`;
      expect(run).toEqual({ state: 'failed', billed_micros: '0' });
      const [call] =
        await scanner`select state from model_calls where purpose = ${`redteam:${runId}`}`;
      expect(call).toEqual({ state: 'released' });
    }));

  it('retries failed ledger writes before atomically publishing a draft', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner
        .unsafe(
          `
        create sequence public.synthetic_settlement_attempts;
        create function public.synthetic_fail_settlement() returns trigger
        language plpgsql security definer set search_path = pg_catalog as $$
        begin
          if old.state='reserved' and new.state<>'reserved'
            and nextval('public.synthetic_settlement_attempts')<=2 then
            raise exception 'synthetic settlement write failure';
          end if;
          return new;
        end $$;
        create trigger synthetic_fail_settlement before update on public.model_calls
          for each row execute function public.synthetic_fail_settlement();
      `
        )
        .simple();
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {},
              () => {},
              25
            )
          ),
      });
      expect(await handler(job(workflowId, runId), context(scanner))).toMatchObject({
        state: 'done',
        billed_micros: '25',
      });
      expect(await scanner`select state, cost_micros from model_calls`).toEqual([
        { state: 'settled', cost_micros: 25 },
      ]);
      expect(
        await scanner`select state, billed_micros, pending_settlement from redteam_agent_runs where id=${runId}`
      ).toEqual([{ state: 'done', billed_micros: '25', pending_settlement: null }]);
      expect(
        await scanner`select spent_micros from redteam_workflows where id=${workflowId}`
      ).toEqual([{ spent_micros: '25' }]);
    }));

  it('durably retries settlement after repeated database failure without sending again', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      await owner
        .unsafe(
          `
        create function public.synthetic_fail_settlement() returns trigger
        language plpgsql as $$ begin
          if old.state='reserved' and new.state<>'reserved' then
            raise exception 'synthetic persistent settlement failure';
          end if;
          return new;
        end $$;
        create trigger synthetic_fail_settlement before update on public.model_calls
          for each row execute function public.synthetic_fail_settlement();
      `
        )
        .simple();
      let sends = 0;
      const handler = redteamAgent({
        modelEnv: process.env,
        now: () => NOW,
        loadProvider: () =>
          loaded(
            fakeProvider(
              100,
              () => {
                sends += 1;
              },
              () => {},
              25
            )
          ),
      });
      await expect(handler(job(workflowId, runId), context(scanner))).rejects.toThrow();
      const [pending] = await scanner`
        select state, pending_settlement, output from redteam_agent_runs where id=${runId}`;
      expect(pending!.state).toBe('running');
      expect(pending!.output).toBeNull();
      expect(pending!.pending_settlement).toMatchObject({
        state: 'settled',
        usage: { costMicros: 25 },
      });
      expect(JSON.stringify(pending!.pending_settlement)).not.toContain(OUTPUT.summary);
      expect(await scanner`select state, cost_micros from model_calls`).toEqual([
        { state: 'reserved', cost_micros: null },
      ]);
      expect(
        await scanner`select spent_micros from redteam_workflows where id=${workflowId}`
      ).toEqual([{ spent_micros: '100' }]);
      await owner`drop trigger synthetic_fail_settlement on public.model_calls`;
      // Another active run must not steal a pending completion. Recovery uses the stale-run
      // window and then replays billing without making another provider call.
      const retry = redteamAgent({
        modelEnv: process.env,
        now: () => new Date(NOW.getTime() + 6 * 60_000),
      });
      await retry(job(workflowId, runId), context(scanner));
      await retry(job(workflowId, runId), context(scanner));
      expect(sends).toBe(1);
      expect(await scanner`select state, cost_micros from model_calls`).toEqual([
        { state: 'settled', cost_micros: 25 },
      ]);
      expect(
        await scanner`select state, billed_micros, pending_settlement from redteam_agent_runs where id=${runId}`
      ).toEqual([{ state: 'failed', billed_micros: '25', pending_settlement: null }]);
      expect(
        await scanner`select spent_micros from redteam_workflows where id=${workflowId}`
      ).toEqual([{ spent_micros: '25' }]);
    }));

  it('delegates once without a scanner provider key and keeps the run queued', () =>
    withScannerTestDb(async (scanner, owner) => {
      const { workflowId, runId } = await seed(owner);
      const handler = redteamAgentDelegate();
      const handoff = async () =>
        (await handler(job(workflowId, runId), context(scanner))) as {
          id: string;
          kind: string;
          state: string;
          deduplicated: boolean;
        };
      const [first, second] = await Promise.all([handoff(), handoff()]);
      const inserted = first.deduplicated ? second : first;
      const repeated = first.deduplicated ? first : second;
      expect(inserted).toMatchObject({
        kind: 'redteam.agent',
        state: 'queued',
        deduplicated: false,
        delegated: true,
      });
      expect(repeated).toMatchObject({ id: inserted.id, deduplicated: true });
      expect(await scanner`select state from redteam_agent_runs where id = ${runId}`).toEqual([
        { state: 'queued' },
      ]);
      expect(await owner`select kind, dedupe_key from jobs`).toEqual([
        { kind: 'redteam.agent', dedupe_key: `redteam:agent:${workflowId}:${runId}` },
      ]);
      await expect(
        scanner`insert into jobs (kind) values ('baselines.refresh')`
      ).rejects.toMatchObject({ code: '42501' });
      await owner`update redteam_agent_runs set state = 'done' where id = ${runId}`;
      await owner`update jobs set state = 'done' where id = ${inserted.id}`;
      expect(await handoff()).toMatchObject({ id: inserted.id, state: 'done', deduplicated: true });
      expect(await owner`select count(*)::int as count from jobs`).toEqual([{ count: 1 }]);
    }));
});
