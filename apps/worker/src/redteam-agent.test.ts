import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import type { ModelPreparation, ModelProfileSettings, ModelRequest } from '@panoptes/core';
import { startOpenRouterDouble } from '@panoptes/models/testing';
import { expect, it } from 'vitest';
import { activityHandler } from './behaviour.js';
import { runNext } from './loop.js';
import { resolveWorkerProvider } from './models-provider.js';

const NOW = new Date('2026-12-05T12:00:00.000Z');
const FAKE_KEY = ['sk', 'or', 'v1', 'fedcba9876543210'.repeat(4)].join('-');
const OUTPUT = {
  assessment: 'needs_evidence',
  summary: 'Synthetic worker draft',
  note: 'No target request was made by this model.',
  new_surfaces: [],
};

async function seed(owner: Sql) {
  const [engagement] = await owner<{ id: string }[]>`
    insert into pentest_engagements (title, vendor_or_team, methodology, scope_summary)
    values ('Synthetic worker workflow', 'Example', 'gray_box', 'example.test') returning id`;
  const [workflow] = await owner<{ id: string }[]>`
    insert into redteam_workflows
      (engagement_id, name, mode, environment, write_acknowledged, execution_mode, budget_micros)
    values
      (${engagement!.id}, 'Worker workflow', 'internal', 'local', true, 'agents', 100000000)
    returning id`;
  await owner`update model_settings set enabled = true, active_provider = 'openrouter'`;
  const [run] = await owner<{ id: string }[]>`
    insert into redteam_agent_runs (workflow_id, role, state, requested_profile, review_status)
    values (${workflow!.id}, 'recon', 'queued', 'investigation', 'not_required') returning id`;
  return {
    payload: { workflow_id: workflow!.id, agent_run_id: run!.id },
    runId: run!.id,
  };
}

function context(db: Sql) {
  return {
    db,
    now: () => NOW,
    signal: new AbortController().signal,
    heartbeat: () => Promise.resolve(),
    finishInTransaction: () => Promise.resolve(NOW),
  };
}

it('runs a queued agent with the worker file key and keeps raw output out of the queue result', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'worker-redteam-'));
  const double = await startOpenRouterDouble();
  try {
    const keyFile = join(directory, 'openrouter.key');
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    double.enqueue({ kind: 'success', content: JSON.stringify(OUTPUT) });
    await withRuntimeTestDb(async (db, owner) => {
      const { payload, runId } = await seed(owner);
      await owner`
        select job_id from public.handoff_redteam_agent(
          ${payload.workflow_id}, ${payload.agent_run_id}
        )`;
      const handler = activityHandler({
        modelEnv: {
          PANOPTES_OPENROUTER_KEY_FILE: keyFile,
          PANOPTES_OPENROUTER_BASE_URL: double.url,
        },
        now: () => NOW,
      });
      expect(
        await runNext({
          db,
          signal: new AbortController().signal,
          now: () => new Date(),
          handler,
        })
      ).toBe(true);
      const [run] = await owner`
        select state, review_status, output is not null as has_output
        from redteam_agent_runs where id = ${runId}`;
      expect(run).toMatchObject({ state: 'done', review_status: 'pending', has_output: true });
      const [activity] = await owner`select state, result from jobs where kind = 'redteam.agent'`;
      expect(activity).toEqual({ state: 'done', result: {} });
      expect(JSON.stringify(activity!.result)).not.toContain(OUTPUT.summary);
      expect(
        await owner`select provider, state from model_calls where purpose = ${`redteam:${runId}`}`
      ).toEqual([{ provider: 'openrouter', state: 'settled' }]);
      const posts = () => double.calls.filter((call) => call.method === 'POST');
      expect(posts()).toHaveLength(1);
      expect(posts()[0]?.authorized).toBe(true);
      await handler({ kind: 'redteam.agent', payload }, context(db));
      expect(posts()).toHaveLength(1);
    });
  } finally {
    await double.close();
    await rm(directory, { recursive: true, force: true });
  }
});

it('keeps an active retry pending and recovers a stale run', () =>
  withRuntimeTestDb(async (db, owner) => {
    const { payload, runId } = await seed(owner);
    await owner`
      select job_id from public.handoff_redteam_agent(
        ${payload.workflow_id}, ${payload.agent_run_id}
      )`;
    const started = new Date();
    await owner`
      update redteam_agent_runs set state = 'running', started_at = ${started}, updated_at = ${started}
      where id = ${runId}`;
    const handler = activityHandler({ modelEnv: {}, now: () => new Date() });
    const worker = {
      db,
      signal: new AbortController().signal,
      now: () => new Date(),
      handler,
    };
    expect(await runNext(worker)).toBe(true);
    expect(
      await owner`select state, attempts from jobs where kind = 'redteam.agent'`
    ).toMatchObject([{ state: 'queued', attempts: 1 }]);
    expect(await owner`select state from redteam_agent_runs where id = ${runId}`).toMatchObject([
      { state: 'running' },
    ]);

    const stale = new Date(Date.now() - 10 * 60_000);
    await owner`
      update redteam_agent_runs set started_at = ${stale}, updated_at = ${stale} where id = ${runId}`;
    await owner`update jobs set run_after = ${new Date(Date.now() - 1000)} where kind = 'redteam.agent'`;
    expect(await runNext(worker)).toBe(true);
    expect(await owner`select state from redteam_agent_runs where id = ${runId}`).toMatchObject([
      { state: 'failed' },
    ]);
    expect(await owner`select state from jobs where kind = 'redteam.agent'`).toMatchObject([
      { state: 'done' },
    ]);
  }));

it('records key_missing without contacting the provider when the worker has no key', async () => {
  const double = await startOpenRouterDouble();
  try {
    await withRuntimeTestDb(async (db, owner) => {
      const { payload, runId } = await seed(owner);
      const handler = activityHandler({
        modelEnv: { PANOPTES_OPENROUTER_BASE_URL: double.url },
        now: () => NOW,
      });
      await handler({ kind: 'redteam.agent', payload }, context(db));
      const [run] = await owner`select state, error from redteam_agent_runs where id = ${runId}`;
      expect(run!.state).toBe('failed');
      expect(run!.error).toContain('model provider key is missing');
      expect(double.calls).toEqual([]);
    });
  } finally {
    await double.close();
  }
});

it('rolls back draft publication when the worker lease was stolen before its next heartbeat', async () => {
  const directory = await mkdtemp(join(tmpdir(), 'worker-redteam-lease-'));
  const double = await startOpenRouterDouble();
  try {
    const keyFile = join(directory, 'openrouter.key');
    await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
    double.enqueue({ kind: 'success', content: JSON.stringify(OUTPUT) });
    await withRuntimeTestDb(async (db, owner) => {
      const { payload, runId } = await seed(owner);
      await owner`select job_id from public.handoff_redteam_agent(${payload.workflow_id},${runId})`;
      const handler = activityHandler({
        modelEnv: {
          PANOPTES_OPENROUTER_KEY_FILE: keyFile,
          PANOPTES_OPENROUTER_BASE_URL: double.url,
        },
        now: () => NOW,
        loadProvider: async (target, name, env) => {
          const loaded = await resolveWorkerProvider(target, name, env);
          return {
            ...loaded,
            provider: {
              ...loaded.provider,
              prepare<T>(
                request: ModelRequest<T>,
                profile: ModelProfileSettings
              ): ModelPreparation<T> {
                const prepared = loaded.provider.prepare(request, profile);
                if (!prepared.ok) return prepared;
                return {
                  ok: true,
                  call: {
                    ...prepared.call,
                    send: async (signal) => {
                      await owner`update jobs set claimed_by='synthetic-new-owner' where kind='redteam.agent'`;
                      return prepared.call.send(signal);
                    },
                  },
                };
              },
            },
          };
        },
      });
      expect(
        await runNext({ db, signal: new AbortController().signal, now: () => new Date(), handler })
      ).toBe(true);
      expect(
        await owner`select state,output,review_status,pending_settlement from redteam_agent_runs where id=${runId}`
      ).toEqual([
        { state: 'failed', output: null, review_status: 'not_required', pending_settlement: null },
      ]);
      expect(
        await owner`select state,result,claimed_by from jobs where kind='redteam.agent'`
      ).toEqual([{ state: 'claimed', result: null, claimed_by: 'synthetic-new-owner' }]);
      expect(
        await owner`select id from redteam_evidence where workflow_id=${payload.workflow_id}`
      ).toEqual([]);
      const [ledger] =
        await owner`select state,cost_micros from model_calls where purpose=${`redteam:${runId}`}`;
      expect(ledger!.state).toBe('settled');
      expect(
        await owner`select spent_micros from redteam_workflows where id=${payload.workflow_id}`
      ).toEqual([{ spent_micros: String(ledger!.cost_micros) }]);
    });
  } finally {
    await double.close();
    await rm(directory, { recursive: true, force: true });
  }
});
