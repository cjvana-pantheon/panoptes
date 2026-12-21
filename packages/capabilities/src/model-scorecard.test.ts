import { randomUUID } from 'node:crypto';
import { withRuntimeTestDb } from '@panoptes/db';
import { type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { exposedOverMcp, mcpToolName } from './define.js';
import { invokeMcpTool } from './index.js';
import { invokeWith } from './invoke.js';
import {
  buildScorecardHeadline,
  computeModelScorecardEntry,
  modelScorecardCapabilities,
  modelsScorecard,
  type ModelsScorecardOutput,
} from './model-scorecard.js';
import { NOW, ctxFor, expectCode, tokenActor } from './test-support.js';

async function seedCaseAndItem(
  db: Sql,
  title: string
): Promise<{ caseId: string; itemId: string }> {
  const [c] = await db<{ id: string }[]>`
    insert into cases (title, severity, written_by_kind)
    values (${title}, 'high', 'system')
    returning id`;
  if (!c) throw new Error('failed to seed case');
  const [item] = await db<{ id: string }[]>`
    insert into analysis_items (kind, subject_id, state)
    values ('case', ${c.id}, 'done')
    returning id`;
  if (!item) throw new Error('failed to seed analysis item');
  return { caseId: c.id, itemId: item.id };
}

async function seedModelCall(
  db: Sql,
  opts: {
    provider: 'openrouter' | 'anthropic' | 'openai' | 'gemini' | 'ollama' | 'llamacpp';
    profile?: 'triage' | 'search' | 'unit_rank' | 'investigation' | 'audit_review';
    model: string;
    state?: 'reserved' | 'settled' | 'failed' | 'refused' | 'released';
    reservedMicros: number;
    costMicros?: number | null;
    reservedAt: Date;
    latencyMs?: number | null;
  }
): Promise<string> {
  const state = opts.state ?? 'settled';
  const finishedAt =
    state === 'reserved' ? null : new Date(opts.reservedAt.getTime() + (opts.latencyMs ?? 1_000));
  const costMicros = state === 'settled' ? (opts.costMicros ?? opts.reservedMicros) : null;
  const costSource = state === 'settled' ? 'reported' : null;
  const [row] = await db<{ id: string }[]>`
    insert into model_calls (
      provider, profile, purpose, router, requested_models, model_used, state,
      reserved_micros, cost_micros, cost_source, actor_kind, reserved_at, finished_at
    )
    values (
      ${opts.provider},
      ${opts.profile ?? 'investigation'},
      'case:seed',
      'pinned',
      ${[opts.model]}::text[],
      ${opts.model},
      ${state},
      ${opts.reservedMicros},
      ${costMicros},
      ${costSource},
      'system',
      ${opts.reservedAt},
      ${finishedAt}
    )
    returning id`;
  if (!row) throw new Error('failed to seed model_call');
  return row.id;
}

async function seedInvestigatorRun(
  db: Sql,
  opts: {
    callId: string;
    outcome: 'accepted' | 'dismissed' | 'failed' | 'stale' | 'draft';
    failure?: 'invalid' | 'timeout' | null;
    failureCategory?: string | null;
    startedAt: Date;
  }
): Promise<void> {
  const { caseId, itemId } = await seedCaseAndItem(
    db,
    `Synthetic case ${randomUUID().slice(0, 8)}`
  );
  const finishedAt = new Date(opts.startedAt.getTime() + 500);
  await db`
    insert into investigator_runs (
      item_id, case_id, runner_kind, runner_id, model_call_id, evidence_hash,
      started_at, finished_at, outcome, failure, failure_category
    )
    values (
      ${itemId},
      ${caseId},
      'model_provider',
      null,
      ${opts.callId},
      ${'a'.repeat(64)},
      ${opts.startedAt},
      ${finishedAt},
      ${opts.outcome},
      ${opts.failure ?? null},
      ${opts.failureCategory ?? null}
    )`;
}

async function seedDeepAuditUnit(
  db: Sql,
  callId: string
): Promise<{ runId: string; unitId: string }> {
  const [run] = await db<{ id: string }[]>`
    insert into deep_audit_runs (
      repo, branch, mode, budget_micros, state, skill_commit, skill_version
    )
    values (
      'demo/api-service',
      'main',
      'unit',
      1000000,
      'done',
      ${'a'.repeat(40)},
      ${'b'.repeat(12)}
    )
    returning id`;
  if (!run) throw new Error('failed to seed deep_audit_run');
  const unitId = 'u001';
  await db`
    insert into deep_audit_units (run_id, unit_id, blob_hash, status, model_call_id)
    values (${run.id}, ${unitId}, ${'c'.repeat(64)}, 'reviewed', ${callId})`;
  return { runId: run.id, unitId };
}

describe('models.scorecard capability metadata and pure calculations', () => {
  it('registers as read-only MCP-enabled models.scorecard with clean ASCII description', () => {
    expect(modelsScorecard.name).toBe('models.scorecard');
    expect(modelsScorecard.scope).toBe('read');
    expect(modelsScorecard.write).toBe(false);
    expect(exposedOverMcp(modelsScorecard)).toBe(true);
    expect(mcpToolName(modelsScorecard)).toBe('models_scorecard');
    expect(modelsScorecard.description).not.toMatch(/127\.0\.0\.1|localhost|@/);
  });

  it('computes null rates cleanly under minimum thresholds and flags noisy models accurately', () => {
    const quiet = computeModelScorecardEntry({
      provider: 'ollama',
      model: 'ollama/qwen3',
      total_calls: 3,
      total_spent_micros: 0,
      avg_latency_ms: 650,
      investigator_runs: 3,
      drafts_accepted: 0,
      drafts_dismissed: 0,
      drafts_invalid: 1,
      drafts_stale: 2,
      deep_audit_confirmed: 0,
      deep_audit_refuted: 0,
      deep_audit_primitive: 0,
    });
    expect(quiet.acceptance_rate_pct).toBeNull();
    expect(quiet.confirmation_rate_pct).toBeNull();
    expect(quiet.cost_per_accepted_draft_micros).toBeNull();
    expect(quiet.noisy_warning).toBe(false);
    expect(quiet.warning_reason).toBeNull();

    const lowAccOnly = computeModelScorecardEntry({
      provider: 'openai',
      model: 'openai/gpt-test',
      total_calls: 5,
      total_spent_micros: 50_000,
      avg_latency_ms: 1200,
      investigator_runs: 5,
      drafts_accepted: 2,
      drafts_dismissed: 3,
      drafts_invalid: 0,
      drafts_stale: 0,
      deep_audit_confirmed: 1,
      deep_audit_refuted: 3,
      deep_audit_primitive: 0,
    });
    expect(lowAccOnly.acceptance_rate_pct).toBe(40);
    expect(lowAccOnly.confirmation_rate_pct).toBe(25);
    expect(lowAccOnly.cost_per_accepted_draft_micros).toBe(25_000);
    expect(lowAccOnly.noisy_warning).toBe(true);
    expect(lowAccOnly.warning_reason).toContain('Low reviewer acceptance');

    expect(buildScorecardHeadline(30, 0, [])).toBe('No model calls recorded in the last 30 days.');
  });
});

describe('models.scorecard against real PostgreSQL 17', () => {
  it('aggregates investigator_runs, deep_audit_findings, and model_calls with $0 local cost and noisy warnings', () =>
    withRuntimeTestDb(async (db) => {
      const readToken = tokenActor(randomUUID(), ['read']);
      const writeOnlyToken = tokenActor(randomUUID(), ['investigate']);

      // Scope check: token without read scope is refused.
      await expectCode(
        invokeWith(modelScorecardCapabilities, ctxFor(db, writeOnlyToken), 'models.scorecard', {}),
        'forbidden'
      );

      // Empty ledger returns zero spend and empty models array.
      const empty = (await invokeWith(
        modelScorecardCapabilities,
        ctxFor(db, readToken),
        'models.scorecard',
        {}
      )) as ModelsScorecardOutput;
      expect(empty.window_days).toBe(30);
      expect(empty.total_spent_micros).toBe(0);
      expect(empty.models).toEqual([]);
      expect(empty.headline).toContain('No model calls recorded');

      const recent = (daysAgo: number) => new Date(NOW.getTime() - daysAgo * 86_400_000);

      // 1. Local llama.cpp ($0.00): 4 accepted investigator drafts + 1 deep-audit call emitting
      // 4 findings (2 confirmed, 1 primitive, 1 refuted) to verify zero fan-out inflation!
      for (let i = 0; i < 4; i += 1) {
        const callId = await seedModelCall(db, {
          provider: 'llamacpp',
          model: 'qwen3-32b-q4',
          reservedMicros: 0,
          costMicros: 0,
          reservedAt: recent(2),
          latencyMs: 800,
        });
        await seedInvestigatorRun(db, { callId, outcome: 'accepted', startedAt: recent(2) });
      }
      const auditCallId = await seedModelCall(db, {
        provider: 'llamacpp',
        profile: 'audit_review',
        model: 'qwen3-32b-q4',
        reservedMicros: 0,
        costMicros: 0,
        reservedAt: recent(1),
        latencyMs: 1_200,
      });
      const { runId, unitId } = await seedDeepAuditUnit(db, auditCallId);
      for (const verdict of ['confirmed', 'confirmed', 'primitive', 'refuted'] as const) {
        await db`
          insert into deep_audit_findings (
            run_id, unit_id, verdict, severity, confidence, title, file_path, model_call_id
          )
          values (
            ${runId}, ${unitId}, ${verdict}, 'high', 'high',
            ${`Synthetic ${verdict} lead`}, 'src/handler.ts', ${auditCallId}
          )`;
      }

      // 2. OpenRouter accurate paid model: 3 accepted, 1 dismissed, 1 stale ($0.06 total -> $0.02/accepted)
      const orOutcomes = ['accepted', 'accepted', 'accepted', 'dismissed', 'stale'] as const;
      for (const outcome of orOutcomes) {
        const callId = await seedModelCall(db, {
          provider: 'openrouter',
          model: 'anthropic/claude-sonnet-4',
          reservedMicros: 20_000,
          costMicros: 12_000,
          reservedAt: recent(3),
          latencyMs: 1_500,
        });
        await seedInvestigatorRun(db, { callId, outcome, startedAt: recent(3) });
      }

      // 3. Noisy OpenAI model: 2 accepted, 3 dismissed (40% acceptance < 50% across 5 reviewed)
      // plus 3 invalid runs (37.5% invalid >= 30% across 8 runs).
      for (const outcome of [
        'accepted',
        'accepted',
        'dismissed',
        'dismissed',
        'dismissed',
      ] as const) {
        const callId = await seedModelCall(db, {
          provider: 'openai',
          model: 'openai/gpt-mini-noisy',
          reservedMicros: 10_000,
          costMicros: 10_000,
          reservedAt: recent(4),
          latencyMs: 2_000,
        });
        await seedInvestigatorRun(db, { callId, outcome, startedAt: recent(4) });
      }
      for (let i = 0; i < 3; i += 1) {
        const callId = await seedModelCall(db, {
          provider: 'openai',
          model: 'openai/gpt-mini-noisy',
          reservedMicros: 10_000,
          costMicros: 10_000,
          reservedAt: recent(4),
          latencyMs: 2_000,
        });
        await seedInvestigatorRun(db, {
          callId,
          outcome: 'failed',
          failure: 'invalid',
          failureCategory: 'wire_schema',
          startedAt: recent(4),
        });
      }

      // 4. Unreviewed Anthropic model (0 reviewed drafts -> acceptance_rate_pct must be null).
      await seedModelCall(db, {
        provider: 'anthropic',
        profile: 'search',
        model: 'anthropic/claude-haiku-unreviewed',
        reservedMicros: 5_000,
        costMicros: 3_000,
        reservedAt: recent(5),
        latencyMs: 500,
      });

      // 5. Out-of-window Gemini call from 45 days ago (excluded at 30d, included at 60d).
      await seedModelCall(db, {
        provider: 'gemini',
        profile: 'triage',
        model: 'gemini-2.5-flash',
        reservedMicros: 9_000,
        costMicros: 4_000,
        reservedAt: recent(45),
        latencyMs: 700,
      });

      // Verify via MCP tool dispatch (`models_scorecard`) with default 30-day window!
      const result = (await invokeMcpTool(
        ctxFor(db, readToken),
        'models_scorecard',
        {}
      )) as ModelsScorecardOutput;
      expect(result.window_days).toBe(30);
      // Spend = llamacpp(0) + openrouter(5*12_000=60_000) + openai(8*10_000=80_000) + anthropic(3_000) = 143_000
      expect(result.total_spent_micros).toBe(143_000);
      expect(result.models).toHaveLength(4);
      expect(result.headline).toContain('4 models tracked over 30 days');
      expect(result.headline).toContain('1 noisy model flagged');

      const byKey = new Map(result.models.map((m) => [`${m.provider}:${m.model}`, m]));

      const llama = byKey.get('llamacpp:qwen3-32b-q4');
      expect(llama).toBeDefined();
      expect(llama?.total_calls).toBe(5); // Zero fan-out inflation from 4 deep_audit_findings!
      expect(llama?.total_spent_micros).toBe(0);
      expect(llama?.avg_latency_ms).toBe(880); // (4*800 + 1200) / 5
      expect(llama?.drafts_accepted).toBe(4);
      expect(llama?.drafts_dismissed).toBe(0);
      expect(llama?.acceptance_rate_pct).toBe(100);
      expect(llama?.deep_audit_confirmed).toBe(2);
      expect(llama?.deep_audit_primitive).toBe(1);
      expect(llama?.deep_audit_refuted).toBe(1);
      expect(llama?.confirmation_rate_pct).toBe(75);
      expect(llama?.cost_per_accepted_draft_micros).toBe(0); // Clean 0 for $0 local!
      expect(llama?.noisy_warning).toBe(false);
      expect(llama?.warning_reason).toBeNull();

      const openrouter = byKey.get('openrouter:anthropic/claude-sonnet-4');
      expect(openrouter).toBeDefined();
      expect(openrouter?.total_calls).toBe(5);
      expect(openrouter?.total_spent_micros).toBe(60_000);
      expect(openrouter?.drafts_accepted).toBe(3);
      expect(openrouter?.drafts_dismissed).toBe(1);
      expect(openrouter?.drafts_stale).toBe(1);
      expect(openrouter?.acceptance_rate_pct).toBe(75);
      expect(openrouter?.cost_per_accepted_draft_micros).toBe(20_000);
      expect(openrouter?.noisy_warning).toBe(false);

      const noisy = byKey.get('openai:openai/gpt-mini-noisy');
      expect(noisy).toBeDefined();
      expect(noisy?.total_calls).toBe(8);
      expect(noisy?.drafts_accepted).toBe(2);
      expect(noisy?.drafts_dismissed).toBe(3);
      expect(noisy?.drafts_invalid).toBe(3);
      expect(noisy?.acceptance_rate_pct).toBe(40);
      expect(noisy?.invalid_rate_pct).toBe(37.5);
      expect(noisy?.cost_per_accepted_draft_micros).toBe(40_000);
      expect(noisy?.noisy_warning).toBe(true);
      expect(noisy?.warning_reason).toContain(
        'Low reviewer acceptance (40% across 5 reviewed drafts)'
      );
      expect(noisy?.warning_reason).toContain('High invalid draft rate (37.5% across 8 runs)');

      const unreviewed = byKey.get('anthropic:anthropic/claude-haiku-unreviewed');
      expect(unreviewed).toBeDefined();
      expect(unreviewed?.acceptance_rate_pct).toBeNull();
      expect(unreviewed?.cost_per_accepted_draft_micros).toBeNull();
      expect(unreviewed?.noisy_warning).toBe(false);

      // Expanding window to 60 days includes the 45-day-old Gemini call.
      const wide = (await invokeWith(
        modelScorecardCapabilities,
        ctxFor(db, readToken),
        'models.scorecard',
        { days: 60 }
      )) as ModelsScorecardOutput;
      expect(wide.window_days).toBe(60);
      expect(wide.models).toHaveLength(5);
      expect(wide.total_spent_micros).toBe(147_000);
      expect(wide.models.some((m) => m.provider === 'gemini')).toBe(true);
    }));
});
