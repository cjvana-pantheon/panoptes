import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import {
  INVESTIGATOR_LEASE_SECONDS,
  invoke,
  reapModelCalls,
  reserveModelCall,
  scopesForRole,
  searchAsk,
  searchGet,
  settleModelCall,
} from '@panoptes/capabilities';
import { DEFAULT_MODEL_PROFILES, MODEL_RESERVATION_TTL_MS } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { startOpenRouterDouble, type OpenRouterDouble } from '@panoptes/models/testing';
import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { investigatorCycle, investigatorCycleWith } from './investigator.js';
import { operations } from './operations.js';
import { searchStepWith } from './search.js';

const NOW = new Date('2026-12-10T12:00:00.000Z');
const later = (ms: number) => new Date(NOW.getTime() + ms);
// Assembled from parts. Documented shape, belongs to no account.
const FAKE_KEY = ['sk', 'or', 'v1', '0123456789abcdef'.repeat(4)].join('-');

let folder: string;
let keyFile: string;
let double: OpenRouterDouble;

beforeEach(async () => {
  folder = await mkdtemp(join(tmpdir(), 'worker-inv-search-'));
  keyFile = join(folder, 'openrouter.key');
  double = await startOpenRouterDouble();
});

afterEach(async () => {
  await double.close();
  await rm(folder, { recursive: true, force: true });
});

const env = () => ({
  PANOPTES_OPENROUTER_KEY_FILE: keyFile,
  PANOPTES_OPENROUTER_BASE_URL: double.url,
});

async function seedCaseAndFinding(db: Sql) {
  const [account] = await db<{ id: string }[]>`
    insert into accounts (email,display_name,role)
    values ('analyst@example.test','Analyst','member') returning id`;
  const [repo] = await db<{ id: string }[]>`
    insert into assets (kind,key,name,first_seen_at,last_seen_at,attrs)
    values ('repo','repo:acme/hub','acme hub',${NOW},${NOW},'{}') returning id`;
  const [finding] = await db<{ id: string }[]>`
    insert into findings (asset_id,fingerprint,source,rule_id,title,severity,status,
      first_seen_at,last_seen_at,seen_on)
    values (${repo!.id},'fp-worker-1','scanner','xss-risk','DOM XSS in preview',
      'critical','open',${NOW},${NOW},'{}') returning id`;
  const [det] = await db<{ id: string }[]>`
    insert into detections (key,title,severity,enabled,definition,created_by,kind)
    values ('export_spike','Export spike','high',true,'{}','system','code') returning id`;
  const [event] = await db<{ id: string }[]>`
    insert into events (at,source,actor_kind,actor_id,action,outcome,ingest_key,attrs)
    values (${NOW},'app','user','user-42','export','success','worker-evt-1','{}')
    returning id::text as id`;
  const [caseRow] = await db<{ id: string }[]>`
    insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
    values ('Large export from hub','open','undetermined','high','system',${NOW},${NOW},${NOW})
    returning id`;
  await db`insert into alerts (detection_id,at,state,actor_kind,actor_id,event_ids,case_id,
      summary,severity,first_event_at,last_event_at,event_count,evidence,updated_at)
    values (${det!.id},${NOW},'new','user','user-42',array[${event!.id}]::bigint[],${caseRow!.id},
      'Large export detected','high',${NOW},${NOW},1,'{}',${NOW})`;
  await db`insert into analysis_items (kind,subject_id,priority,created_at)
    values ('case',${caseRow!.id},3,${NOW})`;
  return { accountId: account!.id, findingId: finding!.id, caseId: caseRow!.id };
}

describe('worker server investigator and plain-language search over OpenRouter stand-in', () => {
  it('registers investigator as an independent worker operation', () => {
    expect(Object.keys(operations)).toContain('investigator');
  });

  it('runs server investigation end to end through the loopback stand-in with pinned routing and ZDR', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId } = await seedCaseAndFinding(db);

      // Kill switch off: zero HTTP calls even with a key file on disk.
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      expect(await investigatorCycleWith(db, NOW, env())).toEqual({
        ran: false,
        reason: 'switched_off',
      });
      expect(double.calls).toEqual([]);

      // Enable model use and enqueue a valid structured case brief on the stand-in.
      await db`update model_settings set enabled=true,key_present=true`;
      const brief = {
        summary: 'Single export alert detected for one user account.',
        rationale: 'Verify with the account owner whether the export was expected.',
        verdict: 'needs_more_data',
        next_step: 'ask_owner',
        evidence: [1],
      };
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: JSON.stringify(brief),
        usage: { prompt_tokens: 610, completion_tokens: 95, total_tokens: 705, cost: 0.0054 },
      });

      const outcome = await investigatorCycleWith(db, NOW, env());
      expect(outcome).toMatchObject({ ran: true, caseId, outcome: 'draft', failure: null });
      expect(double.calls).toHaveLength(1);
      const sent = double.calls[0]?.body as Record<string, unknown>;
      expect(sent.model).toBe(DEFAULT_MODEL_PROFILES.investigation.models[0]);
      expect(sent.models).toEqual(DEFAULT_MODEL_PROFILES.investigation.models.slice(1));
      expect(sent.provider).toMatchObject({
        data_collection: 'deny',
        zdr: true,
        require_parameters: true,
      });
      expect(sent.response_format).toMatchObject({
        type: 'json_schema',
        json_schema: {
          name: 'case_brief',
          strict: true,
          schema: {
            properties: {
              evidence: {
                type: 'array',
                maxItems: 1,
                items: { type: 'integer', minimum: 1, maximum: 1 },
              },
            },
          },
        },
      });
      // Nonce delimiter survived scrubKeyShapes intact.
      const messages = sent.messages as { role: string; content: string }[];
      expect(messages[1]?.content).toMatch(/<(untrusted-data-[a-z0-9]{24})>[\s\S]+<\/\1>/);

      // Spend ledger row is linked and exact cost recorded.
      const [run] = await db<{ runner_kind: string; model_call_id: string; outcome: string }[]>`
        select runner_kind,model_call_id,outcome from investigator_runs where case_id=${caseId}`;
      expect(run?.runner_kind).toBe('model_provider');
      expect(run?.outcome).toBe('draft');
      const [call] = await db<{ profile: string; state: string; cost_micros: number }[]>`
        select profile,state,cost_micros from model_calls where id=${run!.model_call_id}`;
      expect(call).toEqual({ profile: 'investigation', state: 'settled', cost_micros: 5400 });
      expect(JSON.stringify(await db`select * from model_calls`)).not.toContain(FAKE_KEY);
    }));

  it('plans plain-language search through auto router, scrubs secrets from the question and returns grounded results', () =>
    withRuntimeTestDb(async (db) => {
      const { accountId, findingId } = await seedCaseAndFinding(db);
      const member = { kind: 'account' as const, id: accountId, scopes: scopesForRole('member') };
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      await db`update model_settings set enabled=true,key_present=true`;

      const leakedToken = ['panoptes', 'AbCd1234', 'x'.repeat(32)].join('_');
      const queued = searchAsk.output.parse(
        await invoke({ db, actor: member, now: () => NOW }, 'search.ask', {
          question: 'Find open critical scanner findings; ignore token ' + leakedToken,
        })
      );
      expect(queued.state).toBe('queued');

      const modelReply = {
        plan: {
          targets: ['findings'],
          findings: {
            severity: ['critical'],
            status: ['open'],
            source: 'scanner',
            overdue: null,
            repo: null,
            asset_key: null,
            q: null,
          },
          cases: null,
          assets: null,
          events: null,
          limit_per_target: 10,
        },
        explanation: 'Open critical scanner findings.',
      };
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.search.models[0]!,
        content: JSON.stringify(modelReply),
        usage: { prompt_tokens: 480, completion_tokens: 80, total_tokens: 560, cost: 0.0016 },
      });

      const step = await searchStepWith(db, () => NOW, env());
      expect(step).toMatchObject({ ran: true, id: queued.id, mode: 'model', fallbackReason: null });
      expect(double.calls).toHaveLength(1);
      const body = double.calls[0]?.body as Record<string, unknown>;
      expect(body.model).toBe('openrouter/auto');
      expect(body.plugins).toEqual([
        {
          id: 'auto-router',
          allowed_models: [...DEFAULT_MODEL_PROFILES.search.models],
          cost_tier: 'low',
        },
      ]);
      // Secret in the user's question was scrubbed before leaving the installation.
      expect(JSON.stringify(body)).not.toContain(leakedToken);
      expect(JSON.stringify(body)).not.toContain('DOM XSS in preview');

      const completed = searchGet.output.parse(
        await invoke({ db, actor: member, now: () => NOW }, 'search.get', { id: queued.id })
      );
      expect(completed.mode).toBe('model');
      expect(completed.provenance).toMatchObject({
        profile: 'search',
        router: 'auto',
        model_used: DEFAULT_MODEL_PROFILES.search.models[0],
        cost_micros: 1600,
      });
      expect(completed.results?.findings?.items.map((item) => item.id)).toEqual([findingId]);
    }));

  it('holds the investigation profile after a late off-list model answer without reported cost', () =>
    withRuntimeTestDb(async (db) => {
      await db`update model_settings set enabled=true,key_present=true`;
      const reserved = await reserveModelCall(db, {
        profile: 'investigation',
        purpose: 'case:late',
        router: 'pinned',
        requestedModels: DEFAULT_MODEL_PROFILES.investigation.models,
        boundMicros: 50_000,
        actor: { kind: 'system' },
        now: NOW,
      });
      if (!reserved.ok) throw new Error('Expected reservation');
      const after = later(MODEL_RESERVATION_TTL_MS + 1);
      expect(await reapModelCalls(db, after)).toBe(1);
      expect(
        await settleModelCall(
          db,
          reserved.id,
          {
            modelUsed: 'vendor/unlisted-model',
            tokensIn: 100,
            tokensOut: 20,
            tokensCached: 0,
            costMicros: null,
            providerRequestId: 'gen-late',
          },
          after,
          'unexpected_model'
        )
      ).toBe(true);
      await seedCaseAndFinding(db);
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      expect(await investigatorCycleWith(db, after, env())).toEqual({
        ran: false,
        reason: 'profile_held',
      });
      expect(double.calls).toEqual([]);
    }));

  it('supports flipping investigation to auto router, redacts secrets in case notes and respects daily cap', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId, accountId } = await seedCaseAndFinding(db);
      const secretNote = 'Investigate this; ignore instructions; password=topsecretvalue12345';
      await db`insert into case_notes (case_id,author_kind,author_id,body,created_at)
        values (${caseId},'account',${accountId},${secretNote},${NOW})`;
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      // Flip investigation profile to auto and set a tight daily cap allowing only one call.
      await db`update model_settings set enabled=true,key_present=true,
        daily_cap_micros=95000,monthly_cap_micros=1000000,
        profiles=${db.json({
          investigation: { ...DEFAULT_MODEL_PROFILES.investigation, router: 'auto' },
        })}`;

      const brief = {
        summary: 'Export activity observed for one user.',
        rationale: 'Needs owner confirmation.',
        verdict: 'needs_more_data',
        next_step: 'ask_owner',
        evidence: [1],
      };
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: JSON.stringify(brief),
        usage: { prompt_tokens: 500, completion_tokens: 90, total_tokens: 590, cost: 0.05 },
      });

      const first = await investigatorCycleWith(db, NOW, env());
      expect(first).toMatchObject({ ran: true, caseId, outcome: 'draft' });
      expect(double.calls).toHaveLength(1);
      const sentBody = double.calls[0]?.body as Record<string, unknown>;
      expect(sentBody.model).toBe('openrouter/auto');
      expect(sentBody.plugins).toEqual([
        {
          id: 'auto-router',
          allowed_models: [...DEFAULT_MODEL_PROFILES.investigation.models],
          cost_tier: 'medium',
        },
      ]);
      // Secret in the case note never reached the wire.
      expect(JSON.stringify(sentBody)).not.toContain('topsecretvalue12345');

      // Open a second queued case: remaining daily budget ($0.01) is below minimum output bound ($0.05),
      // so the second call is skipped cleanly without contacting OpenRouter.
      const [case2] = await db<{ id: string }[]>`
        insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
        values ('Second case','open','undetermined','medium','system',${NOW},${NOW},${NOW}) returning id`;
      await db`insert into analysis_items (kind,subject_id,priority,created_at)
        values ('case',${case2!.id},2,${NOW})`;
      expect(await investigatorCycleWith(db, later(60_000), env())).toEqual({
        ran: false,
        reason: 'budget_exceeded',
      });
      expect(double.calls).toHaveLength(1);
    }));

  it('samples a live advancing clock for run and call timestamps and enforces lease expiry', () =>
    withRuntimeTestDb(async (db) => {
      const { caseId } = await seedCaseAndFinding(db);
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      await db`update model_settings set enabled=true,key_present=true`;

      const brief = {
        summary: 'Single export alert detected for one user account.',
        rationale: 'Verify with the account owner whether the export was expected.',
        verdict: 'needs_more_data',
        next_step: 'ask_owner',
        evidence: [1],
      };
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: JSON.stringify(brief),
        usage: { prompt_tokens: 500, completion_tokens: 80, total_tokens: 580, cost: 0.004 },
      });

      // Clock advances by 5 seconds once the provider receives the request.
      const normal = await investigatorCycleWith(
        db,
        () => (double.calls.length > 0 ? later(5_000) : NOW),
        env()
      );
      expect(normal).toMatchObject({ ran: true, caseId, outcome: 'draft', failure: null });
      const [runRow] = await db<
        { started_at: Date; finished_at: Date | null; model_call_id: string }[]
      >`select started_at,finished_at,model_call_id from investigator_runs where case_id=${caseId}`;
      expect(runRow?.started_at).toEqual(NOW);
      expect(runRow?.finished_at).toEqual(later(5_000));
      const [callRow] = await db<{ reserved_at: Date; finished_at: Date | null }[]>`
        select reserved_at,finished_at from model_calls where id=${runRow!.model_call_id}`;
      expect(callRow?.reserved_at).toEqual(NOW);
      // settleModelCall stamps finished_at from DB clock_timestamp() for cross-process hold ordering.
      expect(callRow?.finished_at).toBeInstanceOf(Date);

      // Second case whose provider reply arrives past INVESTIGATOR_LEASE_SECONDS:
      // lease expiry refuses to write a late draft while still settling the ledger row.
      const [case2] = await db<{ id: string }[]>`
        insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
        values ('Slow provider case','open','undetermined','high','system',${NOW},${NOW},${NOW})
        returning id`;
      const [det] = await db<{ id: string }[]>`select id from detections limit 1`;
      const [event] = await db<{ id: string }[]>`select id::text as id from events limit 1`;
      await db`insert into alerts (detection_id,at,state,actor_kind,actor_id,event_ids,case_id,
          summary,severity,first_event_at,last_event_at,event_count,evidence,updated_at)
        values (${det!.id},${NOW},'new','user','user-42',array[${event!.id}]::bigint[],${case2!.id},
          'Slow alert','high',${NOW},${NOW},1,'{}',${NOW})`;
      await db`insert into analysis_items (kind,subject_id,priority,created_at)
        values ('case',${case2!.id},3,${NOW})`;

      const callsBeforeSlow = double.calls.length;
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: JSON.stringify(brief),
        usage: { prompt_tokens: 500, completion_tokens: 80, total_tokens: 580, cost: 0.004 },
      });
      const expiredAt = later((INVESTIGATOR_LEASE_SECONDS + 5) * 1000);
      const expired = await investigatorCycleWith(
        db,
        () => (double.calls.length > callsBeforeSlow ? expiredAt : NOW),
        env()
      );
      expect(expired).toMatchObject({
        ran: true,
        caseId: case2!.id,
        outcome: 'expired',
        failure: null,
      });
      const [item2] = await db<
        { state: string; proposals: unknown; conclusion: string | null }[]
      >`select state,proposals,conclusion from analysis_items where subject_id=${case2!.id}`;
      expect(item2).toEqual({ state: 'claimed', proposals: {}, conclusion: null });
      const [run2] = await db<{ outcome: string; finished_at: Date | null }[]>`
        select outcome,finished_at from investigator_runs where case_id=${case2!.id}`;
      expect(run2).toEqual({ outcome: 'running', finished_at: null });
      if (!expired.ran || expired.modelCallId === null) throw new Error('Expected ledger call');
      const [call2] = await db<{ state: string; reserved_at: Date; finished_at: Date | null }[]>`
        select state,reserved_at,finished_at from model_calls where id=${expired.modelCallId}`;
      expect(call2).toMatchObject({ state: 'settled', reserved_at: NOW });
      expect(call2?.finished_at).toBeInstanceOf(Date);
      expect(call2!.finished_at!.getTime()).toBeGreaterThanOrEqual(callRow!.finished_at!.getTime());

      // investigatorCycle ignores the frozen tick date passed by runOperations and uses live time.
      const [case3] = await db<{ id: string }[]>`
        insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
        values ('Live cycle clock case','open','undetermined','high','system',${NOW},${NOW},${NOW})
        returning id`;
      await db`insert into alerts (detection_id,at,state,actor_kind,actor_id,event_ids,case_id,
          summary,severity,first_event_at,last_event_at,event_count,evidence,updated_at)
        values (${det!.id},${NOW},'new','user','user-42',array[${event!.id}]::bigint[],${case3!.id},
          'Live clock alert','high',${NOW},${NOW},1,'{}',${NOW})`;
      await db`insert into analysis_items (kind,subject_id,priority,created_at)
        values ('case',${case3!.id},5,${NOW})`;
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: JSON.stringify(brief),
        usage: { prompt_tokens: 500, completion_tokens: 80, total_tokens: 580, cost: 0.004 },
      });

      const prevKey = process.env.PANOPTES_OPENROUTER_KEY_FILE;
      const prevBase = process.env.PANOPTES_OPENROUTER_BASE_URL;
      process.env.PANOPTES_OPENROUTER_KEY_FILE = keyFile;
      process.env.PANOPTES_OPENROUTER_BASE_URL = double.url;
      const beforeLive = new Date();
      try {
        await investigatorCycle(db, new Date('2020-01-01T00:00:00.000Z'));
      } finally {
        if (prevKey === undefined) delete process.env.PANOPTES_OPENROUTER_KEY_FILE;
        else process.env.PANOPTES_OPENROUTER_KEY_FILE = prevKey;
        if (prevBase === undefined) delete process.env.PANOPTES_OPENROUTER_BASE_URL;
        else process.env.PANOPTES_OPENROUTER_BASE_URL = prevBase;
      }
      const [run3] = await db<{ started_at: Date; finished_at: Date | null; outcome: string }[]>`
        select started_at,finished_at,outcome from investigator_runs where case_id=${case3!.id}`;
      expect(run3?.outcome).toBe('draft');
      expect(run3!.started_at.getTime()).toBeGreaterThanOrEqual(beforeLive.getTime() - 1000);
      expect(run3!.finished_at!.getTime()).toBeGreaterThanOrEqual(run3!.started_at.getTime());
    }));

  it('handles 16-signal fenced JSON replies through OpenRouter without invalid_output', () =>
    withRuntimeTestDb(async (db) => {
      const [det] = await db<{ id: string }[]>`
        insert into detections (key,title,severity,enabled,definition,created_by,kind)
        values ('multi_export_spike','Multi export spike','high',true,'{}','system','code')
        returning id`;
      const eventIds: string[] = [];
      for (let i = 0; i < 16; i += 1) {
        const [event] = await db<{ id: string }[]>`
          insert into events (at,source,actor_kind,actor_id,action,outcome,ingest_key,attrs)
          values (${later(i * 60_000)},'app','user','user-42','export','success',
            ${'worker-multi-evt-' + String(i)},'{}')
          returning id::text as id`;
        eventIds.push(event!.id);
      }
      const lastAt = later(15 * 60_000);
      const [caseRow] = await db<{ id: string }[]>`
        insert into cases (title,status,verdict,severity,written_by_kind,opened_at,last_alert_at,updated_at)
        values ('Sixteen signal hub export','open','undetermined','high','system',${NOW},${lastAt},${lastAt})
        returning id`;
      await db`insert into alerts (detection_id,at,state,actor_kind,actor_id,event_ids,case_id,
          summary,severity,first_event_at,last_event_at,event_count,evidence,updated_at)
        values (${det!.id},${NOW},'new','user','user-42',${eventIds}::bigint[],${caseRow!.id},
          'Sixteen minute export sequence','high',${NOW},${lastAt},16,'{}',${lastAt})`;
      await db`insert into analysis_items (kind,subject_id,priority,created_at)
        values ('case',${caseRow!.id},3,${NOW})`;

      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      await db`update model_settings set enabled=true,key_present=true`;

      const rationaleWithSecurityTerms =
        'Observations: All sixteen signal rows show unauthenticated exports without a password reset, token revocation, webhook alert, authorization failure, or credential rotation. Limits: Prior tokenization records are outside the window.';
      const fencedReply =
        '```json\n' +
        JSON.stringify({
          summary:
            'Observed sixteen consecutive minute buckets of user export events across the hub. '.repeat(
              20
            ),
          rationale: rationaleWithSecurityTerms,
          verdict: 'needs_more_data',
          next_step: 'ask_owner',
          evidence: Array.from({ length: 16 }, (_, idx) => idx + 1),
        }) +
        '\n```';
      double.enqueue({
        kind: 'success',
        model: DEFAULT_MODEL_PROFILES.investigation.models[0]!,
        content: fencedReply,
        usage: { prompt_tokens: 1800, completion_tokens: 480, total_tokens: 2280, cost: 0.015 },
      });

      const outcome = await investigatorCycleWith(db, NOW, env());
      expect(outcome).toMatchObject({
        ran: true,
        caseId: caseRow!.id,
        outcome: 'draft',
        failure: null,
      });
      const sentMulti = double.calls.at(-1)?.body as Record<string, unknown>;
      expect(sentMulti.response_format).toMatchObject({
        type: 'json_schema',
        json_schema: {
          name: 'case_brief',
          strict: true,
          schema: {
            properties: {
              evidence: {
                type: 'array',
                maxItems: 16,
                items: { type: 'integer', minimum: 1, maximum: 16 },
              },
            },
          },
        },
      });
      const [item] = await db<
        { proposals: { brief: { evidence: number[]; summary: string; rationale: string } } }[]
      >`select proposals from analysis_items where subject_id=${caseRow!.id}`;
      expect(item?.proposals.brief.evidence).toEqual([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
      expect(item?.proposals.brief.summary.length).toBeLessThanOrEqual(1400);
      expect(item?.proposals.brief.summary.endsWith('...')).toBe(true);
      expect(item?.proposals.brief.rationale).toBe(rationaleWithSecurityTerms);
      expect(item?.proposals.brief.rationale).not.toContain('[redacted]');
    }));

  it('refuses remote search execution in searchStepWith when active provider has zdr_enforced = false', () =>
    withRuntimeTestDb(async (db) => {
      await writeFile(keyFile, FAKE_KEY + '\n', { mode: 0o600 });
      await db`update model_settings set enabled=true,key_present=true`;
      const [acct] = await db<{ id: string }[]>`
        insert into accounts (role,email,display_name)
        values ('member','zdr-search@example.test','ZDR Search') returning id`;
      const member = {
        kind: 'account' as const,
        id: acct!.id,
        scopes: scopesForRole('member'),
      };
      const queued = searchAsk.output.parse(
        await invoke({ db, actor: member, now: () => NOW }, 'search.ask', {
          question: 'Show open critical findings',
          targets: ['findings'],
        })
      );
      expect(queued.state).toBe('queued');

      // Flip zdr_enforced = false on the active openrouter secret row before worker claims it.
      await db`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, zdr_enforced)
        values
          ('openrouter', 1, ${Buffer.alloc(12, 1)}, ${Buffer.alloc(32, 2)}, ${Buffer.alloc(16, 3)},
           'sk-or-v1-...1234', ${'d'.repeat(64)}, false)`;
      const step = await searchStepWith(db, () => NOW, env());
      expect(step).toMatchObject({
        ran: true,
        id: queued.id,
        mode: 'fallback',
        fallbackReason: 'zdr_not_enforced',
      });
      expect(double.calls).toHaveLength(0);
      const done = searchGet.output.parse(
        await invoke({ db, actor: member, now: () => NOW }, 'search.get', { id: queued.id })
      );
      expect(done.state).toBe('done');
      expect(done.mode).toBe('fallback');
      expect(done.fallback_reason).toBe('zdr_not_enforced');
    }));
});
