// Server-side case investigations through the installation's capped model provider.
// Runs outside any database transaction during the provider call, always through
// runModelCallTracked, and produces strictly read-only drafts for human review.
import { randomUUID } from 'node:crypto';
import {
  ANALYSIS_VERDICTS,
  INVESTIGATION_MAX_OUTPUT_TOKENS,
  type Brief,
  type CaseEvidence,
  type ModelProvider,
  type ModelRefusal,
  type ModelRequest,
  type RUN_FAILURES,
  caseModelMessages,
  parseCaseBrief,
  redactBriefProse,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { INVESTIGATOR_LEASE_SECONDS, caseSnapshot } from './investigator.js';
import { pendingInvestigations } from './investigator-queue.js';
import {
  type ModelUnavailableReason,
  readModelAvailability,
  runModelCallTracked,
} from './models.js';

type RunFailure = (typeof RUN_FAILURES)[number];

const SYSTEM_ACTOR = { kind: 'system' } as const;

const BRIEF_SUMMARY_MAX_CHARS = 1_400;
const BRIEF_RATIONALE_MAX_CHARS = 1_800;
const BRIEF_EVIDENCE_MAX_ITEMS = 10;

/**
 * Builds the bounded strict wire schema sent to OpenRouter for a server-side case investigation
 * with `signalCount` signal rows (0..50). Constrains `evidence` items to `1..signalCount`
 * (or an empty array when `signalCount === 0`) so structured-output grammars cannot cite
 * out-of-range `context.events` rows, while allowing longer prose before local normalization
 * enforces `briefSchema` bounds.
 */
export function serverBriefWireSchemaFor(signalCount: number) {
  if (!Number.isInteger(signalCount) || signalCount < 0 || signalCount > 50) {
    throw new RangeError('Invalid signal count');
  }
  const evidence =
    signalCount > 0
      ? z.array(z.int().min(1).max(signalCount)).max(Math.min(50, signalCount))
      : z.array(z.int().min(1).max(1)).max(0);
  return z.strictObject({
    summary: z.string().trim().min(1).max(6_000),
    rationale: z.string().trim().min(1).max(8_000),
    verdict: z.enum(ANALYSIS_VERDICTS),
    next_step: z.enum(['review_activity', 'ask_owner', 'check_deployment', 'collect_context']),
    evidence,
  });
}
export type ServerBriefWire = z.infer<ReturnType<typeof serverBriefWireSchemaFor>>;

const serverBriefWireParseSchema = serverBriefWireSchemaFor(50);

function sliceUtf16Safe(text: string, maxCodeUnits: number): string {
  if (text.length <= maxCodeUnits) return text;
  if (maxCodeUnits <= 0) return '';
  let end = maxCodeUnits;
  const code = text.charCodeAt(end - 1);
  if (code >= 0xd800 && code <= 0xdbff) {
    end -= 1;
  }
  return text.slice(0, end);
}

/**
 * Truncates well-formed text to at most `maxLength` UTF-16 code units at a word boundary
 * with `'...'`, without splitting UTF-16 surrogate pairs.
 */
export function truncateBriefText(text: string, maxLength: number): string {
  if (text.length <= maxLength) return text;
  const ellipsis = '...';
  if (maxLength <= ellipsis.length) return sliceUtf16Safe(text, maxLength);
  const budget = maxLength - ellipsis.length;
  const prefix = sliceUtf16Safe(text, budget);
  const nextChar = text.charAt(prefix.length);
  let head: string;
  if (/\s/.test(nextChar)) {
    head = prefix.trimEnd();
  } else {
    const match = /\s+(?=\S*$)/.exec(prefix);
    head = match && match.index > 0 ? prefix.slice(0, match.index).trimEnd() : prefix.trimEnd();
  }
  // Keep allowlisted event action names, timestamps, headings, percentages and citations intact
  // when parseCaseBrief runs redactBriefProse again.
  if (/(?:^|\s)\S*[_:[\]%]\S*$/.test(head)) {
    if (head.length + 4 <= maxLength) return head + ' ...';
    const previousBreak = /\s+(?=\S*$)/.exec(head);
    if (previousBreak && previousBreak.index > 0) {
      head = head.slice(0, previousBreak.index).trimEnd();
    }
  }
  return head + ellipsis;
}

/**
 * Validates and normalizes an untrusted server wire brief before strict `parseCaseBrief`
 * enforcement. Fails closed on malformed strings, NUL bytes and any out-of-range signal
 * index; deduplicates and caps valid citations to 10; and truncates over-long prose safely.
 */
export function normalizeServerBrief(raw: unknown, signalCount: number): Brief {
  if (!Number.isInteger(signalCount) || signalCount < 0 || signalCount > 50) {
    throw new TypeError('Invalid case brief');
  }
  const wire = serverBriefWireParseSchema.safeParse(raw);
  if (!wire.success) {
    throw new TypeError('Invalid case brief');
  }
  const { summary, rationale, verdict, next_step, evidence } = wire.data;
  if ([summary, rationale].some((text) => !text.isWellFormed() || text.includes('\0'))) {
    throw new TypeError('Invalid case brief');
  }
  if (evidence.some((index) => index < 1 || index > signalCount)) {
    throw new TypeError('Invalid case brief');
  }
  const normalizedEvidence: number[] = [];
  const seen = new Set<number>();
  for (const index of evidence) {
    if (seen.has(index)) continue;
    seen.add(index);
    normalizedEvidence.push(index);
    if (normalizedEvidence.length >= BRIEF_EVIDENCE_MAX_ITEMS) break;
  }
  const normalizedSummary = truncateBriefText(redactBriefProse(summary), BRIEF_SUMMARY_MAX_CHARS);
  const normalizedRationale = truncateBriefText(
    redactBriefProse(rationale),
    BRIEF_RATIONALE_MAX_CHARS
  );
  return parseCaseBrief(
    {
      summary: normalizedSummary,
      rationale: normalizedRationale,
      verdict,
      next_step,
      evidence: normalizedEvidence,
    },
    signalCount
  );
}

/** Realistic minimum prompt size for a case investigation preflight check. */
export const INVESTIGATION_MIN_REQUEST_BYTES = 4_000;

export interface ServerInvestigationOptions {
  readonly db: Sql;
  readonly provider: ModelProvider;
  readonly now?: () => Date;
  readonly signal?: AbortSignal;
}

export type ServerInvestigationCycleResult =
  | { readonly ran: false; readonly reason: 'idle' | ModelUnavailableReason }
  | {
      readonly ran: true;
      readonly runId: string;
      readonly caseId: string;
      readonly outcome: 'draft' | 'failed' | 'stale' | 'expired';
      readonly failure: RunFailure | null;
      readonly modelCallId: string | null;
    };

interface ClaimedCase {
  readonly runId: string;
  readonly itemId: string;
  readonly caseId: string;
  readonly evidenceHash: string;
  readonly evidence: CaseEvidence;
}

function failureFromRefusal(
  refusal: ModelRefusal,
  shutdownAborted = false
): {
  requeueWithoutPenalty: boolean;
  failure: RunFailure | null;
} {
  switch (refusal.kind) {
    case 'disabled':
    case 'key_missing':
    case 'budget_exceeded':
      return { requeueWithoutPenalty: true, failure: null };
    case 'per_call_cap':
    case 'invalid_output':
      return { requeueWithoutPenalty: false, failure: 'invalid' };
    case 'provider_error':
      if (refusal.class === 'timeout') return { requeueWithoutPenalty: false, failure: 'timeout' };
      if (refusal.class === 'aborted') {
        return shutdownAborted
          ? { requeueWithoutPenalty: true, failure: null }
          : { requeueWithoutPenalty: false, failure: 'interrupted' };
      }
      return { requeueWithoutPenalty: false, failure: 'unavailable' };
  }
}

async function claimNextCase(db: Sql, now: Date): Promise<ClaimedCase | null> {
  return db.begin('isolation level read committed', async (tx): Promise<ClaimedCase | null> => {
    const [item] = await tx<
      { id: string; subject_id: string }[]
    >`select i.id,i.subject_id ${pendingInvestigations(tx, now)}
      order by i.priority desc,i.created_at,i.id limit 1 for update of c,i skip locked`;
    if (!item) return null;
    const snap = await caseSnapshot(tx, item.subject_id);
    if (!snap.open) return null;
    await tx`update investigator_runs set finished_at=${now},outcome='failed',failure='interrupted'
      where item_id=${item.id} and outcome='running'`;
    const runId = randomUUID();
    await tx`insert into investigator_runs
      (id,item_id,case_id,runner_id,runner_kind,started_at,evidence_hash,outcome)
      values (${runId},${item.id},${item.subject_id},null,'model_provider',${now},${snap.hash},'running')`;
    const leaseExpires = new Date(now.getTime() + INVESTIGATOR_LEASE_SECONDS * 1000);
    await tx`update analysis_items
      set state='claimed',claimed_by=${'investigator:' + runId},claims=claims+1,
        claimed_at=${now},heartbeat_at=${now},lease_seconds=${INVESTIGATOR_LEASE_SECONDS},
        lease_expires_at=${leaseExpires}
      where id=${item.id}`;
    return {
      runId,
      itemId: item.id,
      caseId: item.subject_id,
      evidenceHash: snap.hash,
      evidence: snap.evidence,
    };
  });
}

async function finishClaimedCase(
  db: Sql,
  claim: ClaimedCase,
  now: () => Date,
  details: {
    brief: Brief | null;
    failure: RunFailure | null;
    requeueWithoutPenalty: boolean;
    inputTokens: number | null;
    outputTokens: number | null;
    modelCallId: string | null;
  }
): Promise<{ outcome: 'draft' | 'failed' | 'stale' | 'expired'; failure: RunFailure | null }> {
  return db.begin('isolation level read committed', async (tx) => {
    // Match investigator.finish and investigator.request lock order: lock the case first,
    // then the analysis item and run, to avoid deadlocks with concurrent case edits.
    const [subject] = await tx<{ id: string }[]>`
      select c.id from cases c join investigator_runs r on r.case_id=c.id
      where r.id=${claim.runId} and r.runner_kind='model_provider' and r.outcome='running'
      for update of c`;
    if (!subject) return { outcome: 'expired' as const, failure: null };
    const [run] = await tx<
      { item_id: string; evidence_hash: string; lease_expires_at: Date | null }[]
    >`select r.item_id,r.evidence_hash,i.lease_expires_at
      from investigator_runs r join analysis_items i on i.id=r.item_id
      where r.id=${claim.runId} and r.case_id=${subject.id} and r.runner_kind='model_provider'
        and r.outcome='running' and i.state='claimed'
        and i.claimed_by=${'investigator:' + claim.runId}
      for update of i,r`;
    const at = now();
    if (!run?.lease_expires_at || run.lease_expires_at < at)
      return { outcome: 'expired' as const, failure: null };

    const snap = await caseSnapshot(tx, subject.id);
    const stale = details.requeueWithoutPenalty || !snap.open || snap.hash !== run.evidence_hash;
    const outcome: 'draft' | 'failed' | 'stale' = stale
      ? 'stale'
      : details.brief
        ? 'draft'
        : 'failed';
    const failure: RunFailure | null = outcome === 'failed' ? (details.failure ?? 'invalid') : null;

    if (outcome === 'draft' && details.brief) {
      await tx`update analysis_items
        set state='done',completed_at=${at},completed_by_kind='system',completed_by_id=null,
          proposals=${tx.json({ brief: details.brief, evidence: snap.evidence })},
          conclusion=${'Draft for human review: ' + details.brief.summary}
        where id=${run.item_id}`;
    } else {
      await tx`update analysis_items
        set state='queued',claimed_by=null,claimed_at=null,heartbeat_at=null,lease_expires_at=null
        where id=${run.item_id}`;
    }
    await tx`update investigator_runs
      set outcome=${outcome},failure=${failure},finished_at=${at},
        input_tokens=${details.inputTokens},output_tokens=${details.outputTokens},
        model_call_id=${details.modelCallId}
      where id=${claim.runId}`;
    return { outcome, failure };
  });
}

/**
 * Picks up at most one queued open case and drafts an assessment through the capped model
 * provider (`investigation` profile). Never sends a request when model use is off, no key is
 * present, the profile is held or the budget is exhausted. Never closes cases, closes findings
 * or executes response actions.
 */
export async function runServerInvestigationCycle(
  options: ServerInvestigationOptions
): Promise<ServerInvestigationCycleResult> {
  const { db, provider, signal } = options;
  const now = options.now ?? (() => new Date());
  if (signal?.aborted) return { ran: false, reason: 'idle' };

  const keyPresent = await provider.keyPresent();
  const availability = await readModelAvailability(
    db,
    'investigation',
    now(),
    INVESTIGATION_MAX_OUTPUT_TOKENS,
    keyPresent,
    INVESTIGATION_MIN_REQUEST_BYTES
  );
  if (!availability.ready) return { ran: false, reason: availability.reason ?? 'switched_off' };

  const claim = await claimNextCase(db, now());
  if (!claim) return { ran: false, reason: 'idle' };

  const request: ModelRequest<ServerBriefWire> = {
    profile: 'investigation',
    purpose: 'case:' + claim.caseId,
    messages: caseModelMessages(claim.evidence),
    output: { name: 'case_brief', schema: serverBriefWireSchemaFor(claim.evidence.signals.length) },
    maxOutputTokens: INVESTIGATION_MAX_OUTPUT_TOKENS,
  };

  let brief: Brief | null = null;
  let failure: RunFailure | null = null;
  let requeueWithoutPenalty = false;
  let inputTokens: number | null = null;
  let outputTokens: number | null = null;
  let modelCallId: string | null = null;

  try {
    const execution = await runModelCallTracked({
      db,
      provider,
      request,
      actor: SYSTEM_ACTOR,
      now,
      ...(signal ? { signal } : {}),
    });
    modelCallId = execution.callId;
    const { outcome } = execution;
    if (outcome.ok) {
      inputTokens = outcome.result.tokensIn;
      outputTokens = outcome.result.tokensOut;
      if (outcome.result.output.kind === 'object') {
        try {
          // Explicitly unwrap the untrusted wire object, verify citations/text bounds,
          // and run strict parseCaseBrief validation and redaction.
          brief = normalizeServerBrief(
            outcome.result.output.value.data,
            claim.evidence.signals.length
          );
        } catch {
          failure = 'invalid';
        }
      } else {
        failure = 'invalid';
      }
    } else {
      if (outcome.charge.sent && outcome.charge.charge === 'reported') {
        inputTokens = outcome.charge.usage.tokensIn;
        outputTokens = outcome.charge.usage.tokensOut;
      }
      const mapped = failureFromRefusal(outcome.refusal, signal?.aborted === true);
      requeueWithoutPenalty = mapped.requeueWithoutPenalty;
      failure = mapped.failure;
    }
  } catch {
    if (signal?.aborted) {
      requeueWithoutPenalty = true;
      failure = null;
    } else {
      failure = 'unavailable';
    }
  }

  const finished = await finishClaimedCase(db, claim, now, {
    brief,
    failure,
    requeueWithoutPenalty,
    inputTokens,
    outputTokens,
    modelCallId,
  });

  return {
    ran: true,
    runId: claim.runId,
    caseId: claim.caseId,
    outcome: finished.outcome,
    failure: finished.failure,
    modelCallId,
  };
}
