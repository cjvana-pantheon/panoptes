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
  type RunFailureCategory,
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
    verdict: signalCount === 0 ? z.enum(['needs_more_data']) : z.enum(ANALYSIS_VERDICTS),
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

function hasPemOrControlMarker(text: string): boolean {
  if (text.includes('-----') || /\p{Cf}/u.test(text)) return true;
  const upper = text.toUpperCase();
  let offset = upper.indexOf('BEGIN ');
  while (offset !== -1) {
    const keyPos = upper.indexOf('KEY', offset + 6);
    if (keyPos !== -1 && keyPos - offset <= 64) {
      const between = upper.slice(offset + 6, keyPos);
      if (/^[A-Z ]*$/.test(between)) return true;
    }
    offset = upper.indexOf('BEGIN ', offset + 6);
  }
  return false;
}

/**
 * Flattens benign model formatting quirks (light markdown emphasis, inline backticks around
 * action or field names, ATX headings, leading bullet hyphens, space before heading colons, and
 * citation/parenthetical colons) into plain prose sentences before `redactBriefProse`.
 *
 * Never weakens security redaction: PEM blocks and bidi controls are left untouched so
 * `redactBriefProse` still fails closed, and unwrapping inline backticks exposes any embedded
 * secret or credential value directly to `redactBriefProse`.
 */
export function flattenBenignBriefProse(text: string): string {
  if (hasPemOrControlMarker(text)) return text;

  const rawLines = text.split(/\r?\n/);
  const cleanedLines: string[] = [];

  for (const rawLine of rawLines) {
    let line = rawLine.trim();
    if (!line) continue;

    // Strip ATX markdown headings and leading list bullets without altering horizontal rules/PEM.
    line = line.replace(/^#{1,6}[ \t]+/, '');
    line = line.replace(/^(?:[-*+]|\u2022)[ \t]+/, '');
    // Unwrap light markdown bold/italic wrappers with bounded lengths to guarantee linear time.
    line = line.replace(/\*\*([^*\r\n]{1,200})\*\*/g, '$1');
    line = line.replace(/(^|[\s(])__([^_\r\n]{1,200})__(?=$|[\s.,!?;:)])/g, '$1$2');
    line = line.replace(/(^|[\s(])\*([^*\r\n]{1,200})\*(?=$|[\s.,!?;:)])/g, '$1$2');
    // Unwrap single-backtick inline spans (for example `sign_in`, `ask_owner`).
    line = line.replace(/`([^`\r\n]{1,120})`/g, '$1');
    // Collapse stray space before a word heading colon ("Summary : ..." -> "Summary: ...").
    line = line.replace(/\b([A-Za-z]{2,24})[ \t]{1,8}:(?=\s)/g, '$1:');
    // Replace colons right after signal citations ("[1]: ...") or short plain labels ("(user): ...").
    line = line.replace(/(\[(?:[1-9]|[1-4]\d|50)\]):(?=\s)/g, '$1 -');
    line = line.replace(/(\([A-Za-z0-9 ]{1,32}\)):(?=\s)/g, '$1 -');
    line = line.replace(/[ \t]{2,}/g, ' ').trim();
    if (line) cleanedLines.push(line);
  }

  if (cleanedLines.length === 0) return '';
  if (cleanedLines.length === 1) return cleanedLines[0]!;

  let combined = cleanedLines[0]!;
  for (let i = 1; i < cleanedLines.length; i += 1) {
    const next = cleanedLines[i]!;
    combined += /[.!?;:]$/.test(combined) ? ' ' + next : '. ' + next;
  }
  return combined;
}

export type BriefNormalizationResult =
  | { readonly ok: true; readonly brief: Brief }
  | { readonly ok: false; readonly category: RunFailureCategory };

/**
 * Validates and normalizes an untrusted server wire brief and returns either the validated `Brief`
 * or a sanitized `RunFailureCategory` (never leaking raw provider text or schema diagnostics).
 */
export function normalizeServerBriefDetailed(
  raw: unknown,
  signalCount: number
): BriefNormalizationResult {
  if (!Number.isInteger(signalCount) || signalCount < 0 || signalCount > 50) {
    return { ok: false, category: 'schema_invalid' };
  }
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return { ok: false, category: 'schema_invalid' };
  }
  const record = raw as Record<string, unknown>;
  const rawSummary = record.summary;
  const rawRationale = record.rationale;
  if (
    (typeof rawSummary === 'string' && (!rawSummary.isWellFormed() || rawSummary.includes('\0'))) ||
    (typeof rawRationale === 'string' &&
      (!rawRationale.isWellFormed() || rawRationale.includes('\0')))
  ) {
    return { ok: false, category: 'prose_format_invalid' };
  }
  if (
    (typeof rawSummary === 'string' && rawSummary.trim().length > 6_000) ||
    (typeof rawRationale === 'string' && rawRationale.trim().length > 8_000)
  ) {
    return { ok: false, category: 'prose_too_long' };
  }
  if (
    Array.isArray(record.evidence) &&
    record.evidence.some(
      (index) =>
        typeof index === 'number' && Number.isInteger(index) && (index < 1 || index > signalCount)
    )
  ) {
    return { ok: false, category: 'citation_out_of_range' };
  }

  const wire = serverBriefWireParseSchema.safeParse(raw);
  if (!wire.success) {
    return { ok: false, category: 'schema_invalid' };
  }
  const { summary, rationale, verdict, next_step, evidence } = wire.data;
  if ([summary, rationale].some((text) => !text.isWellFormed() || text.includes('\0'))) {
    return { ok: false, category: 'prose_format_invalid' };
  }
  if (evidence.some((index) => index < 1 || index > signalCount)) {
    return { ok: false, category: 'citation_out_of_range' };
  }
  const normalizedEvidence: number[] = [];
  const seen = new Set<number>();
  for (const index of evidence) {
    if (seen.has(index)) continue;
    seen.add(index);
    normalizedEvidence.push(index);
    if (normalizedEvidence.length >= BRIEF_EVIDENCE_MAX_ITEMS) break;
  }
  if (normalizedEvidence.length === 0 && verdict !== 'needs_more_data') {
    return { ok: false, category: 'verdict_unsupported' };
  }
  const redactedSummary = redactBriefProse(flattenBenignBriefProse(summary));
  const redactedRationale = redactBriefProse(flattenBenignBriefProse(rationale));
  if (
    [redactedSummary, redactedRationale].some(
      (text) => !text || !/[a-z]/i.test(text.replaceAll('[redacted]', ''))
    )
  ) {
    return { ok: false, category: 'prose_redacted_empty' };
  }
  const normalizedSummary = truncateBriefText(redactedSummary, BRIEF_SUMMARY_MAX_CHARS);
  const normalizedRationale = truncateBriefText(redactedRationale, BRIEF_RATIONALE_MAX_CHARS);
  try {
    const brief = parseCaseBrief(
      {
        summary: normalizedSummary,
        rationale: normalizedRationale,
        verdict,
        next_step,
        evidence: normalizedEvidence,
      },
      signalCount
    );
    return { ok: true, brief };
  } catch {
    const reRedactedSummary = redactBriefProse(normalizedSummary);
    const reRedactedRationale = redactBriefProse(normalizedRationale);
    if (
      [reRedactedSummary, reRedactedRationale].some(
        (text) => !text || !/[a-z]/i.test(text.replaceAll('[redacted]', ''))
      )
    ) {
      return { ok: false, category: 'prose_redacted_empty' };
    }
    if (
      reRedactedSummary.length > BRIEF_SUMMARY_MAX_CHARS ||
      reRedactedRationale.length > BRIEF_RATIONALE_MAX_CHARS
    ) {
      return { ok: false, category: 'prose_too_long' };
    }
    return { ok: false, category: 'schema_invalid' };
  }
}

/**
 * Validates and normalizes an untrusted server wire brief before strict `parseCaseBrief`
 * enforcement. Fails closed on malformed strings, NUL bytes, unsupported verdicts, redacted-to-empty
 * prose and any out-of-range signal index; deduplicates and caps valid citations to 10; and
 * truncates over-long prose safely.
 */
export function normalizeServerBrief(raw: unknown, signalCount: number): Brief {
  const result = normalizeServerBriefDetailed(raw, signalCount);
  if (!result.ok) {
    throw new TypeError('Invalid case brief');
  }
  return result.brief;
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
      readonly failureCategory: RunFailureCategory | null;
      readonly modelCallId: string | null;
    };

interface ClaimedCase {
  readonly runId: string;
  readonly itemId: string;
  readonly caseId: string;
  readonly evidenceHash: string;
  readonly evidence: CaseEvidence;
  readonly retryInvalid: boolean;
}

export function classifyRefusalFailure(
  refusal: ModelRefusal,
  shutdownAborted = false
): {
  requeueWithoutPenalty: boolean;
  failure: RunFailure | null;
  failureCategory: RunFailureCategory | null;
} {
  switch (refusal.kind) {
    case 'disabled':
    case 'key_missing':
      return {
        requeueWithoutPenalty: true,
        failure: null,
        failureCategory: 'provider_unavailable',
      };
    case 'budget_exceeded':
      return {
        requeueWithoutPenalty: true,
        failure: null,
        failureCategory: 'provider_budget',
      };
    case 'per_call_cap':
      return {
        requeueWithoutPenalty: false,
        failure: 'invalid',
        failureCategory: 'provider_budget',
      };
    case 'invalid_output': {
      const categoryByReason: Record<typeof refusal.reason, RunFailureCategory> = {
        not_json: 'wire_not_json',
        schema: 'wire_schema',
        empty: 'wire_empty',
        truncated: 'wire_truncated',
        filtered: 'wire_filtered',
      };
      return {
        requeueWithoutPenalty: false,
        failure: 'invalid',
        failureCategory: categoryByReason[refusal.reason],
      };
    }
    case 'provider_error':
      if (refusal.class === 'timeout') {
        return {
          requeueWithoutPenalty: false,
          failure: 'timeout',
          failureCategory: 'provider_timeout',
        };
      }
      if (refusal.class === 'aborted') {
        return shutdownAborted
          ? { requeueWithoutPenalty: true, failure: null, failureCategory: 'interrupted' }
          : {
              requeueWithoutPenalty: false,
              failure: 'interrupted',
              failureCategory: 'interrupted',
            };
      }
      if (refusal.class === 'rate_limited') {
        return {
          requeueWithoutPenalty: false,
          failure: 'unavailable',
          failureCategory: 'provider_rate_limited',
        };
      }
      if (
        refusal.class === 'payment_required' ||
        refusal.class === 'limit_reached' ||
        refusal.class === 'in_flight_budget'
      ) {
        return {
          requeueWithoutPenalty: false,
          failure: 'unavailable',
          failureCategory: 'provider_budget',
        };
      }
      if (
        refusal.class === 'unauthorized' ||
        refusal.class === 'forbidden' ||
        refusal.class === 'bad_request' ||
        refusal.class === 'too_large' ||
        refusal.class === 'invalid_setting'
      ) {
        return {
          requeueWithoutPenalty: false,
          failure: 'unavailable',
          failureCategory: 'provider_refused',
        };
      }
      return {
        requeueWithoutPenalty: false,
        failure: 'unavailable',
        failureCategory: 'provider_unavailable',
      };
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
    await tx`update investigator_runs
      set finished_at=${now},outcome='failed',failure='interrupted',failure_category='lease_expired'
      where item_id=${item.id} and outcome='running'`;
    // Never pass rejected model text back to the provider. Only change guidance
    // on a scheduled retry of the same request against the same case snapshot.
    const [previous] = await tx<{ retry: boolean }[]>`
      select (runner_kind='model_provider' and outcome='failed' and failure='invalid'
        and evidence_hash=${snap.hash}) as retry
      from investigator_runs where item_id=${item.id}
      order by started_at desc,id desc limit 1`;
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
      retryInvalid: previous?.retry === true,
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
    failureCategory: RunFailureCategory | null;
    requeueWithoutPenalty: boolean;
    inputTokens: number | null;
    outputTokens: number | null;
    modelCallId: string | null;
  }
): Promise<{
  outcome: 'draft' | 'failed' | 'stale' | 'expired';
  failure: RunFailure | null;
  failureCategory: RunFailureCategory | null;
}> {
  return db.begin('isolation level read committed', async (tx) => {
    // Match investigator.finish and investigator.request lock order: lock the case first,
    // then the analysis item and run, to avoid deadlocks with concurrent case edits.
    const [subject] = await tx<{ id: string }[]>`
      select c.id from cases c join investigator_runs r on r.case_id=c.id
      where r.id=${claim.runId} and r.runner_kind='model_provider' and r.outcome='running'
      for update of c`;
    if (!subject)
      return {
        outcome: 'expired' as const,
        failure: null,
        failureCategory: 'lease_expired' as const,
      };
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
      return {
        outcome: 'expired' as const,
        failure: null,
        failureCategory: 'lease_expired' as const,
      };

    const snap = await caseSnapshot(tx, subject.id);
    const evidenceChanged = !snap.open || snap.hash !== run.evidence_hash;
    const stale = details.requeueWithoutPenalty || evidenceChanged;
    const outcome: 'draft' | 'failed' | 'stale' = stale
      ? 'stale'
      : details.brief
        ? 'draft'
        : 'failed';
    const failure: RunFailure | null = outcome === 'failed' ? (details.failure ?? 'invalid') : null;
    const failureCategory: RunFailureCategory | null =
      outcome === 'draft'
        ? null
        : outcome === 'stale'
          ? evidenceChanged && !details.requeueWithoutPenalty
            ? 'stale_evidence'
            : details.failureCategory
          : (details.failureCategory ?? 'schema_invalid');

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
      set outcome=${outcome},failure=${failure},failure_category=${failureCategory},finished_at=${at},
        input_tokens=${details.inputTokens},output_tokens=${details.outputTokens},
        model_call_id=${details.modelCallId}
      where id=${claim.runId}`;
    return { outcome, failure, failureCategory };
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
    messages: caseModelMessages(claim.evidence, claim.retryInvalid),
    output: { name: 'case_brief', schema: serverBriefWireSchemaFor(claim.evidence.signals.length) },
    maxOutputTokens: INVESTIGATION_MAX_OUTPUT_TOKENS,
  };

  let brief: Brief | null = null;
  let failure: RunFailure | null = null;
  let failureCategory: RunFailureCategory | null = null;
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
        // Explicitly unwrap the untrusted wire object, verify citations/text bounds,
        // flatten benign markdown formatting, and run strict parseCaseBrief validation.
        const normalized = normalizeServerBriefDetailed(
          outcome.result.output.value.data,
          claim.evidence.signals.length
        );
        if (normalized.ok) {
          brief = normalized.brief;
        } else {
          failure = 'invalid';
          failureCategory = normalized.category;
        }
      } else {
        failure = 'invalid';
        failureCategory = 'wire_schema';
      }
    } else {
      if (outcome.charge.sent && outcome.charge.charge === 'reported') {
        inputTokens = outcome.charge.usage.tokensIn;
        outputTokens = outcome.charge.usage.tokensOut;
      }
      const mapped = classifyRefusalFailure(outcome.refusal, signal?.aborted === true);
      requeueWithoutPenalty = mapped.requeueWithoutPenalty;
      failure = mapped.failure;
      failureCategory = mapped.failureCategory;
    }
  } catch {
    if (signal?.aborted) {
      requeueWithoutPenalty = true;
      failure = null;
      failureCategory = 'interrupted';
    } else {
      failure = 'unavailable';
      failureCategory = 'provider_unavailable';
    }
  }

  const finished = await finishClaimedCase(db, claim, now, {
    brief,
    failure,
    failureCategory,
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
    failureCategory: finished.failureCategory,
    modelCallId,
  };
}
