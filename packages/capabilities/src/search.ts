// Plain-language security search over findings, cases, assets and events.
// Signed-in users ask a question in plain language; when model use is on, the worker
// translates the redacted question + closed schema vocabulary via the `search` model profile
// into a strictly Zod-validated filter plan (never raw SQL). When model use is off, unconfigured,
// held, over budget or fails, the desk degrades cleanly to a deterministic keyword fallback.
import {
  ASSET_KINDS,
  CASE_STATUSES,
  CASE_VERDICTS,
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  PanoptesError,
  FINDING_SOURCES,
  FINDING_STATUSES,
  MODEL_CALL_ERRORS,
  MODEL_CALL_STATES,
  MODEL_COST_SOURCES,
  MODEL_PROFILES,
  MODEL_ROUTERS,
  SEARCH_EVENT_RANGE_MAX_DAYS,
  SEARCH_FALLBACK_REASONS,
  SEARCH_MAX_OUTPUT_TOKENS,
  SEARCH_MODES,
  SEARCH_RESULTS_PER_TARGET_DEFAULT,
  SEARCH_RESULTS_PER_TARGET_MAX,
  SEARCH_STATES,
  SEARCH_TARGETS,
  SEVERITIES,
  type ModelProvider,
  type ModelRefusal,
  type ModelRequest,
  type ModelSearchResponse,
  type SearchFallbackReason,
  type SearchMode,
  type SearchPlan,
  buildFallbackSearchPlan,
  modelSearchResponseSchema,
  parseSearchResponse,
  redactCaseText,
  searchModelMessages,
  searchPlanSchema,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  identifierSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { findingObservation } from './dependabot.js';
import { members } from './findings-filter.js';
import { readModelAvailability, runModelCallTracked } from './models.js';

const SEARCH_LEASE_MS = 180_000;
export const SEARCH_MAX_PENDING_PER_ACCOUNT = 2;
export const SEARCH_RATE_LIMIT_MAX = 20;
export const SEARCH_RATE_LIMIT_WINDOW_MS = 15 * 60_000;
export const SEARCH_MAX_ATTEMPTS = 2;

const findingMatchSchema = z.object({
  id: z.guid(),
  title: untrustedTextSchema,
  source: z.enum(FINDING_SOURCES),
  rule_id: identifierSchema,
  status: z.enum(FINDING_STATUSES),
  severity: z.enum(SEVERITIES),
  asset_key: identifierSchema,
  overdue: z.boolean(),
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

const caseMatchSchema = z.object({
  id: z.guid(),
  title: untrustedTextSchema,
  status: z.enum(CASE_STATUSES),
  severity: z.enum(SEVERITIES),
  verdict: z.enum(CASE_VERDICTS),
  alerts: z.int().nonnegative(),
  opened_at: z.date(),
  last_alert_at: z.date(),
});

const assetMatchSchema = z.object({
  id: z.guid(),
  key: identifierSchema,
  kind: z.enum(ASSET_KINDS),
  name: untrustedTextSchema,
  first_seen_at: z.date(),
  last_seen_at: z.date(),
});

const eventMatchSchema = z.object({
  id: z.string(),
  at: z.date(),
  source: z.string(),
  action: z.enum(EVENT_ACTIONS),
  outcome: z.enum(EVENT_OUTCOMES),
  actor_kind: z.enum(EVENT_ACTOR_KINDS),
  actor_id: untrustedTextSchema.nullable(),
  target_kind: z.string().nullable(),
  target_id: untrustedTextSchema.nullable(),
  country: z.string().nullable(),
});

export const searchResultsSchema = z.object({
  findings: z.object({ items: z.array(findingMatchSchema), truncated: z.boolean() }).nullable(),
  cases: z.object({ items: z.array(caseMatchSchema), truncated: z.boolean() }).nullable(),
  assets: z.object({ items: z.array(assetMatchSchema), truncated: z.boolean() }).nullable(),
  events: z.object({ items: z.array(eventMatchSchema), truncated: z.boolean() }).nullable(),
});
export type SearchResults = z.output<typeof searchResultsSchema>;

export const searchProvenanceSchema = z.object({
  model_call_id: z.guid(),
  profile: z.enum(MODEL_PROFILES),
  router: z.enum(MODEL_ROUTERS),
  model_used: z.string().nullable(),
  state: z.enum(MODEL_CALL_STATES),
  cost_micros: z.int().nullable(),
  cost_source: z.enum(MODEL_COST_SOURCES).nullable(),
  tokens_in: z.int().nullable(),
  tokens_out: z.int().nullable(),
  error_class: z.enum(MODEL_CALL_ERRORS).nullable(),
});

const searchDetailSchema = z.object({
  id: z.guid(),
  state: z.enum(SEARCH_STATES),
  mode: z.enum(SEARCH_MODES).nullable(),
  fallback_reason: z.enum(SEARCH_FALLBACK_REASONS).nullable(),
  question: untrustedTextSchema,
  plan: searchPlanSchema.nullable(),
  explanation: untrustedTextSchema.nullable(),
  provenance: searchProvenanceSchema.nullable(),
  results: searchResultsSchema.nullable(),
  created_at: z.date(),
  finished_at: z.date().nullable(),
});

const searchSummarySchema = z.object({
  id: z.guid(),
  state: z.enum(SEARCH_STATES),
  mode: z.enum(SEARCH_MODES).nullable(),
  fallback_reason: z.enum(SEARCH_FALLBACK_REASONS).nullable(),
  question: untrustedTextSchema,
  explanation: untrustedTextSchema.nullable(),
  model_call_id: z.guid().nullable(),
  created_at: z.date(),
  finished_at: z.date().nullable(),
});

const searchRowSchema = z.object({
  id: z.guid(),
  account_id: z.guid(),
  question: z.string(),
  requested_targets: z.array(z.enum(SEARCH_TARGETS)).nullable(),
  requested_limit: z.int(),
  state: z.enum(SEARCH_STATES),
  mode: z.enum(SEARCH_MODES).nullable(),
  fallback_reason: z.enum(SEARCH_FALLBACK_REASONS).nullable(),
  plan: z.unknown().nullable(),
  explanation: z.string().nullable(),
  model_call_id: z.guid().nullable(),
  attempts: z.int().min(0),
  created_at: z.date(),
  started_at: z.date().nullable(),
  finished_at: z.date().nullable(),
});

async function requireActiveAccount(ctx: HandlerCtx, lock: boolean): Promise<string> {
  if (ctx.actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'Sign in with a personal account to run security search.');
  const [account] = await ctx.db<{ id: string }[]>`
    select id from accounts where id=${ctx.actor.id} and disabled_at is null
    ${lock ? ctx.db`for update` : ctx.db``}`;
  if (!account) throw new PanoptesError('forbidden', 'An active account is required.');
  return account.id;
}

/**
 * Requires every whitespace-separated word of a plan's `q` to match a record, in any order and in
 * any of the fields `matches` compares. Words are bound as literal text, never as patterns.
 */
function everyWord(
  db: TransactionSql,
  q: string | null | undefined,
  matches: (word: string) => ReturnType<TransactionSql>
) {
  const words = [...new Set((q ?? '').split(/\s+/).filter((word) => word !== ''))];
  return words.reduce((all, word) => db`${all} and (${matches(word)})`, db``);
}

/**
 * Executes a strictly validated read-only SearchPlan against findings, cases, assets and events.
 * Every filter is bound through parameterized SQL; no raw SQL string is ever accepted or built.
 */
export async function executeSearchPlan(
  db: TransactionSql,
  plan: SearchPlan,
  now: Date
): Promise<SearchResults> {
  const checked = searchPlanSchema.parse(plan);
  const limit = checked.limit_per_target;

  let findings: SearchResults['findings'] = null;
  if (checked.targets.includes('findings')) {
    const f = checked.findings;
    const filter = {
      ...(f?.severity && f.severity.length > 0 ? { severity: f.severity } : {}),
      ...(f?.status && f.status.length > 0 ? { status: f.status } : {}),
      ...(f?.source ? { source: f.source } : {}),
      ...(f?.overdue !== null && f?.overdue !== undefined ? { overdue: f.overdue } : {}),
      ...(f?.repo ? { repo: f.repo } : {}),
      ...(f?.asset_key ? { asset_key: f.asset_key } : {}),
    };
    const rank = db`array_position(${SEVERITIES}::text[],f.severity)`;
    const seen = db`coalesce(observation.seen_at,f.last_seen_at)`;
    const rows = await db`select f.id,f.title,f.source,f.rule_id,f.status,f.severity,
      a.key as asset_key,coalesce(t.due_at<${now},false) as overdue,
      f.first_seen_at,${seen} as last_seen_at
      ${members(db, filter, now, false, findingObservation(db))}
      ${everyWord(
        db,
        f?.q,
        (word) => db`strpos(lower(f.title),lower(${word}))>0
          or strpos(lower(f.rule_id),lower(${word}))>0
          or strpos(lower(a.key),lower(${word}))>0`
      )}
      order by ${rank} desc,f.last_seen_at desc,f.id desc limit ${limit + 1}`;
    findings = {
      truncated: rows.length > limit,
      items: rows.slice(0, limit).map((row) =>
        findingMatchSchema.parse({
          ...row,
          title: untrusted(z.string().parse(row.title)),
        })
      ),
    };
  }

  let cases: SearchResults['cases'] = null;
  if (checked.targets.includes('cases')) {
    const c = checked.cases;
    const levels = c?.severity && c.severity.length > 0 ? c.severity : null;
    const rows = await db`select c.id,c.title,c.status,c.severity,c.verdict,
      (select count(*)::int from alerts a where a.case_id=c.id) as alerts,
      c.opened_at,c.last_alert_at
      from cases c
      where true
        ${c?.status ? db`and c.status=${c.status}` : db``}
        ${levels ? db`and c.severity=any(${levels}::text[])` : db``}
        ${c?.verdict ? db`and c.verdict=${c.verdict}` : db``}
        ${everyWord(
          db,
          c?.q,
          (word) => db`strpos(lower(c.title),lower(${word}))>0 or c.id::text=lower(${word})`
        )}
      order by c.last_alert_at desc,c.id desc limit ${limit + 1}`;
    cases = {
      truncated: rows.length > limit,
      items: rows.slice(0, limit).map((row) =>
        caseMatchSchema.parse({
          ...row,
          title: untrusted(z.string().parse(row.title)),
        })
      ),
    };
  }

  let assets: SearchResults['assets'] = null;
  if (checked.targets.includes('assets')) {
    const a = checked.assets;
    const kinds = a?.kind && a.kind.length > 0 ? a.kind : null;
    const rows = await db`select a.id,a.key,a.kind,a.name,a.first_seen_at,a.last_seen_at
      from assets a left join assets p on a.parent_id=p.id
      where a.retired_at is null
        ${kinds ? db`and a.kind=any(${kinds}::text[])` : db``}
        ${a?.parent_key ? db`and p.key=${a.parent_key}` : db``}
        ${everyWord(
          db,
          a?.q,
          (word) => db`strpos(lower(a.name),lower(${word}))>0
            or strpos(lower(a.key),lower(${word}))>0`
        )}
      order by a.last_seen_at desc,a.key asc limit ${limit + 1}`;
    assets = {
      truncated: rows.length > limit,
      items: rows.slice(0, limit).map((row) =>
        assetMatchSchema.parse({
          ...row,
          name: untrusted(z.string().parse(row.name)),
        })
      ),
    };
  }

  let events: SearchResults['events'] = null;
  if (checked.targets.includes('events')) {
    const e = checked.events;
    const actions = e?.action && e.action.length > 0 ? e.action : null;
    const maxSpanMs = SEARCH_EVENT_RANGE_MAX_DAYS * 86_400_000;
    const parsedUntil = e?.until ? new Date(e.until) : null;
    const anchor = parsedUntil && !Number.isNaN(parsedUntil.getTime()) ? parsedUntil : now;
    const floorSince = new Date(anchor.getTime() - maxSpanMs);
    const parsedSince = e?.since ? new Date(e.since) : null;
    const effectiveSince =
      parsedSince &&
      !Number.isNaN(parsedSince.getTime()) &&
      parsedSince.getTime() > floorSince.getTime()
        ? parsedSince
        : floorSince;
    const rows = await db`select id::text as id,at,source,action,outcome,
      actor_kind,actor_id,target_kind,target_id,country
      from events
      where at>=${effectiveSince}::timestamptz
        ${actions ? db`and action=any(${actions}::text[])` : db``}
        ${e?.actor_kind ? db`and actor_kind=${e.actor_kind}` : db``}
        ${e?.outcome ? db`and outcome=${e.outcome}` : db``}
        ${e?.source ? db`and source=${e.source}` : db``}
        ${parsedUntil && !Number.isNaN(parsedUntil.getTime()) ? db`and at<${parsedUntil}::timestamptz` : db``}
      order by at desc,id desc limit ${limit + 1}`;
    events = {
      truncated: rows.length > limit,
      items: rows.slice(0, limit).map((row) =>
        eventMatchSchema.parse({
          ...row,
          actor_id: row.actor_id === null ? null : untrusted(z.string().parse(row.actor_id)),
          target_id: row.target_id === null ? null : untrusted(z.string().parse(row.target_id)),
        })
      ),
    };
  }

  return { findings, cases, assets, events };
}

async function readProvenance(
  db: TransactionSql,
  modelCallId: string | null
): Promise<z.output<typeof searchProvenanceSchema> | null> {
  if (modelCallId === null) return null;
  const [row] = await db`
    select id as model_call_id,profile,router,model_used,state,
      cost_micros,cost_source,tokens_in,tokens_out,error_class
    from model_calls where id=${modelCallId}`;
  return row ? searchProvenanceSchema.parse(row) : null;
}

function hasReadableQuestion(question: string): boolean {
  const redacted = redactCaseText(question);
  return /[a-z0-9]/i.test(redacted.replaceAll('[redacted]', ''));
}

export const searchAsk = defineCapability({
  name: 'search.ask',
  title: 'Ask a plain-language security search',
  description:
    'Accepts a plain-language question from a signed-in user and produces grounded read-only ' +
    'results across findings, cases, assets and events. When model use is enabled and a key ' +
    'is present, queues the redacted question and closed schema vocabulary for the worker to ' +
    'plan through the search profile (poll search.get for completion). When model use is off, ' +
    'unconfigured, held or over budget, degrades immediately to a clearly labeled deterministic ' +
    'keyword fallback without calling any model.',
  scope: 'read',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    question: storedTextSchema(1, 500).refine(
      (value) => value.trim().length > 0,
      'enter a security question'
    ),
    targets: z
      .array(z.enum(SEARCH_TARGETS))
      .min(1)
      .max(SEARCH_TARGETS.length)
      .refine((items) => new Set(items).size === items.length, 'name each target once')
      .optional(),
    limit: z
      .int()
      .min(1)
      .max(SEARCH_RESULTS_PER_TARGET_MAX)
      .default(SEARCH_RESULTS_PER_TARGET_DEFAULT),
  }),
  output: searchDetailSchema,
  async handler(ctx, input) {
    const accountId = await requireActiveAccount(ctx, true);
    const now = ctx.now();
    const windowStart = new Date(now.getTime() - SEARCH_RATE_LIMIT_WINDOW_MS);
    const [limits] = await ctx.db<{ pending: number; recent: number }[]>`
      select
        count(*) filter (where state in ('queued', 'running'))::int as pending,
        count(*) filter (where created_at >= ${windowStart})::int as recent
      from security_searches
      where account_id = ${accountId}
        and (state in ('queued', 'running') or created_at >= ${windowStart})`;
    if (
      (limits?.pending ?? 0) >= SEARCH_MAX_PENDING_PER_ACCOUNT ||
      (limits?.recent ?? 0) >= SEARCH_RATE_LIMIT_MAX
    ) {
      throw new PanoptesError(
        'rate_limited',
        'Too many security searches in progress or requested recently. Wait a moment and try again.'
      );
    }
    const question = input.question.trim();
    const targets = input.targets ?? null;

    const availability = await readModelAvailability(
      ctx.db,
      'search',
      now,
      SEARCH_MAX_OUTPUT_TOKENS,
      undefined,
      0,
      { env: ctx.env }
    );
    const immediateFallbackReason: SearchFallbackReason | null = !availability.ready
      ? (availability.reason ?? 'switched_off')
      : !hasReadableQuestion(question)
        ? 'invalid_output'
        : null;

    if (immediateFallbackReason !== null) {
      const { plan, explanation } = buildFallbackSearchPlan(question, {
        targets,
        limit: input.limit,
        now,
        reason: immediateFallbackReason,
      });
      const [created] = await ctx.db<{ id: string }[]>`
        insert into security_searches
          (account_id,question,requested_targets,requested_limit,state,mode,fallback_reason,
           plan,explanation,model_call_id,created_at,started_at,finished_at)
        values (${accountId},${question},${targets},${input.limit},'done','fallback',
          ${immediateFallbackReason},${ctx.db.json(plan)},${explanation},null,${now},${now},${now})
        returning id`;
      if (!created) throw new PanoptesError('internal', 'internal error');
      const results = await executeSearchPlan(ctx.db, plan, now);
      return {
        id: created.id,
        state: 'done' as const,
        mode: 'fallback' as const,
        fallback_reason: immediateFallbackReason,
        question: untrusted(question),
        plan,
        explanation: untrusted(explanation),
        provenance: null,
        results,
        created_at: now,
        finished_at: now,
      };
    }

    const [created] = await ctx.db<{ id: string }[]>`
      insert into security_searches
        (account_id,question,requested_targets,requested_limit,state,created_at)
      values (${accountId},${question},${targets},${input.limit},'queued',${now})
      returning id`;
    if (!created) throw new PanoptesError('internal', 'internal error');
    return {
      id: created.id,
      state: 'queued' as const,
      mode: null,
      fallback_reason: null,
      question: untrusted(question),
      plan: null,
      explanation: null,
      provenance: null,
      results: null,
      created_at: now,
      finished_at: null,
    };
  },
});

export const searchGet = defineCapability({
  name: 'search.get',
  title: 'Read a security search result',
  description:
    'Reads one plain-language security search owned by the signed-in account. Once planned, ' +
    'executes the validated read-only filter plan live against findings, cases, assets and ' +
    'events and returns grounded records, the query explanation and model call provenance.',
  scope: 'read',
  write: false,
  accountOnly: true,
  mcp: false,
  repeatableRead: true,
  input: z.strictObject({ id: z.guid() }),
  output: searchDetailSchema,
  async handler(ctx, input) {
    const accountId = await requireActiveAccount(ctx, false);
    const [raw] = await ctx.db`
      select * from security_searches where id=${input.id} and account_id=${accountId}`;
    if (!raw) throw new PanoptesError('not_found', 'no matching search');
    const row = searchRowSchema.parse(raw);
    const plan =
      row.state === 'done' && row.plan !== null ? searchPlanSchema.parse(row.plan) : null;
    const results = plan ? await executeSearchPlan(ctx.db, plan, ctx.now()) : null;
    const provenance = await readProvenance(ctx.db, row.model_call_id);
    return {
      id: row.id,
      state: row.state,
      mode: row.mode,
      fallback_reason: row.fallback_reason,
      question: untrusted(row.question),
      plan,
      explanation: row.explanation === null ? null : untrusted(row.explanation),
      provenance,
      results,
      created_at: row.created_at,
      finished_at: row.finished_at,
    };
  },
});

const searchListCursor = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

export const searchList = defineCapability({
  name: 'search.list',
  title: 'List security searches',
  description:
    'Lists recent plain-language security searches for the signed-in account, newest first, ' +
    'including state, planning mode, fallback reason and linked model call id.',
  scope: 'read',
  write: false,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    limit: pageLimitSchema,
    cursor: searchListCursor.optional(),
  }),
  output: pageSchema(searchSummarySchema),
  async handler(ctx, input) {
    const accountId = await requireActiveAccount(ctx, false);
    const { db } = ctx;
    const rows = await db`
      select id,state,mode,fallback_reason,question,explanation,model_call_id,created_at,finished_at,
        to_char(created_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
      from security_searches
      where account_id=${accountId}
        ${input.cursor ? db`and (created_at,id)<(${input.cursor[0]}::timestamptz,${input.cursor[1]}::uuid)` : db``}
      order by created_at desc,id desc limit ${input.limit + 1}`;
    const rowWithStamp = searchRowSchema
      .pick({
        id: true,
        state: true,
        mode: true,
        fallback_reason: true,
        question: true,
        explanation: true,
        model_call_id: true,
        created_at: true,
        finished_at: true,
      })
      .extend({ stamp: z.string() });
    const parsed = rows.map((row) => rowWithStamp.parse(row));
    return pageFrom(
      parsed,
      input.limit,
      (entry) =>
        searchSummarySchema.parse({
          id: entry.id,
          state: entry.state,
          mode: entry.mode,
          fallback_reason: entry.fallback_reason,
          question: untrusted(entry.question),
          explanation: entry.explanation === null ? null : untrusted(entry.explanation),
          model_call_id: entry.model_call_id,
          created_at: entry.created_at,
          finished_at: entry.finished_at,
        }),
      (entry) => [entry.stamp, entry.id]
    );
  },
});

function fallbackReasonFromRefusal(refusal: ModelRefusal): SearchFallbackReason {
  switch (refusal.kind) {
    case 'disabled':
      return refusal.reason;
    case 'key_missing':
      return 'key_missing';
    case 'budget_exceeded':
      return 'budget_exceeded';
    case 'per_call_cap':
      return 'per_call_cap';
    case 'provider_error':
      return 'provider_error';
    case 'invalid_output':
      return 'invalid_output';
  }
}

export interface ProcessSearchOptions {
  readonly db: Sql;
  readonly provider: ModelProvider;
  readonly zdrEnforced?: boolean;
  readonly now?: () => Date;
  readonly signal?: AbortSignal;
}

export type ProcessSearchResult =
  | { readonly ran: false }
  | {
      readonly ran: true;
      readonly id: string;
      readonly mode: SearchMode;
      readonly fallbackReason: SearchFallbackReason | null;
      readonly modelCallId: string | null;
    };

/**
 * Claims at most one queued (or lease-expired running) plain-language security search, plans it
 * via the `search` model profile through the spend ledger outside any DB transaction, strictly
 * validates the structured filter plan and stores the final plan or deterministic fallback.
 */
export async function processNextSecuritySearch(
  options: ProcessSearchOptions
): Promise<ProcessSearchResult> {
  const { db, provider, signal } = options;
  const now = options.now ?? (() => new Date());
  if (signal?.aborted) return { ran: false };

  const startedAt = now();
  const staleBefore = new Date(startedAt.getTime() - SEARCH_LEASE_MS);
  const claimed = await db.begin('isolation level read committed', async (tx) => {
    const [row] = await tx`
      select * from security_searches
      where state='queued' or (state='running' and started_at<${staleBefore})
      order by created_at,id limit 1 for update skip locked`;
    if (!row) return null;
    const [updated] = await tx`
      update security_searches
      set state='running', started_at=${startedAt}, attempts=attempts+1
      where id=${z.guid().parse(row.id)}
      returning *`;
    return updated ? searchRowSchema.parse(updated) : null;
  });
  if (!claimed) return { ran: false };

  const promptOptions = {
    targets: claimed.requested_targets,
    limit: claimed.requested_limit,
    now: startedAt,
  };

  const completeWithFallback = async (
    reason: SearchFallbackReason,
    callId: string | null
  ): Promise<ProcessSearchResult> => {
    const fallback = buildFallbackSearchPlan(claimed.question, {
      ...promptOptions,
      now: now(),
      reason,
    });
    const finishedAt = now();
    await db`update security_searches
      set state='done',mode='fallback',fallback_reason=${reason},
        plan=${db.json(fallback.plan)},explanation=${fallback.explanation},
        model_call_id=${callId},finished_at=${finishedAt}
      where id=${claimed.id} and state='running' and started_at=${startedAt}`;
    return {
      ran: true,
      id: claimed.id,
      mode: 'fallback',
      fallbackReason: reason,
      modelCallId: callId,
    };
  };

  if (claimed.attempts > SEARCH_MAX_ATTEMPTS) {
    return completeWithFallback('provider_error', claimed.model_call_id);
  }
  if (options.zdrEnforced === false) {
    return completeWithFallback('zdr_not_enforced', null);
  }

  let mode: SearchMode = 'fallback';
  let fallbackReason: SearchFallbackReason | null;
  let plan: SearchPlan;
  let explanation: string;
  let modelCallId: string | null = null;

  const request: ModelRequest<ModelSearchResponse> = {
    profile: 'search',
    purpose: 'search:' + claimed.id,
    messages: searchModelMessages(claimed.question, promptOptions),
    output: { name: 'security_search_plan', schema: modelSearchResponseSchema },
    maxOutputTokens: SEARCH_MAX_OUTPUT_TOKENS,
  };

  try {
    const execution = await runModelCallTracked({
      db,
      provider,
      request,
      actor: { kind: 'account', id: claimed.account_id, scopes: ['read'] },
      now,
      ...(signal ? { signal } : {}),
    });
    modelCallId = execution.callId;

    if (
      signal?.aborted &&
      !execution.outcome.ok &&
      execution.outcome.refusal.kind === 'provider_error' &&
      execution.outcome.refusal.class === 'aborted'
    ) {
      const unsent = !execution.outcome.charge.sent;
      await db`
        update security_searches
        set state='queued',
            started_at=null,
            attempts=case when ${unsent} then greatest(attempts - 1, 0) else attempts end
        where id=${claimed.id} and state='running' and started_at=${startedAt}`;
      return { ran: false };
    }

    if (execution.outcome.ok && execution.outcome.result.output.kind === 'object') {
      try {
        const validated = parseSearchResponse(execution.outcome.result.output.value.data, {
          ...promptOptions,
          now: now(),
        });
        mode = 'model';
        fallbackReason = null;
        plan = validated.plan;
        explanation = validated.explanation;
      } catch {
        fallbackReason = 'invalid_output';
        const fallback = buildFallbackSearchPlan(claimed.question, {
          ...promptOptions,
          now: now(),
          reason: fallbackReason,
        });
        plan = fallback.plan;
        explanation = fallback.explanation;
      }
    } else {
      fallbackReason = execution.outcome.ok
        ? 'invalid_output'
        : fallbackReasonFromRefusal(execution.outcome.refusal);
      const fallback = buildFallbackSearchPlan(claimed.question, {
        ...promptOptions,
        now: now(),
        reason: fallbackReason,
      });
      plan = fallback.plan;
      explanation = fallback.explanation;
    }

    const finishedAt = now();
    await db`update security_searches
      set state='done',mode=${mode},fallback_reason=${fallbackReason},
        plan=${db.json(plan)},explanation=${explanation},
        model_call_id=${modelCallId},finished_at=${finishedAt}
      where id=${claimed.id} and state='running' and started_at=${startedAt}`;

    return { ran: true, id: claimed.id, mode, fallbackReason, modelCallId };
  } catch {
    if (signal?.aborted) {
      await db`
        update security_searches
        set state='queued', started_at=null, attempts=greatest(attempts - 1, 0)
        where id=${claimed.id} and state='running' and started_at=${startedAt}`.catch(
        () => undefined
      );
      return { ran: false };
    }
    return completeWithFallback('provider_error', modelCallId);
  }
}

export const searchCapabilities = [searchAsk, searchGet, searchList] as const;
