// Two-step repository finding retirement: repos.retirement_preview (read-only, MCP + REST) and
// repos.retire_findings (signed-in administrator write, REST + UI only).
//
// Stopping a watch (`repos.remove`) stays strictly separate from closing work. Retiring a
// decommissioned repository's findings transitions ONLY active findings (`open`, `triaged`,
// `awaiting_promotion`) to `retired` (never `fixed`), catches linked and detached PR assets even
// after watch removal, verifies `expected_scope_digest` under row lock against drift, and supports
// idempotent retries via `idempotency_key`.

import {
  FINDING_SOURCES,
  type FindingStatus,
  PanoptesError,
  SEVERITIES,
  type Severity,
  repoRetirementRunRow,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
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
  storedTextSchema,
} from './define.js';
import {
  ACTIVE_FINDING_STATUSES,
  computeRetirementScopeDigest,
  isActiveFindingStatus,
  parsePullAssetNumber,
  repoScopeSql,
} from './repo-scope.js';
import { repoNameSchema } from './repos.js';

const count = z.int().min(0);
const sha256Hex = z
  .string()
  .regex(/^[0-9a-f]{64}$/, 'Provide the 64-character lowercase hex scope_digest from preview.');

const OVERDUE_IDS_LIMIT = 500;
const LINKED_PULLS_LIMIT = 500;

function hasAsciiControl(value: string): boolean {
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) return true;
  }
  return false;
}

const retirementReasonSchema = storedTextSchema(8, 500).refine(
  (value) => value.trim().length >= 8,
  'Provide a decommission reason of at least 8 non-space characters.'
);

const idempotencyKeySchema = storedTextSchema(8, 128).refine(
  (value) => value === value.trim() && value.length >= 8 && !hasAsciiControl(value),
  'Use an idempotency_key of 8 to 128 printable characters without leading or trailing spaces.'
);

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

const previewCursorSchema = cursorSchema(
  z.tuple([z.enum(SEVERITIES), cursorTimePart, cursorUuidPart])
);

const previewItemSchema = z.object({
  id: z.guid(),
  title: untrustedTextSchema,
  severity: z.enum(SEVERITIES),
  status: z.enum(ACTIVE_FINDING_STATUSES),
  asset_key: identifierSchema,
  overdue: z.boolean(),
  due_at: z.date().nullable(),
  source: z.enum(FINDING_SOURCES),
  rule_id: identifierSchema,
});

const linkedPullSummarySchema = z.object({
  asset_key: identifierSchema,
  pull_number: z.int().nonnegative().nullable(),
  detached: z.boolean(),
  active_count: count,
  overdue_count: count,
});

const severityCountsSchema = z.object({
  critical: count,
  high: count,
  medium: count,
  low: count,
  info: count,
});

export const reposRetirementPreview = defineCapability({
  name: 'repos.retirement_preview',
  title: 'Preview repository finding retirement',
  description:
    'Read-only preview of active findings in an exact repository scope (including linked and detached pull request assets when include_pulls is true), even after the repository watch was removed. Returns exact active, PR, detached PR, overdue, and already-closed counts, severity breakdown, linked pull request summaries, paginated active findings, and a deterministic SHA-256 scope_digest over all matching active finding IDs for drift-checked retirement via repos.retire_findings. Titles are untrusted.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    repo: repoNameSchema,
    include_pulls: z.boolean().default(true),
    limit: pageLimitSchema,
    cursor: previewCursorSchema.optional(),
  }),
  output: z.object({
    repo: repoNameSchema,
    watched: z.boolean(),
    watch_enabled: z.boolean().nullable(),
    include_pulls: z.boolean(),
    counts: z.object({
      repo_active: count,
      pull_active: count,
      detached_pull_active: count,
      total_active: count,
      overdue_active: count,
      already_closed: count,
      already_retired: count,
    }),
    by_severity: severityCountsSchema,
    linked_pulls: z.array(linkedPullSummarySchema),
    overdue_finding_ids: z.array(z.guid()),
    overdue_truncated: z.boolean(),
    items: z.array(previewItemSchema),
    next_cursor: z.string().nullable(),
    scope_digest: sha256Hex,
  }),
  async handler({ db, now }, input) {
    const at = now();
    const [watch] = await db<{ enabled: boolean }[]>`
      select enabled from repos where name = ${input.repo}`;

    const scopedRows = await db<
      {
        id: string;
        status: FindingStatus;
        severity: Severity;
        asset_key: string;
        asset_kind: string;
        detached: boolean;
        due_at: Date | null;
        overdue: boolean;
      }[]
    >`
      select
        f.id,
        f.status,
        f.severity,
        a.key as asset_key,
        a.kind as asset_kind,
        (parent.id is null) as detached,
        t.due_at,
        coalesce(t.due_at < ${at}, false) as overdue
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      join lateral (
        select due_at from workflow_tickets where kind = 'finding' and id = f.id limit 1
      ) t on true
      where ${repoScopeSql(db, input.repo, input.include_pulls)}
      order by f.id`;

    let repoActive = 0;
    let pullActive = 0;
    let detachedPullActive = 0;
    let overdueActive = 0;
    let alreadyClosed = 0;
    let alreadyRetired = 0;
    const bySeverity: Record<Severity, number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
    };
    const activeIds: string[] = [];
    const overdueEntries: { id: string; dueAtMs: number }[] = [];
    const pullMap = new Map<
      string,
      {
        asset_key: string;
        pull_number: number | null;
        detached: boolean;
        active_count: number;
        overdue_count: number;
      }
    >();

    for (const row of scopedRows) {
      if (!isActiveFindingStatus(row.status)) {
        alreadyClosed += 1;
        if (row.status === 'retired') alreadyRetired += 1;
        continue;
      }
      activeIds.push(row.id);
      bySeverity[row.severity] += 1;
      if (row.overdue) {
        overdueActive += 1;
        overdueEntries.push({
          id: row.id,
          dueAtMs: row.due_at === null ? Number.MAX_SAFE_INTEGER : row.due_at.getTime(),
        });
      }
      if (row.asset_kind === 'pull_request') {
        pullActive += 1;
        if (row.detached) detachedPullActive += 1;
        const existing = pullMap.get(row.asset_key);
        if (existing) {
          existing.active_count += 1;
          if (row.overdue) existing.overdue_count += 1;
        } else {
          pullMap.set(row.asset_key, {
            asset_key: row.asset_key,
            pull_number: parsePullAssetNumber(row.asset_key, input.repo),
            detached: row.detached,
            active_count: 1,
            overdue_count: row.overdue ? 1 : 0,
          });
        }
      } else {
        repoActive += 1;
      }
    }

    overdueEntries.sort((a, b) => a.dueAtMs - b.dueAtMs || a.id.localeCompare(b.id));
    const overdueFindingIds = overdueEntries.slice(0, OVERDUE_IDS_LIMIT).map((entry) => entry.id);
    const overdueTruncated = overdueEntries.length > OVERDUE_IDS_LIMIT;

    const linkedPulls = [...pullMap.values()]
      .sort((a, b) => {
        if (a.pull_number !== null && b.pull_number !== null && a.pull_number !== b.pull_number) {
          return a.pull_number - b.pull_number;
        }
        if (a.pull_number !== null && b.pull_number === null) return -1;
        if (a.pull_number === null && b.pull_number !== null) return 1;
        return a.asset_key.localeCompare(b.asset_key);
      })
      .slice(0, LINKED_PULLS_LIMIT);

    const scopeDigest = computeRetirementScopeDigest(input.repo, input.include_pulls, activeIds);

    const rank = db`array_position(${SEVERITIES}::text[], f.severity)`;
    const after = input.cursor;
    const pageRows = await db`
      select
        f.id,
        f.title,
        f.severity,
        f.status,
        f.source,
        f.rule_id,
        a.key as asset_key,
        t.due_at,
        coalesce(t.due_at < ${at}, false) as overdue,
        to_char(f.last_seen_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as position_time
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      join lateral (
        select due_at from workflow_tickets where kind = 'finding' and id = f.id limit 1
      ) t on true
      where ${repoScopeSql(db, input.repo, input.include_pulls)}
        and f.status in ('open', 'triaged', 'awaiting_promotion')
        ${
          after
            ? db`and (${rank}, f.last_seen_at, f.id) < (${SEVERITIES.indexOf(after[0]) + 1}::int, ${after[1]}::timestamptz, ${after[2]}::uuid)`
            : db``
        }
      order by ${rank} desc, f.last_seen_at desc, f.id desc
      limit ${input.limit + 1}`;

    const page = pageFrom(
      pageRows,
      input.limit,
      (row) => previewItemSchema.parse({ ...row, title: untrusted(z.string().parse(row.title)) }),
      (row) => [
        z.string().parse(row.severity),
        z.string().parse(row.position_time),
        z.guid().parse(row.id),
      ]
    );

    return {
      repo: input.repo,
      watched: watch !== undefined,
      watch_enabled: watch === undefined ? null : watch.enabled,
      include_pulls: input.include_pulls,
      counts: {
        repo_active: repoActive,
        pull_active: pullActive,
        detached_pull_active: detachedPullActive,
        total_active: activeIds.length,
        overdue_active: overdueActive,
        already_closed: alreadyClosed,
        already_retired: alreadyRetired,
      },
      by_severity: bySeverity,
      linked_pulls: linkedPulls,
      overdue_finding_ids: overdueFindingIds,
      overdue_truncated: overdueTruncated,
      items: page.items,
      next_cursor: page.next_cursor,
      scope_digest: scopeDigest,
    };
  },
});

export const reposRetireFindings = defineCapability({
  name: 'repos.retire_findings',
  title: 'Retire repository findings',
  description:
    'Atomically transitions all active findings (open, triaged, awaiting_promotion) in an exact repository scope (including linked and detached pull requests when include_pulls is true) to retired, never fixed. Leaves already-closed findings untouched, rejects drift if expected_scope_digest does not match the locked active set, supports idempotent retries via idempotency_key, records per-finding comments and a repo_retirement_runs audit row, and does not alter repository watch settings. Requires a signed-in active administrator session.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    repo: repoNameSchema,
    include_pulls: z.boolean().default(true),
    reason: retirementReasonSchema,
    expected_scope_digest: sha256Hex,
    idempotency_key: idempotencyKeySchema.optional(),
  }),
  output: z.object({
    run_id: z.guid(),
    repo: repoNameSchema,
    include_pulls: z.boolean(),
    replayed: z.boolean(),
    retired_count: count,
    skipped_already_closed: count,
    retired_finding_ids: z.array(z.guid()),
    scope_digest: sha256Hex,
    reason: untrustedTextSchema,
    retired_at: z.date(),
  }),
  async handler(ctx, input) {
    const actorAccountId = await requireActiveAdmin(ctx);
    const { db } = ctx;
    const trimmedReason = input.reason.trim();

    // Serialize concurrent retirements for the same repository so idempotency checks and
    // row locks observe one linear order.
    await db`select pg_advisory_xact_lock(hashtextextended(${'repos.retire:' + input.repo}, 0))`;

    if (input.idempotency_key !== undefined) {
      const [existing] = await db`
        select * from repo_retirement_runs
        where repo_name = ${input.repo} and idempotency_key = ${input.idempotency_key}`;
      if (existing) {
        const parsed = repoRetirementRunRow.parse(existing);
        if (
          parsed.include_pulls !== input.include_pulls ||
          parsed.scope_digest !== input.expected_scope_digest ||
          parsed.reason !== trimmedReason
        ) {
          throw new PanoptesError(
            'conflict',
            'This idempotency_key was already used for this repository with different retirement parameters.'
          );
        }
        return {
          run_id: parsed.id,
          repo: parsed.repo_name,
          include_pulls: parsed.include_pulls,
          replayed: true,
          retired_count: parsed.retired_count,
          skipped_already_closed: parsed.skipped_already_closed,
          retired_finding_ids: parsed.retired_finding_ids,
          scope_digest: parsed.scope_digest,
          reason: untrusted(parsed.reason),
          retired_at: parsed.created_at,
        };
      }
    }

    const locked = await db<{ id: string; status: FindingStatus }[]>`
      select f.id, f.status
      from findings f
      join assets a on a.id = f.asset_id
      left join assets parent on parent.id = a.parent_id and parent.kind = 'repo'
      where ${repoScopeSql(db, input.repo, input.include_pulls)}
      order by f.id
      for update of f`;

    const activeIds: string[] = [];
    let skippedAlreadyClosed = 0;
    for (const row of locked) {
      if (isActiveFindingStatus(row.status)) activeIds.push(row.id);
      else skippedAlreadyClosed += 1;
    }
    const sortedActiveIds = [...activeIds].sort();
    const currentDigest = computeRetirementScopeDigest(
      input.repo,
      input.include_pulls,
      sortedActiveIds
    );

    if (currentDigest !== input.expected_scope_digest) {
      throw new PanoptesError(
        'conflict',
        `Active finding scope drifted since preview (${sortedActiveIds.length} active findings currently match ${input.repo}); re-run repos.retirement_preview before retiring.`
      );
    }

    const now = ctx.now();
    if (sortedActiveIds.length > 0) {
      const updated = await db<{ id: string }[]>`
        update findings
        set status = 'retired',
            resolved_at = ${now},
            suppressed_reason = ${trimmedReason},
            false_positive_severity = null,
            evidence = case
              when evidence is not null then evidence - 'suppressed_by'
              else evidence
            end
        where id = any(${sortedActiveIds}::uuid[])
          and status in ('open', 'triaged', 'awaiting_promotion')
        returning id`;
      if (updated.length !== sortedActiveIds.length) {
        throw new PanoptesError(
          'conflict',
          'Active finding scope changed during retirement; re-run repos.retirement_preview.'
        );
      }

      const scopeLabel = input.include_pulls
        ? `repository ${input.repo} (including pull requests)`
        : `repository ${input.repo} (repository only)`;
      const commentBody = `retired (${scopeLabel}) - ${trimmedReason}`;
      await db`
        insert into finding_comments (finding_id, author_kind, author_id, body, created_at)
        select id, 'account', ${actorAccountId}::uuid, ${commentBody}, ${now}::timestamptz
        from findings
        where id = any(${sortedActiveIds}::uuid[])`;
    }

    const [saved] = await db`
      insert into repo_retirement_runs (
        repo_name,
        include_pulls,
        idempotency_key,
        scope_digest,
        reason,
        actor_account_id,
        retired_count,
        skipped_already_closed,
        retired_finding_ids,
        created_at
      )
      values (
        ${input.repo},
        ${input.include_pulls},
        ${input.idempotency_key ?? null},
        ${currentDigest},
        ${trimmedReason},
        ${actorAccountId}::uuid,
        ${sortedActiveIds.length},
        ${skippedAlreadyClosed},
        ${sortedActiveIds}::uuid[],
        ${now}
      )
      returning *`;
    const run = repoRetirementRunRow.parse(saved);

    return {
      run_id: run.id,
      repo: run.repo_name,
      include_pulls: run.include_pulls,
      replayed: false,
      retired_count: run.retired_count,
      skipped_already_closed: run.skipped_already_closed,
      retired_finding_ids: run.retired_finding_ids,
      scope_digest: run.scope_digest,
      reason: untrusted(run.reason),
      retired_at: run.created_at,
    };
  },
});

export const reposRetirementCapabilities = [reposRetirementPreview, reposRetireFindings] as const;
