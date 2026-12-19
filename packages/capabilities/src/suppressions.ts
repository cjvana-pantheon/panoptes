// Workspace finding suppression and auto-triage capabilities (`suppressions.*`).
// Administrators preview candidate matches (receiving a short-lived HMAC stamp bound to caller
// and normalized draft), activate scoped rules with mandatory expiry (<= 365 days), list active
// and expired rules, and soft-revoke rules with full audit_log coverage.

import { createHmac, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  PanoptesError,
  FINDING_SOURCES,
  SEVERITIES,
  SUPPRESSION_MAX_DAYS,
  type SuppressionDraft,
  type SuppressionTargetSeverity,
  findingSuppressionFromRow,
  findingSuppressionSchema,
  suppressionCreateSchema,
  suppressionDraftSchema,
  suppressionPreviewSchema,
  suppressionRevokeSchema,
  untrusted,
} from '@panoptes/core';
import { z } from 'zod';
import {
  type Actor,
  CURSOR_TIME_FORMAT,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { matchesSuppressionRule } from './suppressions-match.js';

const PREVIEW_TTL_MS = 600_000;
const ACTIVE_SUPPRESSIONS_MAX = 200;
const PREVIEW_SCAN_LIMIT = 10_000;
const PREVIEW_SAMPLE_MAX = 5;

const salt = randomBytes(32);

interface NormalizedDraft {
  name: string;
  repo_name: string | null;
  source: string | null;
  rule_pattern: string;
  path_glob: string | null;
  action: SuppressionDraft['action'];
  target_severity: SuppressionTargetSeverity | null;
  reason: string;
  expires_days: number;
  allow_critical: boolean;
}

function normalizeDraft(draft: SuppressionDraft): NormalizedDraft {
  return {
    name: draft.name,
    repo_name: draft.repo_name ?? null,
    source: draft.source ?? null,
    rule_pattern: draft.rule_pattern,
    path_glob: draft.path_glob ?? null,
    action: draft.action,
    target_severity: draft.target_severity ?? null,
    reason: draft.reason,
    expires_days: draft.expires_days,
    allow_critical: draft.allow_critical,
  };
}

function isCatchAllRulePattern(pattern: string): boolean {
  const trimmed = pattern.trim();
  return /^[*?:]+$/.test(trimmed) || !/[a-zA-Z0-9]/.test(trimmed);
}

function isCatchAllPathGlob(glob: string | null): boolean {
  if (glob === null) return true;
  const trimmed = glob.trim();
  return trimmed === '' || /^[/*?\\]+$/.test(trimmed);
}

function validateDraftScope(draft: NormalizedDraft): void {
  if (draft.source !== null && !(FINDING_SOURCES as readonly string[]).includes(draft.source)) {
    throw new PanoptesError('invalid_input', 'Choose a valid finding source.');
  }
  const unscopedWildcard =
    isCatchAllRulePattern(draft.rule_pattern) &&
    draft.repo_name === null &&
    draft.source === null &&
    isCatchAllPathGlob(draft.path_glob);
  if (unscopedWildcard) {
    throw new PanoptesError(
      'invalid_input',
      'Narrow a wildcard rule pattern with a repository, source, or non-wildcard path glob.'
    );
  }
  if (draft.expires_days < 1 || draft.expires_days > SUPPRESSION_MAX_DAYS) {
    throw new PanoptesError(
      'invalid_input',
      `Suppression expiry must be between 1 and ${String(SUPPRESSION_MAX_DAYS)} days.`
    );
  }
}

function previewProof(actor: Actor, draft: NormalizedDraft, at: number): string {
  const caller = actor.kind === 'system' ? ['system'] : [actor.kind, actor.id];
  return createHmac('sha256', salt)
    .update(JSON.stringify([caller, at, draft]))
    .digest('hex');
}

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

const openFindingRowSchema = z.object({
  id: z.guid(),
  source: z.string(),
  rule_id: z.string(),
  severity: z.enum(SEVERITIES),
  title: z.string(),
  path: z.string().nullable(),
  asset_key: z.string(),
  asset_kind: z.string(),
  secret_format: z.string().nullable(),
});

export const suppressionsList = defineCapability({
  name: 'suppressions.list',
  title: 'List workspace suppression rules',
  scope: 'admin',
  write: false,
  repeatableRead: true,
  description:
    'Lists workspace finding suppression and auto-triage rules with hit counts and expiry dates. Rule names, patterns, globs and reasons are returned as untrusted text.',
  input: z.strictObject({
    include_revoked: z.boolean().default(false),
    include_expired: z.boolean().default(true),
    repo_name: storedTextSchema(1, 200).optional(),
    limit: pageLimitSchema,
    cursor: cursorSchema(z.tuple([cursorTimePart, cursorUuidPart])).optional(),
  }),
  output: pageSchema(findingSuppressionSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const at = ctx.now();
    const rows = await db`
      select s.*,
             to_char(s.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as pointer
      from finding_suppressions s
      where true
        ${input.include_revoked ? db`` : db`and s.revoked_at is null`}
        ${input.include_expired ? db`` : db`and s.expires_at > ${at}`}
        ${input.repo_name === undefined ? db`` : db`and s.repo_name = ${input.repo_name}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (s.created_at, s.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
        }
      order by s.created_at desc, s.id desc
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => findingSuppressionFromRow(row),
      (row) => [z.string().parse(row.pointer), z.guid().parse(row.id)]
    );
  },
});

export const suppressionsPreview = defineCapability({
  name: 'suppressions.preview',
  title: 'Preview suppression rule matches',
  scope: 'admin',
  write: false,
  repeatableRead: true,
  description:
    'Dry-runs a suppression or auto-triage rule against currently open findings and returns the count, up to five untrusted sample findings, and an HMAC preview stamp valid for ten minutes.',
  input: suppressionDraftSchema,
  output: suppressionPreviewSchema,
  async handler(ctx, rawDraft) {
    if (ctx.actor.kind === 'account') {
      const [account] = await ctx.db<{ id: string; role: string }[]>`
        select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null`;
      if (!account || account.role !== 'admin') {
        throw new PanoptesError('forbidden', 'An active administrator account is required.');
      }
    }
    const draft = normalizeDraft(rawDraft);
    validateDraftScope(draft);
    const { db } = ctx;
    const repoAssetKey =
      draft.repo_name === null
        ? null
        : draft.repo_name.startsWith('repo:')
          ? draft.repo_name
          : `repo:${draft.repo_name}`;
    const rows = await db`
      select f.id,
             f.source,
             f.rule_id,
             f.severity,
             f.title,
             f.location->>'path' as path,
             a.key as asset_key,
             a.kind as asset_kind,
             f.evidence->>'secret_format' as secret_format
      from findings f
      join assets a on a.id = f.asset_id
      where f.status in ('open', 'awaiting_promotion', 'triaged')
        ${draft.source === null ? db`` : db`and f.source = ${draft.source}`}
        ${repoAssetKey === null ? db`` : db`and a.key = ${repoAssetKey}`}
      order by array_position(${SEVERITIES}::text[], f.severity) desc, f.id asc
      limit ${PREVIEW_SCAN_LIMIT}`;

    let count = 0;
    const sample: {
      id: string;
      severity: (typeof SEVERITIES)[number];
      rule_id: string;
      title: ReturnType<typeof untrusted>;
      path: ReturnType<typeof untrusted> | null;
    }[] = [];

    for (const raw of rows) {
      const row = openFindingRowSchema.parse(raw);
      const repoName =
        row.asset_kind === 'repo' && row.asset_key.startsWith('repo:')
          ? row.asset_key.slice('repo:'.length)
          : null;
      if (
        !matchesSuppressionRule(draft, {
          repoName,
          source: row.source,
          ruleId: row.rule_id,
          path: row.path,
          severity: row.severity,
          secretFormat: row.secret_format,
        })
      ) {
        continue;
      }
      count += 1;
      if (sample.length < PREVIEW_SAMPLE_MAX) {
        sample.push({
          id: row.id,
          severity: row.severity,
          rule_id: row.rule_id,
          title: untrusted(row.title),
          path: row.path === null ? null : untrusted(row.path),
        });
      }
    }

    const at = ctx.now().getTime();
    return {
      count,
      stamp: `${String(at)}.${previewProof(ctx.actor, draft, at)}`,
      sample,
    };
  },
});

export const suppressionsCreate = defineCapability({
  name: 'suppressions.create',
  title: 'Create workspace suppression rule',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'Creates a previewed workspace suppression or auto-triage rule with mandatory review expiry (at most 365 days). Critical findings, Stripe live secrets and private key rules stay excluded unless allow_critical is explicitly enabled.',
  input: suppressionCreateSchema,
  output: findingSuppressionSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const { stamp, ...rawDraft } = input;
    const parsedDraft = suppressionDraftSchema.parse(rawDraft);
    const draft = normalizeDraft(parsedDraft);
    validateDraftScope(draft);

    const at = ctx.now();
    const dot = stamp.indexOf('.');
    const issued = Number(stamp.slice(0, dot));
    const expected = previewProof(ctx.actor, draft, issued);
    const provided = stamp.slice(dot + 1);
    if (
      !Number.isSafeInteger(issued) ||
      at.getTime() < issued ||
      at.getTime() - issued >= PREVIEW_TTL_MS ||
      provided.length !== expected.length ||
      !timingSafeEqual(Buffer.from(expected), Buffer.from(provided))
    ) {
      throw new PanoptesError('conflict', 'Preview this suppression rule again.');
    }

    const expiresAt = new Date(at.getTime() + draft.expires_days * 86_400_000);
    if (expiresAt.getTime() - at.getTime() > SUPPRESSION_MAX_DAYS * 86_400_000) {
      throw new PanoptesError(
        'invalid_input',
        `Suppression expiry cannot exceed ${String(SUPPRESSION_MAX_DAYS)} days.`
      );
    }

    await ctx.db`select pg_advisory_xact_lock(hashtextextended('panoptes:finding-suppressions-limit', 0))`;
    const [duplicate] = await ctx.db<{ id: string }[]>`
      select id from finding_suppressions
      where revoked_at is null and lower(btrim(name)) = lower(btrim(${draft.name}))
      limit 1`;
    if (duplicate) {
      throw new PanoptesError(
        'conflict',
        'An active suppression rule with this name already exists. Choose a distinct name or revoke the existing rule.'
      );
    }
    const [saved] = await ctx.db`
      insert into finding_suppressions (
        name, repo_name, source, rule_pattern, path_glob, action, target_severity,
        reason, expires_at, allow_critical, created_by, created_at
      )
      select ${draft.name}, ${draft.repo_name}, ${draft.source}, ${draft.rule_pattern},
             ${draft.path_glob}, ${draft.action}, ${draft.target_severity}, ${draft.reason},
             ${expiresAt}::timestamptz, ${draft.allow_critical}, ${adminId}::uuid, ${at}::timestamptz
      where (
        select count(*) from finding_suppressions
        where revoked_at is null and expires_at > ${at}::timestamptz
      ) < ${ACTIVE_SUPPRESSIONS_MAX}
      on conflict do nothing
      returning *`;
    if (!saved) {
      throw new PanoptesError(
        'conflict',
        `At most ${String(ACTIVE_SUPPRESSIONS_MAX)} active suppression rules are permitted; revoke an unused rule first.`
      );
    }
    return findingSuppressionFromRow(saved);
  },
});

export const suppressionsRevoke = defineCapability({
  name: 'suppressions.revoke',
  title: 'Revoke workspace suppression rule',
  scope: 'admin',
  write: true,
  mcp: false,
  accountOnly: true,
  description:
    'Soft-revokes an active workspace suppression rule while preserving audit history and hit counts.',
  input: suppressionRevokeSchema,
  output: findingSuppressionSchema,
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const at = ctx.now();
    const [row] = await ctx.db`
      update finding_suppressions
      set revoked_at = ${at}::timestamptz,
          revoked_by = ${adminId}::uuid
      where id = ${input.id}::uuid and revoked_at is null
      returning *`;
    if (!row) {
      throw new PanoptesError('not_found', 'Suppression rule is not active.');
    }
    return findingSuppressionFromRow(row);
  },
});

export const suppressionsCapabilities = [
  suppressionsList,
  suppressionsPreview,
  suppressionsCreate,
  suppressionsRevoke,
] as const;
