// Authorized internal red-team workflows.
//
// The API owns durable workflow state, scope/principal admission and human review. The scanner
// owns network requests; the worker owns model calls. A model answer starts as a draft.

import { createHash, randomUUID } from 'node:crypto';
import {
  MODEL_PROFILES,
  MODEL_PROVIDERS,
  PanoptesError,
  REDTEAM_AGENT_ROLES,
  REDTEAM_CHECK_CLASSES,
  REDTEAM_CHECK_STATUSES,
  REDTEAM_ENVIRONMENTS,
  REDTEAM_EXECUTION_MODES,
  REDTEAM_HTTP_METHODS,
  REDTEAM_MODES,
  REDTEAM_OFFENSIVE_ACTIONS,
  REDTEAM_OFFENSIVE_BUILD_COMMANDS,
  REDTEAM_REVIEW_STATUSES,
  REDTEAM_STAGES,
  deriveRedteamPlan,
  redteamAgentOutputSchema,
  redteamFindingInputSchema,
  redteamRecords,
  redteamReportMarkdown,
  redteamOffensiveDraftSchema,
  redteamOffensiveInputSchema,
  redteamOffensiveStepSchema,
  redteamScopeInputSchema,
  redteamSurfaceInputSchema,
  redteamSurfaceParamSchema,
  parseRedteamScope as parseScopePattern,
  untrusted,
  untrustedJson,
  untrustedTextSchema,
  type RedteamFindingInput,
  type RedteamHttpMethod,
  type RedteamReviewStatus,
  type RedteamSurface,
} from '@panoptes/core';
import {
  readModelKeyEncryptionKey,
  redteamRequestContainsCredentials,
  sanitizeRedteamAgentOutput,
  sealOpaqueSecret,
} from '@panoptes/models';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
  type HandlerCtx,
} from './define.js';
import { fileFinding } from './findings.js';
import { isWatchableUrl } from './repos.js';
import { enqueueScanJob } from './scan-queue.js';

const uuid = z.guid();
const outside = untrustedTextSchema;
const nullableOutside = outside.nullable();
const workflowRow = redteamRecords.redteam_workflows.row;
const scopeRuleRow = redteamRecords.redteam_scope_rules.row;
const principalRow = redteamRecords.redteam_principals.row;
const surfaceRow = redteamRecords.redteam_surfaces.row;
const checkRow = redteamRecords.redteam_checks.row;
const evidenceRow = redteamRecords.redteam_evidence.row;
const agentRunRow = redteamRecords.redteam_agent_runs.row;
const findingRow = redteamRecords.redteam_findings.row;
const artifactRow = redteamRecords.redteam_artifacts.row;
const PRINCIPAL_AUTHORIZATION_MASK = 'Configured';

const paramOutputSchema = z.strictObject({
  name: outside,
  in: z.enum([
    'path',
    'query',
    'json',
    'form',
    'multipart',
    'header',
    'cookie',
    'arg',
    'field',
    'file',
    'message',
  ]),
  tags: z.array(outside),
});
const surfaceDraftOutputSchema = redteamSurfaceInputSchema.extend({
  location: outside,
  params: z.array(paramOutputSchema),
  tags: z.array(outside),
  note: nullableOutside,
  source: outside,
  source_path: nullableOutside,
});
const findingDraftOutputSchema = redteamFindingInputSchema.extend({
  title: outside,
  reproduction: outside,
  impact: outside,
  remediation: outside,
});
const offensiveStepOutputSchema = redteamOffensiveStepSchema.extend({
  path: outside,
  body_template: outside.optional(),
});
const offensiveDraftOutputSchema = redteamOffensiveDraftSchema.extend({
  steps: z.array(offensiveStepOutputSchema).optional(),
  body_template: outside.optional(),
});
const agentOutputOutputSchema = redteamAgentOutputSchema.extend({
  summary: outside,
  note: outside,
  finding: findingDraftOutputSchema.optional(),
  new_surfaces: z.array(surfaceDraftOutputSchema),
  offensive_actions: z.array(offensiveDraftOutputSchema).default([]),
});

export const redteamWorkflowSchema = workflowRow.extend({
  name: outside,
  source_repo: nullableOutside,
  source_branch: nullableOutside,
  source_commit: nullableOutside,
  base_url: nullableOutside,
  summary: nullableOutside,
  report_markdown: nullableOutside,
});
export type RedteamWorkflow = z.output<typeof redteamWorkflowSchema>;

export const redteamScopeSchema = scopeRuleRow.extend({
  pattern: outside,
  note: nullableOutside,
});
export const redteamPrincipalSchema = principalRow
  .omit({
    authorization_iv: true,
    authorization_ciphertext: true,
    authorization_auth_tag: true,
  })
  .extend({
    name: outside,
    role: outside,
    tenant: outside,
    description: nullableOutside,
    authorization_masked: nullableOutside,
  });
export const redteamSurfaceSchema = surfaceRow.extend({
  location: outside,
  params: z.array(paramOutputSchema),
  tags: z.array(outside),
  note: nullableOutside,
  source: outside,
  source_path: nullableOutside,
});
export const redteamCheckSchema = checkRow.extend({
  rationale: outside,
  note: nullableOutside,
  unblock_reason: nullableOutside,
});
export const redteamEvidenceSchema = evidenceRow.extend({
  summary: outside,
  request_meta: outside,
  response_meta: outside,
});
export const redteamFindingSchema = findingRow.extend({
  title: outside,
  reproduction: outside,
  impact: outside,
  remediation: outside,
});
export const redteamArtifactSchema = artifactRow.extend({
  description: outside,
  cleanup: outside,
});
export const redteamAgentRunSchema = agentRunRow
  .omit({
    provider: true,
    model_used: true,
    output: true,
    review_note: true,
    error: true,
    pending_settlement: true,
  })
  .extend({
    provider: nullableOutside,
    model_used: nullableOutside,
    output: agentOutputOutputSchema.nullable(),
    review_note: nullableOutside,
    error: nullableOutside,
  });

export function redteamWorkflowFromRow(input: unknown): RedteamWorkflow {
  const row = workflowRow.parse(input);
  return {
    ...row,
    name: untrusted(row.name),
    source_repo: row.source_repo === null ? null : untrusted(row.source_repo),
    source_branch: row.source_branch === null ? null : untrusted(row.source_branch),
    source_commit: row.source_commit === null ? null : untrusted(row.source_commit),
    base_url: row.base_url === null ? null : untrusted(row.base_url),
    summary: row.summary === null ? null : untrusted(row.summary),
    report_markdown: row.report_markdown === null ? null : untrusted(row.report_markdown),
  };
}

export function redteamScopeFromRow(input: unknown): z.output<typeof redteamScopeSchema> {
  const row = scopeRuleRow.parse(input);
  return {
    ...row,
    pattern: untrusted(row.pattern),
    note: row.note === null ? null : untrusted(row.note),
  };
}

export function redteamPrincipalFromRow(input: unknown): z.output<typeof redteamPrincipalSchema> {
  const row = principalRow.parse(input);
  return {
    id: row.id,
    workflow_id: row.workflow_id,
    name: untrusted(row.name),
    role: untrusted(row.role),
    tenant: untrusted(row.tenant),
    description: row.description === null ? null : untrusted(row.description),
    authorization_masked:
      row.authorization_masked === null ? null : untrusted(PRINCIPAL_AUTHORIZATION_MASK),
    authorization_fingerprint: row.authorization_fingerprint,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

export function redteamSurfaceDomainFromRow(input: unknown): RedteamSurface {
  const row = surfaceRow.parse(input);
  const { method, note, source_path, source_line, ...rest } = row;
  return {
    ...rest,
    ...(method === null ? {} : { method }),
    ...(note == null ? {} : { note }),
    ...(source_path == null ? {} : { source_path }),
    ...(source_line == null ? {} : { source_line }),
    params: z.array(redteamSurfaceParamSchema).parse(row.params),
  };
}

export function redteamSurfaceFromRow(input: unknown): z.output<typeof redteamSurfaceSchema> {
  const row = surfaceRow.parse(input);
  const domain = redteamSurfaceDomainFromRow(row);
  return {
    ...row,
    location: untrusted(row.location),
    params: domain.params.map((param) => ({
      name: untrusted(param.name),
      in: param.in,
      tags: param.tags.map(untrusted),
    })),
    tags: row.tags.map(untrusted),
    note: row.note === null ? null : untrusted(row.note),
    source: untrusted(row.source),
    source_path: row.source_path === null ? null : untrusted(row.source_path),
  };
}

export function redteamCheckFromRow(input: unknown): z.output<typeof redteamCheckSchema> {
  const row = checkRow.parse(input);
  return {
    ...row,
    rationale: untrusted(row.rationale),
    note: row.note === null ? null : untrusted(row.note),
    unblock_reason: row.unblock_reason === null ? null : untrusted(row.unblock_reason),
  };
}

export function redteamEvidenceFromRow(input: unknown): z.output<typeof redteamEvidenceSchema> {
  const row = evidenceRow.parse(input);
  return {
    ...row,
    summary: untrusted(row.summary),
    request_meta: untrustedJson(row.request_meta),
    response_meta: untrustedJson(row.response_meta),
  };
}

function findingDraftFromValue(
  input: RedteamFindingInput
): z.output<typeof findingDraftOutputSchema> {
  return {
    ...input,
    title: untrusted(input.title),
    reproduction: untrusted(input.reproduction),
    impact: untrusted(input.impact),
    remediation: untrusted(input.remediation),
  };
}

function surfaceDraftFromValue(
  input: z.output<typeof redteamSurfaceInputSchema>
): z.output<typeof surfaceDraftOutputSchema> {
  return {
    ...input,
    location: untrusted(input.location),
    params: input.params.map((param) => ({
      name: untrusted(param.name),
      in: param.in,
      tags: param.tags.map(untrusted),
    })),
    tags: input.tags.map(untrusted),
    note: input.note === undefined ? null : untrusted(input.note),
    source: untrusted(input.source),
    source_path: input.source_path === undefined ? null : untrusted(input.source_path),
  };
}

function offensiveDraftFromValue(
  action: z.output<typeof redteamOffensiveDraftSchema>
): z.output<typeof offensiveDraftOutputSchema> {
  const { steps, body_template, ...base } = action;
  return {
    ...base,
    ...(steps === undefined
      ? {}
      : {
          steps: steps.map((step) => {
            const { body_template: stepBody, path, ...stepBase } = step;
            return {
              ...stepBase,
              path: untrusted(path),
              ...(stepBody === undefined ? {} : { body_template: untrusted(stepBody) }),
            };
          }),
        }),
    ...(body_template === undefined ? {} : { body_template: untrusted(body_template) }),
  };
}

function agentOutputFromValue(input: unknown): z.output<typeof agentOutputOutputSchema> {
  const output = redteamAgentOutputSchema.parse(input);
  return {
    ...output,
    summary: untrusted(output.summary),
    note: untrusted(output.note),
    finding: output.finding === undefined ? undefined : findingDraftFromValue(output.finding),
    new_surfaces: output.new_surfaces.map(surfaceDraftFromValue),
    offensive_actions: output.offensive_actions.map(offensiveDraftFromValue),
  };
}

export function redteamFindingFromRow(input: unknown): z.output<typeof redteamFindingSchema> {
  const row = findingRow.parse(input);
  return {
    ...row,
    title: untrusted(row.title),
    reproduction: untrusted(row.reproduction),
    impact: untrusted(row.impact),
    remediation: untrusted(row.remediation),
  };
}

export function redteamArtifactFromRow(input: unknown): z.output<typeof redteamArtifactSchema> {
  const row = artifactRow.parse(input);
  return { ...row, description: untrusted(row.description), cleanup: untrusted(row.cleanup) };
}

export function redteamAgentRunFromRow(input: unknown): z.output<typeof redteamAgentRunSchema> {
  const row = agentRunRow.parse(input);
  return {
    id: row.id,
    workflow_id: row.workflow_id,
    check_id: row.check_id,
    surface_id: row.surface_id,
    role: row.role,
    state: row.state,
    model_call_id: row.model_call_id,
    provider: row.provider === null ? null : untrusted(row.provider),
    model_used: row.model_used === null ? null : untrusted(row.model_used),
    requested_provider: row.requested_provider,
    requested_profile: row.requested_profile,
    output:
      row.output === null ? null : agentOutputFromValue(sanitizeRedteamAgentOutput(row.output)),
    review_status: row.review_status,
    review_note: row.review_note === null ? null : untrusted(row.review_note),
    error: row.error === null ? null : untrusted(row.error),
    budget_bound_micros: row.budget_bound_micros,
    billed_micros: row.billed_micros,
    created_at: row.created_at,
    started_at: row.started_at,
    finished_at: row.finished_at,
    updated_at: row.updated_at,
  };
}

const workflowCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));
const checkCursorSchema = cursorSchema(
  z.tuple([z.string().regex(/^(?:100|[1-9]?\d)$/), cursorUuidPart])
);
const nonEmpty = (max: number) =>
  storedTextSchema(1, max).refine((value) => value.trim().length > 0);
const optionalBaseUrl = storedTextSchema(1, 2000)
  .refine((value) => {
    try {
      const url = new URL(value);
      return (
        (url.protocol === 'http:' || url.protocol === 'https:') &&
        url.username === '' &&
        url.password === '' &&
        url.search === '' &&
        url.hash === ''
      );
    } catch {
      return false;
    }
  })
  .optional();
const commitSchema = z
  .string()
  .regex(/^([0-9a-f]{40}|[0-9a-f]{64})$/)
  .optional();
const principalInputSchema = z.strictObject({
  name: nonEmpty(100),
  role: nonEmpty(100),
  tenant: nonEmpty(100),
  description: storedTextSchema(0, 2000).optional(),
  authorization: storedTextSchema(1, 4096).optional(),
});
const principalListSchema = z
  .array(principalInputSchema)
  .max(20)
  .refine(
    (principals) =>
      new Set(principals.map((principal) => principal.name.trim())).size === principals.length,
    'Principal names must be distinct after trimming.'
  )
  .default([]);
const scopeListSchema = z.array(redteamScopeInputSchema).max(100).default([]);
// Parse only non-content metadata even for refused/malformed calls. Raw body templates and
// paths can contain credentials under arbitrary keys and never belong in append-only audits.
const offensiveAuditInputSchema = z
  .object({
    workflow_id: uuid.nullable().catch(null),
    surface_id: uuid.nullable().catch(null),
    action: z.enum(REDTEAM_OFFENSIVE_ACTIONS).nullable().catch(null),
    principal_ids: z.array(uuid).max(20).catch([]),
    attempts: z.int().min(1).max(100).nullable().catch(null),
    command: z.enum(REDTEAM_OFFENSIVE_BUILD_COMMANDS).nullable().catch(null),
    acknowledged: z.boolean().catch(false),
  })
  .catch({
    workflow_id: null,
    surface_id: null,
    action: null,
    principal_ids: [],
    attempts: null,
    command: null,
    acknowledged: false,
  });

function validateScopes(scopes: readonly z.output<typeof redteamScopeInputSchema>[]): void {
  for (const scope of scopes) {
    try {
      parseScopePattern(scope.pattern);
    } catch {
      throw new PanoptesError('invalid_input', 'Invalid red-team scope pattern.');
    }
  }
}

function validateStartScopes(
  scopes: readonly { pattern: string; exclude: boolean; kind?: string }[]
): void {
  let includes = 0;
  for (const scope of scopes) {
    let parsed: ReturnType<typeof parseScopePattern>;
    try {
      parsed = parseScopePattern(scope.pattern);
    } catch {
      throw new PanoptesError('invalid_input', 'Every scope pattern must be valid before start.');
    }
    if (!scope.exclude && parsed.kind !== 'local') includes += 1;
  }
  if (includes === 0) {
    throw new PanoptesError(
      'invalid_input',
      'At least one non-local include scope is required to start network testing.'
    );
  }
}

async function requireActiveAdmin(ctx: HandlerCtx): Promise<void> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError(
      'forbidden',
      'Active red-team execution requires an administrator account.'
    );
  }
  const [account] = await ctx.db<{ active: boolean }[]>`
    select role = 'admin' and disabled_at is null as active
    from accounts where id = ${ctx.actor.id} for share`;
  if (account?.active !== true) {
    throw new PanoptesError(
      'forbidden',
      'Active red-team execution requires an active administrator account.'
    );
  }
}

async function queueExecutionJob(
  ctx: HandlerCtx,
  input: {
    kind: 'redteam.map' | 'redteam.test' | 'redteam.agent' | 'redteam.offensive';
    payload: Record<string, unknown>;
    dedupe_key: string;
    priority?: number;
    max_attempts?: number;
    lease_seconds?: number;
  }
) {
  await requireActiveAdmin(ctx);
  return enqueueScanJob(
    { db: ctx.db, actor: ctx.actor, now: ctx.now() },
    {
      ...input,
      max_attempts: input.max_attempts ?? 2,
      lease_seconds: input.lease_seconds ?? 300,
    }
  );
}

async function loadWorkflowForUpdate(db: TransactionSql, id: string) {
  const [row] = await db`select * from redteam_workflows where id = ${id} for update`;
  if (!row) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
  return workflowRow.parse(row);
}

async function insertScopeRules(
  db: TransactionSql,
  workflowId: string,
  scopes: readonly z.output<typeof redteamScopeInputSchema>[]
): Promise<void> {
  for (const scope of scopes) {
    await db`
      insert into redteam_scope_rules (workflow_id, pattern, exclude, note)
      values (${workflowId}, ${scope.pattern}, ${scope.exclude}, ${scope.note ?? null})
      on conflict (workflow_id, pattern, exclude) do nothing`;
  }
}

async function sealPrincipal(ctx: HandlerCtx, workflowId: string, name: string, plaintext: string) {
  const key = await readModelKeyEncryptionKey(ctx.env ?? process.env);
  if (key === null) {
    throw new PanoptesError(
      'invalid_input',
      'Configure the host encryption key before storing principal authorization values.'
    );
  }
  try {
    return {
      ...sealOpaqueSecret(`redteam-principal:${workflowId}:${name}`, plaintext, key),
      secretMasked: PRINCIPAL_AUTHORIZATION_MASK,
    };
  } catch {
    throw new PanoptesError(
      'invalid_input',
      'The principal authorization value could not be sealed.'
    );
  } finally {
    key.fill(0);
  }
}

export const redteamWorkflowCreate = defineCapability({
  name: 'redteam.workflow_create',
  title: 'Create an authorized red-team workflow',
  description:
    'Creates a draft linked to a PTaaS engagement with explicit scope, principals, execution and budget rules.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    engagement_id: uuid,
    name: nonEmpty(200),
    mode: z.enum(REDTEAM_MODES).default('internal'),
    environment: z.enum(REDTEAM_ENVIRONMENTS).default('local'),
    source_repo: nonEmpty(100).optional(),
    source_branch: nonEmpty(100).optional(),
    source_commit: commitSchema,
    base_url: optionalBaseUrl,
    rate_limit: z.int().min(1).max(100).default(5),
    forbidden_classes: z.array(z.enum(REDTEAM_CHECK_CLASSES)).max(100).default([]),
    forbidden_methods: z.array(z.enum(REDTEAM_HTTP_METHODS)).max(20).default([]),
    write_acknowledged: z.boolean().default(false),
    execution_mode: z.enum(REDTEAM_EXECUTION_MODES).default('scans'),
    auto_advance: z.boolean().default(true),
    budget_micros: z.int().min(0).max(100_000_000).default(1_000_000),
    scopes: scopeListSchema,
    principals: principalListSchema,
  }),
  output: redteamWorkflowSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const [engagement] =
      await ctx.db`select id from pentest_engagements where id = ${input.engagement_id}`;
    if (!engagement) throw new PanoptesError('not_found', 'No PTaaS engagement has this ID.');
    validateScopes(input.scopes);
    const now = ctx.now();
    const createdBy = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const [saved] = await ctx.db`
      insert into redteam_workflows
        (engagement_id, name, mode, environment, source_repo, source_branch, source_commit,
         base_url, rate_limit, forbidden_classes, forbidden_methods, write_acknowledged,
         execution_mode, auto_advance, budget_micros, created_by, created_at, updated_at)
      values
        (${input.engagement_id}, ${input.name.trim()}, ${input.mode}, ${input.environment},
         ${input.source_repo ?? null}, ${input.source_branch ?? null}, ${input.source_commit ?? null},
         ${input.base_url ?? null}, ${input.rate_limit}, ${input.forbidden_classes}::text[],
         ${input.forbidden_methods}::text[], ${input.write_acknowledged}, ${input.execution_mode},
         ${input.auto_advance}, ${input.budget_micros}, ${createdBy}, ${now}, ${now})
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to create red-team workflow.');
    const workflow = workflowRow.parse(saved);
    await insertScopeRules(ctx.db, workflow.id, input.scopes);
    for (const principal of input.principals) {
      const sealed =
        principal.authorization === undefined
          ? null
          : await sealPrincipal(ctx, workflow.id, principal.name.trim(), principal.authorization);
      await ctx.db`
        insert into redteam_principals
          (workflow_id, name, role, tenant, description, authorization_iv,
           authorization_ciphertext, authorization_auth_tag, authorization_masked,
           authorization_fingerprint, created_at, updated_at)
        values
          (${workflow.id}, ${principal.name.trim()}, ${principal.role.trim()}, ${principal.tenant.trim()},
           ${principal.description ?? null}, ${sealed?.iv ?? null}, ${sealed?.ciphertext ?? null},
           ${sealed?.authTag ?? null}, ${sealed?.secretMasked ?? null},
           ${sealed?.secretFingerprint ?? null}, ${now}, ${now})`;
    }
    return redteamWorkflowFromRow(saved);
  },
});

export const redteamWorkflowUpdate = defineCapability({
  name: 'redteam.workflow_update',
  title: 'Update red-team workflow rules',
  description:
    'Updates draft execution, scope-adjacent and budget rules without changing the linked engagement.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: uuid,
    name: nonEmpty(200).optional(),
    mode: z.enum(REDTEAM_MODES).optional(),
    environment: z.enum(REDTEAM_ENVIRONMENTS).optional(),
    source_repo: nonEmpty(100).nullable().optional(),
    source_branch: nonEmpty(100).nullable().optional(),
    source_commit: commitSchema.nullable(),
    base_url: optionalBaseUrl.nullable(),
    rate_limit: z.int().min(1).max(100).optional(),
    forbidden_classes: z.array(z.enum(REDTEAM_CHECK_CLASSES)).max(100).optional(),
    forbidden_methods: z.array(z.enum(REDTEAM_HTTP_METHODS)).max(20).optional(),
    write_acknowledged: z.boolean().optional(),
    execution_mode: z.enum(REDTEAM_EXECUTION_MODES).optional(),
    auto_advance: z.boolean().optional(),
    budget_micros: z.int().min(0).max(100_000_000).optional(),
  }),
  output: redteamWorkflowSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const current = await loadWorkflowForUpdate(ctx.db, input.id);
    const now = ctx.now();
    const [saved] = await ctx.db`
      update redteam_workflows set
        name = ${input.name?.trim() ?? current.name}, mode = ${input.mode ?? current.mode},
        environment = ${input.environment ?? current.environment},
        source_repo = ${input.source_repo === undefined ? current.source_repo : input.source_repo},
        source_branch = ${input.source_branch === undefined ? current.source_branch : input.source_branch},
        source_commit = ${input.source_commit === undefined ? current.source_commit : (input.source_commit ?? null)},
        base_url = ${input.base_url === undefined ? current.base_url : (input.base_url ?? null)},
        rate_limit = ${input.rate_limit ?? current.rate_limit},
        forbidden_classes = ${input.forbidden_classes ?? current.forbidden_classes}::text[],
        forbidden_methods = ${input.forbidden_methods ?? current.forbidden_methods}::text[],
        write_acknowledged = ${input.write_acknowledged ?? current.write_acknowledged},
        execution_mode = ${input.execution_mode ?? current.execution_mode},
        auto_advance = ${input.auto_advance ?? current.auto_advance},
        budget_micros = ${input.budget_micros ?? current.budget_micros}, updated_at = ${now}
      where id = ${input.id} returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to update red-team workflow.');
    return redteamWorkflowFromRow(saved);
  },
});

export const redteamWorkflowScopesSet = defineCapability({
  name: 'redteam.workflow_scopes_set',
  title: 'Replace red-team scope rules',
  description:
    'Replaces include and exclude rules before execution; existing outcomes remain visible for review.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({ id: uuid, scopes: scopeListSchema }),
  output: z.object({ workflow: redteamWorkflowSchema, scopes: z.array(redteamScopeSchema) }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    await loadWorkflowForUpdate(ctx.db, input.id);
    validateScopes(input.scopes);
    await ctx.db`delete from redteam_scope_rules where workflow_id = ${input.id}`;
    await insertScopeRules(ctx.db, input.id, input.scopes);
    const [workflow] = await ctx.db`select * from redteam_workflows where id = ${input.id}`;
    const scopes =
      await ctx.db`select * from redteam_scope_rules where workflow_id = ${input.id} order by created_at, id`;
    return {
      workflow: redteamWorkflowFromRow(workflow),
      scopes: scopes.map(redteamScopeFromRow),
    };
  },
});

export const redteamPrincipalUpsert = defineCapability({
  name: 'redteam.principal_upsert',
  title: 'Save a red-team test principal',
  description:
    'Stores a named principal and optionally seals its authorization value; plaintext is never returned.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    workflow_id: uuid,
    name: nonEmpty(100),
    role: nonEmpty(100),
    tenant: nonEmpty(100),
    description: storedTextSchema(0, 2000).optional(),
    authorization: storedTextSchema(1, 4096).optional(),
  }),
  output: redteamPrincipalSchema,
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    await loadWorkflowForUpdate(ctx.db, input.workflow_id);
    const [existing] = await ctx.db`
      select * from redteam_principals where workflow_id = ${input.workflow_id} and name = ${input.name.trim()} for update`;
    const current = existing === undefined ? null : principalRow.parse(existing);
    let sealed: ReturnType<typeof sealOpaqueSecret> | null = null;
    if (input.authorization !== undefined) {
      sealed = await sealPrincipal(ctx, input.workflow_id, input.name.trim(), input.authorization);
    }
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into redteam_principals
        (workflow_id, name, role, tenant, description, authorization_iv,
         authorization_ciphertext, authorization_auth_tag, authorization_masked,
         authorization_fingerprint, created_at, updated_at)
      values
        (${input.workflow_id}, ${input.name.trim()}, ${input.role.trim()}, ${input.tenant.trim()},
         ${input.description ?? current?.description ?? null},
         ${sealed?.iv ?? current?.authorization_iv ?? null},
         ${sealed?.ciphertext ?? current?.authorization_ciphertext ?? null},
         ${sealed?.authTag ?? current?.authorization_auth_tag ?? null},
         ${sealed?.secretMasked ?? (current?.authorization_ciphertext == null ? null : PRINCIPAL_AUTHORIZATION_MASK)},
         ${sealed?.secretFingerprint ?? current?.authorization_fingerprint ?? null}, ${now}, ${now})
      on conflict (workflow_id, name) do update set
        role = excluded.role, tenant = excluded.tenant, description = excluded.description,
        authorization_iv = excluded.authorization_iv,
        authorization_ciphertext = excluded.authorization_ciphertext,
        authorization_auth_tag = excluded.authorization_auth_tag,
        authorization_masked = excluded.authorization_masked,
        authorization_fingerprint = excluded.authorization_fingerprint,
        updated_at = excluded.updated_at
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to save red-team principal.');
    return redteamPrincipalFromRow(saved);
  },
});

export const redteamWorkflowStart = defineCapability({
  name: 'redteam.workflow_start',
  title: 'Start an authorized red-team workflow',
  description:
    'Requires an active administrator and an explicit acknowledgement, then queues deterministic surface mapping.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  input: z.strictObject({ id: uuid, acknowledge: z.literal(true) }),
  output: z.object({
    workflow: redteamWorkflowSchema,
    scan_job: z.object({
      id: uuid,
      kind: z.string(),
      state: z.string(),
      deduplicated: z.boolean(),
    }),
  }),
  async handler(ctx, input) {
    const workflow = await loadWorkflowForUpdate(ctx.db, input.id);
    if (!workflow.write_acknowledged) {
      throw new PanoptesError(
        'invalid_input',
        'Acknowledge the active-test authorization before starting.'
      );
    }
    const scopes = await ctx.db`select * from redteam_scope_rules where workflow_id = ${input.id}`;
    validateStartScopes(scopes.map((row) => scopeRuleRow.parse(row)));
    const job = await queueExecutionJob(ctx, {
      kind: 'redteam.map',
      payload: { workflow_id: input.id },
      dedupe_key: `redteam:map:${input.id}`,
      priority: 20,
    });
    const [saved] = await ctx.db`
      update redteam_workflows set stage = 'mapping', updated_at = ${ctx.now()} where id = ${input.id} returning *`;
    return { workflow: redteamWorkflowFromRow(saved), scan_job: job };
  },
});

export const redteamWorkflowTest = defineCapability({
  name: 'redteam.workflow_test',
  title: 'Queue safe red-team probes',
  description: 'Queues scoped, non-destructive probes for an accepted surface and check plan.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  input: z.strictObject({ id: uuid, surface_id: uuid.optional(), check_id: uuid.optional() }),
  output: z.object({
    workflow: redteamWorkflowSchema,
    scan_job: z.object({
      id: uuid,
      kind: z.string(),
      state: z.string(),
      deduplicated: z.boolean(),
    }),
  }),
  async handler(ctx, input) {
    const workflow = await loadWorkflowForUpdate(ctx.db, input.id);
    if (!workflow.write_acknowledged)
      throw new PanoptesError('invalid_input', 'Active tests are not acknowledged.');
    if (input.surface_id !== undefined || input.check_id !== undefined) {
      const [surface] = await ctx.db`
        select s.id from redteam_surfaces s
        where s.workflow_id = ${input.id}
          and (${input.surface_id ?? null}::uuid is null or s.id = ${input.surface_id ?? null}::uuid)
          and (
            ${input.check_id ?? null}::uuid is null or exists (
              select 1 from redteam_checks c
              where c.id = ${input.check_id ?? null}::uuid and c.surface_id = s.id
            )
          )`;
      if (!surface)
        throw new PanoptesError(
          'not_found',
          'The requested red-team surface or check was not found.'
        );
    }
    const job = await queueExecutionJob(ctx, {
      kind: 'redteam.test',
      payload: {
        workflow_id: input.id,
        manual: true,
        ...(input.surface_id === undefined ? {} : { surface_id: input.surface_id }),
        ...(input.check_id === undefined ? {} : { check_id: input.check_id }),
      },
      dedupe_key: `redteam:test:${input.id}:manual:${input.surface_id ?? 'all'}:${input.check_id ?? 'all'}`,
      priority: 15,
    });
    const [saved] = await ctx.db`
      update redteam_workflows set stage = case when stage = 'planned' then 'testing' else stage end,
        updated_at = ${ctx.now()} where id = ${input.id} returning *`;
    return { workflow: redteamWorkflowFromRow(saved), scan_job: job };
  },
});

export const redteamOffensiveQueue = defineCapability({
  name: 'redteam.offensive_queue',
  title: 'Queue an explicitly authorized offensive action',
  description:
    'Queues a scoped exploit chain, bounded brute-force or credential-stuffing action, or an allowlisted repository build. Requires an active administrator and acknowledgement.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  auditInput: (raw) => offensiveAuditInputSchema.parse(raw),
  input: redteamOffensiveInputSchema,
  output: z.object({
    workflow: redteamWorkflowSchema,
    scan_job: z.object({
      id: uuid,
      kind: z.string(),
      state: z.string(),
      deduplicated: z.boolean(),
    }),
  }),
  async handler(ctx, input) {
    const requestText = [
      ...(input.body_template === undefined ? [] : [input.body_template]),
      ...(input.steps ?? []).flatMap((step) => [
        step.path,
        ...(step.body_template === undefined ? [] : [step.body_template]),
      ]),
    ];
    if (requestText.some(redteamRequestContainsCredentials)) {
      throw new PanoptesError(
        'invalid_input',
        'Use sealed test principals and {{authorization}} placeholders instead of credential literals in offensive requests.'
      );
    }
    await requireActiveAdmin(ctx);
    const workflow = await loadWorkflowForUpdate(ctx.db, input.workflow_id);
    if (!workflow.write_acknowledged)
      throw new PanoptesError('invalid_input', 'Active offensive actions are not acknowledged.');
    if (input.action === 'repository_build') {
      if (workflow.source_repo === null || workflow.source_branch === null)
        throw new PanoptesError(
          'invalid_input',
          'A repository build needs a source repository and branch.'
        );
      const [source] = await ctx.db<{ url: string; branches: string[] }[]>`
        select url, branches from repos
        where (name = ${workflow.source_repo} or url = ${workflow.source_repo}) and enabled = true
          and ${workflow.source_branch} = any(branches)`;
      if (
        source === undefined ||
        !isWatchableUrl(source.url) ||
        !source.branches.includes(workflow.source_branch)
      )
        throw new PanoptesError(
          'invalid_input',
          'A repository build requires an enabled watched repository and branch.'
        );
    } else {
      if (input.surface_id === undefined)
        throw new PanoptesError('invalid_input', 'An offensive request needs a surface.');
      const [surface] = await ctx.db<{ method: RedteamHttpMethod | null }[]>`
        select id, method from redteam_surfaces
        where id = ${input.surface_id} and workflow_id = ${input.workflow_id}
          and review_status not in ('pending', 'rejected')`;
      if (!surface)
        throw new PanoptesError('not_found', 'The requested red-team surface was not found.');
      const methods =
        input.action === 'exploit_chain'
          ? (input.steps ?? []).map((step) => step.method)
          : [surface.method ?? 'POST'];
      if (
        input.action !== 'exploit_chain' &&
        (surface.method === 'GET' || surface.method === 'HEAD')
      )
        throw new PanoptesError(
          'invalid_input',
          'Brute-force and credential-stuffing actions need a write-method surface.'
        );
      if (methods.some((method) => workflow.forbidden_methods.includes(method)))
        throw new PanoptesError('invalid_input', 'The workflow forbids one of these methods.');
    }
    if (input.principal_ids !== undefined && input.principal_ids.length > 0) {
      const rows = await ctx.db<{ count: number }[]>`
        select count(*)::int as count from redteam_principals
        where workflow_id = ${input.workflow_id} and id = any(${input.principal_ids}::uuid[])
          and authorization_ciphertext is not null`;
      if (rows[0]?.count !== input.principal_ids.length)
        throw new PanoptesError(
          'invalid_input',
          'Every selected principal must belong to the workflow and hold a sealed authorization.'
        );
    }
    const job = await queueExecutionJob(ctx, {
      kind: 'redteam.offensive',
      payload: input,
      dedupe_key: `redteam:offensive:${input.workflow_id}:${randomUUID()}`,
      priority: 10,
      max_attempts: 1,
      lease_seconds: 1800,
    });
    const [saved] = await ctx.db`
      update redteam_workflows set stage = case when stage = 'planned' then 'testing' else stage end,
        updated_at = ${ctx.now()} where id = ${input.workflow_id} returning *`;
    return { workflow: redteamWorkflowFromRow(saved), scan_job: job };
  },
});
export const redteamAgentQueue = defineCapability({
  name: 'redteam.agent_queue',
  title: 'Queue a red-team agent draft',
  description:
    'Queues recon, hunt or verify work on a selected local or cloud model profile. Output remains a draft pending human review.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  input: z.strictObject({
    workflow_id: uuid,
    role: z.enum(REDTEAM_AGENT_ROLES),
    check_id: uuid.optional(),
    surface_id: uuid.optional(),
    provider: z.enum(MODEL_PROVIDERS).optional(),
    profile: z.enum(MODEL_PROFILES).default('investigation'),
  }),
  output: z.object({
    run: redteamAgentRunSchema,
    scan_job: z.object({
      id: uuid,
      kind: z.string(),
      state: z.string(),
      deduplicated: z.boolean(),
    }),
  }),
  async handler(ctx, input) {
    const workflow = await loadWorkflowForUpdate(ctx.db, input.workflow_id);
    if (!workflow.write_acknowledged && input.role !== 'recon') {
      throw new PanoptesError(
        'invalid_input',
        'Hunt and verify agents require active-test acknowledgement.'
      );
    }
    if (input.check_id !== undefined || input.surface_id !== undefined) {
      const [surface] = await ctx.db`
        select s.id from redteam_surfaces s where s.workflow_id = ${input.workflow_id}
          and (${input.surface_id ?? null}::uuid is null or s.id = ${input.surface_id ?? null}::uuid)
          and (
            ${input.check_id ?? null}::uuid is null or exists (
              select 1 from redteam_checks c
              where c.id = ${input.check_id ?? null}::uuid and c.surface_id = s.id
            )
          )`;
      if (!surface)
        throw new PanoptesError(
          'not_found',
          'The requested red-team surface or check was not found.'
        );
    }
    if (input.role === 'hunt' && input.check_id === undefined && input.surface_id === undefined) {
      throw new PanoptesError('invalid_input', 'Hunt agents require a check or surface context.');
    }
    if (input.role === 'verify' && input.check_id === undefined) {
      throw new PanoptesError('invalid_input', 'Verify agents require a check ID.');
    }
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into redteam_agent_runs
        (workflow_id, check_id, surface_id, role, state, requested_provider, requested_profile,
         review_status, budget_bound_micros, billed_micros, created_at, updated_at)
      values
        (${input.workflow_id},
         ${input.check_id ?? null}, ${input.surface_id ?? null}, ${input.role}, 'queued',
         ${input.provider ?? null}, ${input.profile}, 'not_required', 0, 0, ${now}, ${now})
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to queue red-team agent.');
    const run = agentRunRow.parse(saved);
    const job = await queueExecutionJob(ctx, {
      kind: 'redteam.agent',
      payload: { workflow_id: input.workflow_id, agent_run_id: run.id },
      dedupe_key: `redteam:agent:${run.id}`,
      priority: 10,
    });
    return { run: redteamAgentRunFromRow(saved), scan_job: job };
  },
});

// Re-plans accepted surfaces without overwriting pass, finding or blocked outcomes. This function
// is shared with the scanner so manual surface review and deterministic mapping agree.
export async function planRedteamWorkflow(
  db: Sql | TransactionSql,
  workflowId: string
): Promise<number> {
  const [rawWorkflow] = await db`select * from redteam_workflows where id = ${workflowId}`;
  if (!rawWorkflow) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
  const workflow = workflowRow.parse(rawWorkflow);
  const rows = await db`
    select * from redteam_surfaces where workflow_id = ${workflowId}
      and review_status not in ('pending', 'rejected') order by created_at, id`;
  const surfaces = rows.map(redteamSurfaceDomainFromRow);
  const plans = deriveRedteamPlan(surfaces, {
    forbiddenClasses: workflow.forbidden_classes,
    forbiddenMethods: workflow.forbidden_methods,
  });
  for (const plan of plans) {
    await db`
      insert into redteam_checks
        (workflow_id, surface_id, check_class, risk_score, priority, rationale, status, note,
         required_principals, auto_probe, review_status, created_at, updated_at)
      values
        (${workflowId}, ${plan.surfaceId}, ${plan.checkClass}, ${plan.riskScore}, ${plan.priority},
         ${plan.rationale}, ${plan.status}, ${plan.note ?? null}, ${plan.requiredPrincipals},
         ${plan.autoProbe}, 'not_required', ${new Date()}, ${new Date()})
      on conflict (workflow_id, surface_id, check_class) do update set
        risk_score = excluded.risk_score, priority = excluded.priority,
        rationale = excluded.rationale, required_principals = excluded.required_principals,
        auto_probe = excluded.auto_probe,
        status = case when redteam_checks.status in ('todo', 'na') then excluded.status
          else redteam_checks.status end,
        note = case when redteam_checks.status in ('todo', 'na') then excluded.note
          else redteam_checks.note end,
        updated_at = now()`;
  }
  const [saved] = await db`
    update redteam_workflows set stage = case when stage in ('intake', 'mapping') then 'planned' else stage end,
      updated_at = now() where id = ${workflowId} returning *`;
  if (!saved) throw new PanoptesError('internal', 'Failed to advance red-team workflow.');
  return plans.length;
}

export const redteamSurfaceCreate = defineCapability({
  name: 'redteam.surface_create',
  title: 'Add a red-team surface manually',
  description:
    'Adds an authorized route, service or other surface to the workflow map and derives its check plan.',
  scope: 'triage',
  write: true,
  input: z.strictObject({
    workflow_id: uuid,
    surface: redteamSurfaceInputSchema,
  }),
  output: redteamSurfaceSchema,
  async handler(ctx, input) {
    await loadWorkflowForUpdate(ctx.db, input.workflow_id);
    const domain = redteamSurfaceInputSchema.parse(input.surface);
    const key = createHash('sha256')
      .update(
        JSON.stringify([
          input.workflow_id,
          domain.kind,
          domain.location,
          domain.method ?? null,
          domain.source_path ?? null,
          domain.source_line ?? null,
        ])
      )
      .digest('hex');
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into redteam_surfaces
        (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
         source_path, source_line, origin, review_status, created_at, updated_at)
      values
        (${input.workflow_id}, ${`redteam:${key}`}, ${domain.kind}, ${domain.location},
         ${domain.method ?? null}, ${domain.reach}, ${ctx.db.json(domain.params)},
         ${domain.tags}::text[], ${domain.note ?? null}, ${domain.source},
         ${domain.source_path ?? null}, ${domain.source_line ?? null}, 'manual', 'not_required',
         ${now}, ${now})
      on conflict (dedupe_key) do update set
        kind = excluded.kind, location = excluded.location, method = excluded.method,
        reach = excluded.reach, params = excluded.params, tags = excluded.tags, note = excluded.note,
        source = excluded.source, source_path = excluded.source_path, source_line = excluded.source_line,
        updated_at = excluded.updated_at
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to add red-team surface.');
    await planRedteamWorkflow(ctx.db, input.workflow_id);
    return redteamSurfaceFromRow(saved);
  },
});

export const redteamSurfaceReview = defineCapability({
  name: 'redteam.surface_review',
  title: 'Review a red-team surface',
  description:
    'Accepts or rejects an agent-suggested surface and re-plans only the affected workflow.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({ id: uuid, decision: z.enum(['accepted', 'rejected']) }),
  output: redteamSurfaceSchema,
  async handler(ctx, input) {
    const [existing] =
      await ctx.db`select * from redteam_surfaces where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'No red-team surface has this ID.');
    const surface = surfaceRow.parse(existing);
    const [saved] = await ctx.db`
      update redteam_surfaces set review_status = ${input.decision}, updated_at = ${ctx.now()}
      where id = ${input.id} returning *`;
    if (input.decision === 'rejected') {
      await ctx.db`
        update redteam_checks set status = 'na', note = 'Surface rejected during agent review.', updated_at = ${ctx.now()}
        where surface_id = ${input.id} and status = 'todo'`;
    }
    await planRedteamWorkflow(ctx.db, surface.workflow_id);
    return redteamSurfaceFromRow(saved);
  },
});

export const redteamCheckUpdate = defineCapability({
  name: 'redteam.check_update',
  title: 'Review a red-team check outcome',
  description:
    'Records a human check decision, review state and an explicit explanation for blocked or not-done work.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: uuid,
    status: z.enum(REDTEAM_CHECK_STATUSES).optional(),
    review_status: z.enum(REDTEAM_REVIEW_STATUSES).optional(),
    note: storedTextSchema(0, 10000).optional(),
    unblock_reason: storedTextSchema(0, 4000).optional(),
  }),
  output: redteamCheckSchema,
  async handler(ctx, input) {
    const [existing] = await ctx.db`select * from redteam_checks where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'No red-team check has this ID.');
    const current = checkRow.parse(existing);
    if (input.status === 'finding' && current.finding_id === null) {
      const [linked] = await ctx.db<{ id: string }[]>`
        select id from redteam_findings
        where check_id = ${current.id} and review_status in ('accepted', 'not_required') limit 1`;
      if (!linked) {
        throw new PanoptesError(
          'invalid_input',
          'A finding check must be linked to a red-team finding first.'
        );
      }
    }
    const [saved] = await ctx.db`
      update redteam_checks set
        status = ${input.status ?? current.status}, review_status = ${input.review_status ?? current.review_status},
        note = ${input.note === undefined ? current.note : input.note || null},
        unblock_reason = ${input.unblock_reason === undefined ? current.unblock_reason : input.unblock_reason || null},
        updated_at = ${ctx.now()} where id = ${input.id} returning *`;
    return redteamCheckFromRow(saved);
  },
});

interface RedteamFindingFileInput {
  readonly workflowId: string;
  readonly checkId?: string;
  readonly surfaceId?: string;
  readonly agentRunId?: string;
  readonly finding: RedteamFindingInput;
  readonly reviewStatus?: RedteamReviewStatus;
  readonly actorId: string | null;
  readonly now: Date;
  readonly fileGlobal?: boolean;
}

/** Files the global PTaaS finding and the linked red-team finding in one transaction. */
export async function fileRedteamFinding(
  db: TransactionSql,
  input: RedteamFindingFileInput
): Promise<{ id: string; finding_id: string | null }> {
  const finding = redteamFindingInputSchema.parse(input.finding);
  const [workflow] =
    await db`select * from redteam_workflows where id = ${input.workflowId} for update`;
  if (!workflow) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
  const wf = workflowRow.parse(workflow);
  const reviewStatus = input.reviewStatus ?? 'accepted';
  const confirmed = reviewStatus === 'accepted' || reviewStatus === 'not_required';
  if (input.agentRunId !== undefined) {
    const [run] = await db<{ id: string }[]>`
      select id from redteam_agent_runs where id = ${input.agentRunId} and workflow_id = ${input.workflowId}`;
    if (!run)
      throw new PanoptesError('invalid_input', 'The agent run does not belong to this workflow.');
    const [existing] = await db<{ id: string; finding_id: string | null }[]>`
      select id, finding_id from redteam_findings where agent_run_id = ${input.agentRunId}`;
    if (existing) return { id: existing.id, finding_id: existing.finding_id };
  }
  let check: z.output<typeof checkRow> | null = null;
  if (input.checkId !== undefined) {
    const [row] =
      await db`select * from redteam_checks where id = ${input.checkId} and workflow_id = ${input.workflowId}`;
    if (!row)
      throw new PanoptesError('invalid_input', 'The check does not belong to this workflow.');
    check = checkRow.parse(row);
  }
  let surface: z.output<typeof surfaceRow> | null = null;
  if (input.surfaceId !== undefined) {
    const [row] =
      await db`select * from redteam_surfaces where id = ${input.surfaceId} and workflow_id = ${input.workflowId}`;
    if (!row)
      throw new PanoptesError('invalid_input', 'The surface does not belong to this workflow.');
    surface = surfaceRow.parse(row);
  }
  if (check !== null && surface !== null && check.surface_id !== surface.id) {
    throw new PanoptesError(
      'invalid_input',
      'The check and surface must belong to the same surface.'
    );
  }
  const assetKey = `redteam:${input.workflowId}:${randomUUID()}`;
  const [asset] = await db`
    insert into assets (kind, key, name, first_seen_at, last_seen_at)
    values ('runtime', ${assetKey}, ${finding.title}, ${input.now}, ${input.now})
    on conflict (key) do update set name = excluded.name, last_seen_at = excluded.last_seen_at
    returning id`;
  if (!asset) throw new PanoptesError('internal', 'Failed to create red-team finding asset.');
  let globalFindingId: string | null = null;
  if (input.fileGlobal !== false && confirmed) {
    const filed = await fileFinding(
      db,
      input.now,
      {
        source: 'pentest',
        rule_id: `redteam:${check?.check_class ?? 'manual'}`,
        asset_key: assetKey,
        severity: finding.severity,
        title: finding.title,
        anchor: surface?.location,
        ref: wf.source_branch ?? undefined,
        location: {
          redteam_workflow_id: input.workflowId,
          ...(input.checkId === undefined ? {} : { redteam_check_id: input.checkId }),
          ...(input.surfaceId === undefined ? {} : { redteam_surface_id: input.surfaceId }),
        },
        evidence: {
          redteam_workflow_id: input.workflowId,
          engagement_id: wf.engagement_id,
          ...(input.checkId === undefined ? {} : { redteam_check_id: input.checkId }),
          ...(input.surfaceId === undefined ? {} : { redteam_surface_id: input.surfaceId }),
          ...(input.agentRunId === undefined ? {} : { redteam_agent_run_id: input.agentRunId }),
          review_status: input.reviewStatus ?? 'accepted',
          reviewed_by: input.actorId,
        },
        description: finding.reproduction,
        remediation: finding.remediation,
      },
      true
    );
    globalFindingId = filed.filed.id;
  }
  const [saved] = await db<{ id: string; finding_id: string | null }[]>`
    insert into redteam_findings
      (workflow_id, check_id, surface_id, title, severity, confidence, reproduction, impact,
       remediation, finding_id, agent_run_id, rechecked, review_status, created_at, updated_at)
    values
      (${input.workflowId}, ${input.checkId ?? null}, ${input.surfaceId ?? null}, ${finding.title},
       ${finding.severity}, ${finding.confidence}, ${finding.reproduction}, ${finding.impact},
       ${finding.remediation}, ${globalFindingId}, ${input.agentRunId ?? null}, false,
       ${input.reviewStatus ?? 'accepted'}, ${input.now}, ${input.now})
    returning id, finding_id`;
  if (!saved) throw new PanoptesError('internal', 'Failed to file red-team finding.');
  if (input.checkId !== undefined && confirmed) {
    await db`
      update redteam_checks set status = 'finding', finding_id = ${globalFindingId ?? null},
        review_status = ${reviewStatus}, updated_at = ${input.now}
      where id = ${input.checkId}`;
  } else if (input.checkId !== undefined) {
    await db`
      update redteam_checks set review_status = ${reviewStatus}, updated_at = ${input.now}
      where id = ${input.checkId}`;
  }
  return { id: saved.id, finding_id: saved.finding_id };
}

export const redteamFindingCreate = defineCapability({
  name: 'redteam.finding_create',
  title: 'Record a manually reviewed red-team finding',
  description:
    'Files a finding linked to the workflow and, by default, to the existing PTaaS finding lifecycle.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    workflow_id: uuid,
    check_id: uuid.optional(),
    surface_id: uuid.optional(),
    finding: redteamFindingInputSchema,
    review_status: z.enum(REDTEAM_REVIEW_STATUSES).default('accepted'),
    file_global: z.boolean().default(true),
  }),
  output: z.object({ finding: redteamFindingSchema }),
  async handler(ctx, input) {
    const actorId = ctx.actor.kind === 'account' ? ctx.actor.id : null;
    const filed = await fileRedteamFinding(ctx.db, {
      workflowId: input.workflow_id,
      ...(input.check_id === undefined ? {} : { checkId: input.check_id }),
      ...(input.surface_id === undefined ? {} : { surfaceId: input.surface_id }),
      finding: input.finding,
      reviewStatus: input.review_status,
      actorId,
      now: ctx.now(),
      fileGlobal: input.file_global,
    });
    const [saved] = await ctx.db`select * from redteam_findings where id = ${filed.id}`;
    return { finding: redteamFindingFromRow(saved) };
  },
});

export const redteamAgentReview = defineCapability({
  name: 'redteam.agent_review',
  title: 'Review an agent draft',
  description:
    'Accepts or rejects model output. Accepted confirmed findings are filed only with an explicit human decision.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: uuid,
    decision: z.enum(['accepted', 'rejected']),
    check_status: z.enum(['todo', 'pass', 'blocked']).optional(),
    note: storedTextSchema(0, 10000).optional(),
  }),
  output: z.object({ run: redteamAgentRunSchema, finding: redteamFindingSchema.nullable() }),
  async handler(ctx, input) {
    return ctx.db.begin(async (tx) => {
      const [existing] =
        await tx`select * from redteam_agent_runs where id = ${input.id} for update`;
      if (!existing) throw new PanoptesError('not_found', 'No red-team agent run has this ID.');
      const run = agentRunRow.parse(existing);
      if (run.state !== 'done')
        throw new PanoptesError('conflict', 'Only a finished agent draft can be reviewed.');
      if (run.review_status !== 'pending') {
        if (run.review_status !== input.decision)
          throw new PanoptesError('conflict', 'Only a pending agent draft can be reviewed.');
        const [savedFinding] =
          input.decision === 'accepted'
            ? await tx`select * from redteam_findings where agent_run_id = ${run.id} limit 1`
            : [];
        return {
          run: redteamAgentRunFromRow(existing),
          finding: savedFinding === undefined ? null : redteamFindingFromRow(savedFinding),
        };
      }
      const output = run.output === null ? null : sanitizeRedteamAgentOutput(run.output);
      const now = ctx.now();
      let finding: z.output<typeof redteamFindingSchema> | null = null;
      if (input.decision === 'accepted' && output !== null) {
        for (const action of output.offensive_actions) {
          try {
            redteamOffensiveInputSchema.parse({
              ...action,
              workflow_id: run.workflow_id,
              acknowledged: true,
            });
          } catch {
            throw new PanoptesError('invalid_input', 'An agent offensive action draft is invalid.');
          }
        }
        if (output.finding !== undefined && output.assessment !== 'confirmed') {
          throw new PanoptesError(
            'invalid_input',
            'A finding draft requires a confirmed agent assessment.'
          );
        }
        if (output.assessment === 'confirmed' && output.finding === undefined) {
          throw new PanoptesError(
            'invalid_input',
            'A confirmed agent assessment requires a finding draft.'
          );
        }
        if (output.finding !== undefined) {
          const filed = await fileRedteamFinding(tx, {
            workflowId: run.workflow_id,
            ...(run.check_id === null ? {} : { checkId: run.check_id }),
            ...(run.surface_id === null ? {} : { surfaceId: run.surface_id }),
            agentRunId: run.id,
            finding: output.finding,
            reviewStatus: 'accepted',
            actorId: ctx.actor.kind === 'account' ? ctx.actor.id : null,
            now,
          });
          const [row] = await tx`select * from redteam_findings where id = ${filed.id}`;
          finding = redteamFindingFromRow(row);
        }
      }
      const [runSaved] = await tx`
        update redteam_agent_runs set review_status = ${input.decision},
          review_note = ${input.note ?? run.review_note}, updated_at = ${now}
        where id = ${input.id} and review_status = 'pending' returning *`;
      if (!runSaved) throw new PanoptesError('conflict', 'The agent review state changed.');
      if (input.decision === 'accepted' && output !== null) {
        if (run.check_id !== null) {
          let nextStatus: z.output<typeof checkRow>['status'] | undefined = input.check_status;
          if (nextStatus === undefined && output.finding !== undefined) nextStatus = 'finding';
          if (nextStatus === undefined) {
            const [check] = await tx<{ status: z.output<typeof checkRow>['status'] }[]>`
              select status from redteam_checks where id = ${run.check_id} for update`;
            nextStatus = check?.status ?? 'todo';
          }
          await tx`
            update redteam_checks set review_status = 'accepted',
              status = ${nextStatus},
              note = ${input.note ?? output.summary}, updated_at = ${now} where id = ${run.check_id}`;
        }
        for (const surface of output.new_surfaces) {
          const domain = redteamSurfaceInputSchema.parse(surface);
          const dedupeKey = `redteam-agent:${run.workflow_id}:${run.id}:${createHash('sha256').update(JSON.stringify(domain)).digest('hex')}`;
          await tx`
            insert into redteam_surfaces
              (workflow_id, dedupe_key, kind, location, method, reach, params, tags, note, source,
               source_path, source_line, origin, review_status, created_at, updated_at)
            values
              (${run.workflow_id}, ${dedupeKey}, ${domain.kind}, ${domain.location}, ${domain.method ?? null},
               ${domain.reach}, ${tx.json(domain.params)}, ${domain.tags}::text[], ${domain.note ?? null},
               'agent', ${domain.source_path ?? null}, ${domain.source_line ?? null}, 'agent', 'pending',
               ${now}, ${now})
            on conflict (dedupe_key) do nothing`;
        }
      }
      if (input.decision === 'rejected' && run.check_id !== null) {
        // Serialize sibling decisions before reading their committed state. Each reviewer
        // holds only its own run lock; this query never locks a sibling run.
        await tx`select id from redteam_checks where id = ${run.check_id} for update`;
        const [other] = await tx<{ id: string }[]>`
          select id from redteam_agent_runs
          where workflow_id = ${run.workflow_id} and check_id = ${run.check_id}
            and id <> ${run.id} and review_status = 'pending' limit 1`;
        await tx`
          update redteam_checks set review_status = ${other === undefined ? 'not_required' : 'pending'},
            updated_at = ${now}
          where id = ${run.check_id} and review_status = 'pending'`;
      }
      return { run: redteamAgentRunFromRow(runSaved), finding };
    });
  },
});

export const redteamArtifactCreate = defineCapability({
  name: 'redteam.artifact_create',
  title: 'Record a red-team test artifact',
  description: 'Records an artifact and its cleanup instructions for human review.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    workflow_id: uuid,
    description: nonEmpty(2000),
    cleanup: nonEmpty(4000),
  }),
  output: redteamArtifactSchema,
  async handler(ctx, input) {
    await loadWorkflowForUpdate(ctx.db, input.workflow_id);
    const now = ctx.now();
    const [saved] = await ctx.db`
      insert into redteam_artifacts (workflow_id, description, cleanup, status, created_at, updated_at)
      values (${input.workflow_id}, ${input.description.trim()}, ${input.cleanup.trim()}, 'open', ${now}, ${now})
      returning *`;
    if (!saved) throw new PanoptesError('internal', 'Failed to record red-team artifact.');
    return redteamArtifactFromRow(saved);
  },
});

export const redteamArtifactUpdate = defineCapability({
  name: 'redteam.artifact_update',
  title: 'Record red-team artifact cleanup',
  description: 'Marks a test artifact cleaned or updates its cleanup instructions.',
  scope: 'triage',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: uuid,
    status: z.enum(['open', 'done']).optional(),
    description: nonEmpty(2000).optional(),
    cleanup: nonEmpty(4000).optional(),
  }),
  output: redteamArtifactSchema,
  async handler(ctx, input) {
    const [existing] =
      await ctx.db`select * from redteam_artifacts where id = ${input.id} for update`;
    if (!existing) throw new PanoptesError('not_found', 'No red-team artifact has this ID.');
    const current = artifactRow.parse(existing);
    const status = input.status ?? current.status;
    const [saved] = await ctx.db`
      update redteam_artifacts set description = ${input.description ?? current.description},
        cleanup = ${input.cleanup ?? current.cleanup}, status = ${status},
        done_at = ${status === 'done' ? (current.done_at ?? ctx.now()) : null}, updated_at = ${ctx.now()}
      where id = ${input.id} returning *`;
    return redteamArtifactFromRow(saved);
  },
});

export const redteamWorkflowReport = defineCapability({
  name: 'redteam.workflow_report',
  title: 'Generate a red-team coverage report',
  description:
    'Builds a digest-stamped report with scope, findings, surface coverage, blocked checks and artifact cleanup.',
  scope: 'triage',
  write: true,
  input: z.strictObject({ id: uuid }),
  output: z.object({ workflow: redteamWorkflowSchema, report: outside }),
  async handler(ctx, input) {
    const workflow = await loadWorkflowForUpdate(ctx.db, input.id);
    const [scopes, surfaces, checks, findings, artifacts, agents] = await Promise.all([
      ctx.db`select * from redteam_scope_rules where workflow_id = ${input.id} order by created_at, id`,
      ctx.db`select * from redteam_surfaces where workflow_id = ${input.id} order by created_at, id`,
      ctx.db`select * from redteam_checks where workflow_id = ${input.id} order by risk_score desc, id`,
      ctx.db`select * from redteam_findings where workflow_id = ${input.id} order by created_at, id`,
      ctx.db`select * from redteam_artifacts where workflow_id = ${input.id} order by created_at, id`,
      ctx.db<
        { count: number }[]
      >`select count(*)::int as count from redteam_agent_runs where workflow_id = ${input.id} and review_status = 'pending'`,
    ]);
    const report = redteamReportMarkdown({
      name: workflow.name,
      mode: workflow.mode,
      environment: workflow.environment,
      generatedAt: ctx.now(),
      summary: workflow.summary,
      scopes: scopes.map((row) => {
        const scope = scopeRuleRow.parse(row);
        return { pattern: scope.pattern, exclude: scope.exclude, note: scope.note };
      }),
      surfaces: surfaces.map((row) => redteamSurfaceDomainFromRow(row)),
      checks: checks.map((row) => {
        const check = checkRow.parse(row);
        return {
          checkClass: check.check_class,
          status: check.status,
          note: check.note,
          unblockReason: check.unblock_reason,
        };
      }),
      findings: findings.map((row) => {
        const finding = findingRow.parse(row);
        return {
          title: finding.title,
          severity: finding.severity,
          confidence: finding.confidence,
          reproduction: finding.reproduction,
          impact: finding.impact,
          remediation: finding.remediation,
          reviewStatus: finding.review_status,
          rechecked: finding.rechecked,
        };
      }),
      artifacts: artifacts.map((row) => artifactRow.parse(row)),
      pendingAgents: agents[0]?.count ?? 0,
    });
    const digest = createHash('sha256').update(report, 'utf8').digest('hex');
    const [saved] = await ctx.db`
      update redteam_workflows set report_markdown = ${report}, report_digest_sha256 = ${digest},
        stage = 'reported', updated_at = ${ctx.now()} where id = ${input.id} returning *`;
    return { workflow: redteamWorkflowFromRow(saved), report: untrusted(report) };
  },
});

const workflowDetailSchema = z.object({
  workflow: redteamWorkflowSchema,
  scopes: z.array(redteamScopeSchema),
  principals: z.array(redteamPrincipalSchema),
  surfaces: z.array(redteamSurfaceSchema),
  surfaces_next_cursor: z.string().nullable(),
  checks: z.array(redteamCheckSchema),
  checks_next_cursor: z.string().nullable(),
  evidence: z.array(redteamEvidenceSchema),
  evidence_next_cursor: z.string().nullable(),
  agent_runs: z.array(redteamAgentRunSchema),
  agent_runs_next_cursor: z.string().nullable(),
  findings: z.array(redteamFindingSchema),
  findings_next_cursor: z.string().nullable(),
  artifacts: z.array(redteamArtifactSchema),
  artifacts_next_cursor: z.string().nullable(),
  metrics: z.object({
    todo: z.int().min(0),
    pass: z.int().min(0),
    finding: z.int().min(0),
    blocked: z.int().min(0),
    na: z.int().min(0),
    pending_agents: z.int().min(0),
  }),
  truncated: z.boolean(),
});

export const redteamWorkflowGet = defineCapability({
  name: 'redteam.workflow_get',
  title: 'Get a red-team workflow and coverage ledger',
  description:
    'Returns workflow state, scope, principals, surfaces, checks, evidence, agent drafts, findings and artifacts.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    id: uuid,
    // Unwrap page defaults so omitted pages keep the existing 500-row bound.
    agent_limit: pageLimitSchema.unwrap().optional(),
    agent_cursor: workflowCursorSchema.optional(),
    surface_limit: pageLimitSchema.unwrap().optional(),
    surface_cursor: workflowCursorSchema.optional(),
    artifact_limit: pageLimitSchema.unwrap().optional(),
    artifact_cursor: workflowCursorSchema.optional(),
    check_limit: pageLimitSchema.unwrap().optional(),
    check_cursor: checkCursorSchema.optional(),
    evidence_limit: pageLimitSchema.unwrap().optional(),
    evidence_cursor: workflowCursorSchema.optional(),
    finding_limit: pageLimitSchema.unwrap().optional(),
    finding_cursor: workflowCursorSchema.optional(),
  }),
  output: workflowDetailSchema,
  async handler(ctx, input) {
    const [workflow] = await ctx.db<
      z.output<typeof workflowRow>[]
    >`select * from redteam_workflows where id = ${input.id}`;
    if (!workflow) throw new PanoptesError('not_found', 'No red-team workflow has this ID.');
    const max = 500;
    const agentLimit = input.agent_limit ?? max;
    const surfaceLimit = input.surface_limit ?? max;
    const artifactLimit = input.artifact_limit ?? max;
    const checkLimit = input.check_limit ?? max;
    const evidenceLimit = input.evidence_limit ?? max;
    const findingLimit = input.finding_limit ?? max;
    const [
      scopeRows,
      principalRows,
      surfaceRows,
      checkRows,
      evidenceRows,
      agentRows,
      findingRows,
      artifactRows,
      metricRows,
    ] = await Promise.all([
      ctx.db<
        z.output<typeof scopeRuleRow>[]
      >`select * from redteam_scope_rules where workflow_id = ${input.id} order by created_at, id limit ${max + 1}`,
      ctx.db<
        z.output<typeof principalRow>[]
      >`select * from redteam_principals where workflow_id = ${input.id} order by name limit ${max + 1}`,
      ctx.db<(z.output<typeof surfaceRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_surfaces where workflow_id = ${input.id}
          ${
            input.surface_cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) > (${input.surface_cursor[0]}::timestamptz, ${input.surface_cursor[1]}::uuid)`
          }
        order by created_at, id limit ${surfaceLimit + 1}`,
      ctx.db<z.output<typeof checkRow>[]>`
        select * from redteam_checks where workflow_id = ${input.id}
          ${
            input.check_cursor === undefined
              ? ctx.db``
              : ctx.db`and (risk_score < ${input.check_cursor[0]}::int
                or (risk_score = ${input.check_cursor[0]}::int and id > ${input.check_cursor[1]}::uuid))`
          }
        order by risk_score desc, id limit ${checkLimit + 1}`,
      ctx.db<(z.output<typeof evidenceRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_evidence where workflow_id = ${input.id}
          ${
            input.evidence_cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) > (${input.evidence_cursor[0]}::timestamptz, ${input.evidence_cursor[1]}::uuid)`
          }
        order by created_at, id limit ${evidenceLimit + 1}`,
      ctx.db<(z.output<typeof agentRunRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_agent_runs
        where workflow_id = ${input.id}
          ${
            input.agent_cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) < (${input.agent_cursor[0]}::timestamptz, ${input.agent_cursor[1]}::uuid)`
          }
        order by created_at desc, id desc limit ${agentLimit + 1}`,
      ctx.db<(z.output<typeof findingRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_findings where workflow_id = ${input.id}
          ${
            input.finding_cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) > (${input.finding_cursor[0]}::timestamptz, ${input.finding_cursor[1]}::uuid)`
          }
        order by created_at, id limit ${findingLimit + 1}`,
      ctx.db<(z.output<typeof artifactRow> & { stamp: string })[]>`
        select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
        from redteam_artifacts where workflow_id = ${input.id}
          ${
            input.artifact_cursor === undefined
              ? ctx.db``
              : ctx.db`and (created_at, id) > (${input.artifact_cursor[0]}::timestamptz, ${input.artifact_cursor[1]}::uuid)`
          }
        order by created_at, id limit ${artifactLimit + 1}`,
      ctx.db<{ todo: number; pass: number; finding: number; blocked: number; na: number }[]>`
          select
            count(*) filter (where status = 'todo')::int as todo,
            count(*) filter (where status = 'pass')::int as pass,
            count(*) filter (where status = 'finding')::int as finding,
            count(*) filter (where status = 'blocked')::int as blocked,
            count(*) filter (where status = 'na')::int as na
          from redteam_checks where workflow_id = ${input.id}`,
    ]);
    const [pending] = await ctx.db<{ count: number }[]>`
      select count(*)::int as count from redteam_agent_runs
      where workflow_id = ${input.id} and review_status = 'pending'`;
    const arrays = [scopeRows, principalRows];
    const agentPage = pageFrom(agentRows, agentLimit, redteamAgentRunFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
    const surfacePage = pageFrom(surfaceRows, surfaceLimit, redteamSurfaceFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
    const artifactPage = pageFrom(artifactRows, artifactLimit, redteamArtifactFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
    const checkPage = pageFrom(checkRows, checkLimit, redteamCheckFromRow, (row) => [
      String(row.risk_score),
      z.guid().parse(row.id),
    ]);
    const evidencePage = pageFrom(evidenceRows, evidenceLimit, redteamEvidenceFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
    const findingPage = pageFrom(findingRows, findingLimit, redteamFindingFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
    const truncated =
      arrays.some((rows) => rows.length > max) ||
      [agentPage, surfacePage, artifactPage, checkPage, evidencePage, findingPage].some(
        (page) => page.next_cursor !== null
      );
    const take = <T>(rows: readonly T[]): T[] => rows.slice(0, max);
    const metrics = metricRows[0] ?? { todo: 0, pass: 0, finding: 0, blocked: 0, na: 0 };
    return {
      workflow: redteamWorkflowFromRow(workflow),
      scopes: take(scopeRows).map(redteamScopeFromRow),
      principals: take(principalRows).map(redteamPrincipalFromRow),
      surfaces: surfacePage.items,
      surfaces_next_cursor: surfacePage.next_cursor,
      checks: checkPage.items,
      checks_next_cursor: checkPage.next_cursor,
      evidence: evidencePage.items,
      evidence_next_cursor: evidencePage.next_cursor,
      agent_runs: agentPage.items,
      agent_runs_next_cursor: agentPage.next_cursor,
      findings: findingPage.items,
      findings_next_cursor: findingPage.next_cursor,
      artifacts: artifactPage.items,
      artifacts_next_cursor: artifactPage.next_cursor,
      metrics: {
        todo: metrics.todo ?? 0,
        pass: metrics.pass ?? 0,
        finding: metrics.finding ?? 0,
        blocked: metrics.blocked ?? 0,
        na: metrics.na ?? 0,
        pending_agents: pending?.count ?? 0,
      },
      truncated,
    };
  },
});

export const redteamWorkflowList = defineCapability({
  name: 'redteam.workflow_list',
  title: 'List red-team workflows',
  description:
    'Lists authorized red-team workflows newest first, optionally filtered by engagement, stage or mode.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    engagement_id: uuid.optional(),
    stage: z.enum(REDTEAM_STAGES).optional(),
    mode: z.enum(REDTEAM_MODES).optional(),
    limit: pageLimitSchema,
    cursor: workflowCursorSchema.optional(),
  }),
  output: pageSchema(redteamWorkflowSchema),
  async handler(ctx, input) {
    const [afterAt, afterId] = input.cursor ?? [null, null];
    const rows = await ctx.db`
      select *, to_char(created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as stamp
      from redteam_workflows where true
        ${input.engagement_id === undefined ? ctx.db`` : ctx.db`and engagement_id = ${input.engagement_id}`}
        ${input.stage === undefined ? ctx.db`` : ctx.db`and stage = ${input.stage}`}
        ${input.mode === undefined ? ctx.db`` : ctx.db`and mode = ${input.mode}`}
        ${afterAt === null ? ctx.db`` : ctx.db`and (created_at, id) < (${afterAt}::timestamptz, ${afterId}::uuid)`}
      order by created_at desc, id desc limit ${input.limit + 1}`;
    return pageFrom(rows, input.limit, redteamWorkflowFromRow, (row) => [
      z.string().parse(row.stamp),
      z.guid().parse(row.id),
    ]);
  },
});

export const redteamCapabilities = [
  redteamWorkflowCreate,
  redteamWorkflowUpdate,
  redteamWorkflowScopesSet,
  redteamPrincipalUpsert,
  redteamWorkflowStart,
  redteamWorkflowTest,
  redteamOffensiveQueue,
  redteamAgentQueue,
  redteamSurfaceCreate,
  redteamSurfaceReview,
  redteamCheckUpdate,
  redteamFindingCreate,
  redteamAgentReview,
  redteamArtifactCreate,
  redteamArtifactUpdate,
  redteamWorkflowReport,
  redteamWorkflowGet,
  redteamWorkflowList,
] as const;
