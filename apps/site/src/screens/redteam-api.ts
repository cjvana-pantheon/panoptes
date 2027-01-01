// Browser contracts for the authorized red-team panel. Text from workflows, source and models is
// wrapped as untrusted just as it is in the capability API.

import { z } from 'zod';
import { pageOf } from '../api.js';
import { outside } from './workflow-ui.js';

const id = z.guid();
const time = z.string();
const bigintText = z.string().regex(/^[0-9]+$/);
const nullableOutside = outside.nullable();
const action = z.object({}).passthrough();

export const redteamWorkflowItemSchema = z.object({
  id,
  engagement_id: id,
  name: outside,
  mode: z.enum(['internal', 'bounty']),
  environment: z.enum(['local', 'staging', 'prod']),
  source_repo: nullableOutside,
  source_branch: nullableOutside,
  source_commit: nullableOutside,
  base_url: nullableOutside,
  rate_limit: z.number(),
  write_acknowledged: z.boolean(),
  execution_mode: z.enum(['scans', 'agents', 'hybrid', 'offensive']),
  auto_advance: z.boolean(),
  budget_micros: z.number(),
  spent_micros: bigintText,
  stage: z.enum([
    'intake',
    'mapping',
    'planned',
    'testing',
    'review',
    'closing',
    'reported',
    'failed',
  ]),
  summary: nullableOutside,
  report_digest_sha256: z.string().nullable(),
  created_at: time,
  updated_at: time,
});
export type RedteamWorkflowItem = z.infer<typeof redteamWorkflowItemSchema>;
export const redteamWorkflowsListSchema = pageOf(redteamWorkflowItemSchema);

export const redteamScopeItemSchema = z.object({
  id,
  workflow_id: id,
  pattern: outside,
  exclude: z.boolean(),
  note: nullableOutside,
  created_at: time,
});
export const redteamPrincipalItemSchema = z.object({
  id,
  workflow_id: id,
  name: outside,
  role: outside,
  tenant: outside,
  description: nullableOutside,
  authorization_masked: nullableOutside,
  authorization_fingerprint: z.string().nullable(),
  created_at: time,
  updated_at: time,
});
export const redteamSurfaceItemSchema = z.object({
  id,
  workflow_id: id,
  kind: z.string(),
  location: outside,
  method: z.string().nullable(),
  reach: z.string(),
  note: nullableOutside,
  source: outside,
  source_path: nullableOutside,
  source_line: z.number().nullable(),
  origin: z.string(),
  review_status: z.string(),
  created_at: time,
  updated_at: time,
});
export const redteamCheckItemSchema = z.object({
  id,
  workflow_id: id,
  surface_id: id,
  check_class: z.string(),
  risk_score: z.number(),
  priority: z.string(),
  rationale: outside,
  status: z.enum(['todo', 'pass', 'finding', 'blocked', 'na']),
  note: nullableOutside,
  unblock_reason: nullableOutside,
  required_principals: z.string(),
  auto_probe: z.string(),
  review_status: z.string(),
  finding_id: id.nullable(),
  updated_at: time,
});
export const redteamEvidenceItemSchema = z.object({
  id,
  workflow_id: id,
  check_id: id.nullable(),
  kind: z.string(),
  summary: outside,
  request_meta: outside,
  response_meta: outside,
  digest_sha256: z.string(),
  model_call_id: id.nullable(),
  created_at: time,
});
export const redteamFindingItemSchema = z.object({
  id,
  workflow_id: id,
  check_id: id.nullable(),
  surface_id: id.nullable(),
  title: outside,
  severity: z.string(),
  confidence: z.string(),
  reproduction: outside,
  impact: outside,
  remediation: outside,
  finding_id: id.nullable(),
  agent_run_id: id.nullable(),
  review_status: z.string(),
  created_at: time,
});
export const redteamArtifactItemSchema = z.object({
  id,
  workflow_id: id,
  description: outside,
  cleanup: outside,
  status: z.enum(['open', 'done']),
  created_at: time,
  done_at: time.nullable(),
});
export const redteamOffensiveDraftItemSchema = z
  .object({
    action: z.enum(['exploit_chain', 'brute_force', 'credential_stuffing', 'repository_build']),
    surface_id: id.optional(),
    steps: z
      .array(
        z.object({
          method: z.string(),
          path: outside,
          body_template: outside.optional(),
          content_type: z.string().optional(),
        })
      )
      .optional(),
    attempts: z.number().optional(),
    principal_ids: z.array(id).optional(),
    body_template: outside.optional(),
    content_type: z.string().optional(),
    command: z.string().optional(),
  })
  .passthrough();
export type RedteamOffensiveDraftItem = z.infer<typeof redteamOffensiveDraftItemSchema>;
export const redteamOffensiveStepInputSchema = z.strictObject({
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']),
  path: z.string().min(1).max(2000),
  body_template: z.string().max(65_536).optional(),
  content_type: z
    .enum(['application/json', 'application/x-www-form-urlencoded', 'text/plain'])
    .optional(),
});
export type RedteamOffensiveStepInput = z.infer<typeof redteamOffensiveStepInputSchema>;
export const redteamAgentOutputItemSchema = z.object({
  assessment: z.string(),
  summary: outside,
  note: outside,
  finding: z
    .object({
      title: outside,
      severity: z.string(),
      confidence: z.string(),
      reproduction: outside,
      impact: outside,
      remediation: outside,
    })
    .optional(),
  new_surfaces: z.array(
    z.object({
      location: outside,
      kind: z.string(),
      method: z.string().optional(),
      reach: z.string(),
      params: z.array(z.object({ name: outside, in: z.string(), tags: z.array(outside) })),
      tags: z.array(outside),
      note: nullableOutside,
      source: outside,
      source_path: nullableOutside,
      source_line: z.number().optional(),
    })
  ),
  offensive_actions: z.array(redteamOffensiveDraftItemSchema).default([]),
});
export const redteamAgentRunItemSchema = z.object({
  id,
  workflow_id: id,
  check_id: id.nullable(),
  surface_id: id.nullable(),
  role: z.enum(['recon', 'hunt', 'verify']),
  state: z.enum(['queued', 'running', 'done', 'failed']),
  provider: nullableOutside,
  model_used: nullableOutside,
  requested_provider: z.string().nullable(),
  requested_profile: z.string().nullable(),
  output: redteamAgentOutputItemSchema.nullable(),
  review_status: z.string(),
  review_note: nullableOutside,
  error: nullableOutside,
  budget_bound_micros: bigintText,
  billed_micros: bigintText,
  created_at: time,
  started_at: time.nullable(),
  finished_at: time.nullable(),
});

export const redteamWorkflowDetailSchema = z.object({
  workflow: redteamWorkflowItemSchema,
  scopes: z.array(redteamScopeItemSchema),
  principals: z.array(redteamPrincipalItemSchema),
  surfaces: z.array(redteamSurfaceItemSchema),
  surfaces_next_cursor: z.string().nullable(),
  checks: z.array(redteamCheckItemSchema),
  checks_next_cursor: z.string().nullable(),
  evidence: z.array(redteamEvidenceItemSchema),
  evidence_next_cursor: z.string().nullable(),
  agent_runs: z.array(redteamAgentRunItemSchema),
  agent_runs_next_cursor: z.string().nullable(),
  findings: z.array(redteamFindingItemSchema),
  findings_next_cursor: z.string().nullable(),
  artifacts: z.array(redteamArtifactItemSchema),
  artifacts_next_cursor: z.string().nullable(),
  metrics: z.object({
    todo: z.number(),
    pass: z.number(),
    finding: z.number(),
    blocked: z.number(),
    na: z.number(),
    pending_agents: z.number(),
  }),
  truncated: z.boolean(),
});
export type RedteamWorkflowDetail = z.infer<typeof redteamWorkflowDetailSchema>;

export const redteamReportResultSchema = z.object({
  workflow: redteamWorkflowItemSchema,
  report: outside,
});
export const redteamActionResultSchema = action;
