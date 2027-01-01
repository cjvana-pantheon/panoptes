// Database row contracts for the authorized red-team workflow tables. Keeping these beside the
// domain module makes fresh-install and upgrade contract tests cover every new column.

import { z } from 'zod';
import {
  REDTEAM_AGENT_ROLES,
  REDTEAM_AGENT_STATES,
  REDTEAM_ARTIFACT_STATUSES,
  REDTEAM_CHECK_CLASSES,
  REDTEAM_CHECK_STATUSES,
  REDTEAM_EVIDENCE_KINDS,
  REDTEAM_ENVIRONMENTS,
  REDTEAM_EXECUTION_MODES,
  REDTEAM_FINDING_CONFIDENCES,
  REDTEAM_INPUT_LOCATIONS,
  REDTEAM_MODES,
  REDTEAM_REACH,
  REDTEAM_REVIEW_STATUSES,
  REDTEAM_STAGES,
  REDTEAM_SURFACE_KINDS,
} from './redteam.js';

const uuid = z.guid();
const time = z.date();
const text = z.string();
const integer = z.int();
const bigintText = text.regex(/^[0-9]+$/);
const flag = z.boolean();
const object = z.record(text, z.unknown());
const array = z.array(z.unknown());
const strings = z.array(text);
const bytes = z.instanceof(Uint8Array);
const severity = z.enum(['critical', 'high', 'medium', 'low', 'info']);
const priority = z.enum(['critical', 'high', 'medium', 'low']);
const digest = text.regex(/^[0-9a-f]{64}$/);
const review = z.enum(REDTEAM_REVIEW_STATUSES);

function record<Row extends z.ZodObject>(row: Row) {
  return {
    row,
    schema: row,
    fromRow: (input: unknown) => row.parse(input),
    untrusted: [],
  } as const;
}

const workflowRow = z.object({
  id: uuid,
  engagement_id: uuid,
  name: text,
  mode: z.enum(REDTEAM_MODES),
  environment: z.enum(REDTEAM_ENVIRONMENTS),
  source_repo: text.nullable(),
  source_branch: text.nullable(),
  source_commit: text.nullable(),
  base_url: text.nullable(),
  rate_limit: integer,
  forbidden_classes: strings,
  forbidden_methods: strings,
  write_acknowledged: flag,
  execution_mode: z.enum(REDTEAM_EXECUTION_MODES),
  auto_advance: flag,
  budget_micros: integer,
  spent_micros: bigintText,
  stage: z.enum(REDTEAM_STAGES),
  summary: text.nullable(),
  report_markdown: text.nullable(),
  report_digest_sha256: digest.nullable(),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

const scopeRuleRow = z.object({
  id: uuid,
  workflow_id: uuid,
  pattern: text,
  exclude: flag,
  note: text.nullable(),
  created_at: time,
});

const principalRow = z.object({
  id: uuid,
  workflow_id: uuid,
  name: text,
  role: text,
  tenant: text,
  description: text.nullable(),
  authorization_iv: bytes.nullable(),
  authorization_ciphertext: bytes.nullable(),
  authorization_auth_tag: bytes.nullable(),
  authorization_masked: text.nullable(),
  authorization_fingerprint: digest.nullable(),
  created_at: time,
  updated_at: time,
});

const surfaceRow = z.object({
  id: uuid,
  workflow_id: uuid,
  dedupe_key: text,
  kind: z.enum(REDTEAM_SURFACE_KINDS),
  location: text,
  method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE']).nullable(),
  reach: z.enum(REDTEAM_REACH),
  params: array,
  tags: strings,
  note: text.nullable(),
  source: text,
  source_path: text.nullable(),
  source_line: integer.nullable(),
  origin: z.enum(['deterministic', 'manual', 'agent']),
  review_status: review,
  created_at: time,
  updated_at: time,
});

const checkRow = z.object({
  id: uuid,
  workflow_id: uuid,
  surface_id: uuid,
  check_class: z.enum(REDTEAM_CHECK_CLASSES),
  risk_score: integer,
  priority,
  rationale: text,
  status: z.enum(REDTEAM_CHECK_STATUSES),
  note: text.nullable(),
  unblock_reason: text.nullable(),
  required_principals: z.enum(['none', 'one', 'two', 'roles']),
  auto_probe: z.enum(['http', 'tls', 'none']),
  review_status: review,
  finding_id: uuid.nullable(),
  created_at: time,
  updated_at: time,
});

const evidenceRow = z.object({
  id: uuid,
  workflow_id: uuid,
  check_id: uuid.nullable(),
  kind: z.enum(REDTEAM_EVIDENCE_KINDS),
  summary: text,
  request_meta: object,
  response_meta: object,
  digest_sha256: digest,
  model_call_id: uuid.nullable(),
  created_at: time,
});

const agentRunRow = z.object({
  id: uuid,
  workflow_id: uuid,
  check_id: uuid.nullable(),
  surface_id: uuid.nullable(),
  role: z.enum(REDTEAM_AGENT_ROLES),
  state: z.enum(REDTEAM_AGENT_STATES),
  model_call_id: uuid.nullable(),
  provider: text.nullable(),
  model_used: text.nullable(),
  requested_provider: z
    .enum(['openrouter', 'anthropic', 'openai', 'gemini', 'ollama', 'llamacpp', 'litellm'])
    .nullable(),
  requested_profile: z
    .enum(['triage', 'search', 'unit_rank', 'investigation', 'audit_review'])
    .nullable(),
  output: object.nullable(),
  review_status: review,
  review_note: text.nullable(),
  error: text.nullable(),
  budget_bound_micros: bigintText,
  billed_micros: bigintText,
  pending_settlement: object.nullable(),
  created_at: time,
  started_at: time.nullable(),
  finished_at: time.nullable(),
  updated_at: time,
});

const findingRow = z.object({
  id: uuid,
  workflow_id: uuid,
  check_id: uuid.nullable(),
  surface_id: uuid.nullable(),
  title: text,
  severity,
  confidence: z.enum(REDTEAM_FINDING_CONFIDENCES),
  reproduction: text,
  impact: text,
  remediation: text,
  finding_id: uuid.nullable(),
  agent_run_id: uuid.nullable(),
  rechecked: flag,
  review_status: review,
  created_at: time,
  updated_at: time,
});

const artifactRow = z.object({
  id: uuid,
  workflow_id: uuid,
  description: text,
  cleanup: text,
  status: z.enum(REDTEAM_ARTIFACT_STATUSES),
  created_at: time,
  done_at: time.nullable(),
  updated_at: time,
});

const requestSlotRow = z.object({
  id: uuid,
  workflow_id: uuid,
  host: text,
  slot: time,
});

export const redteamRecords = {
  redteam_workflows: record(workflowRow),
  redteam_scope_rules: record(scopeRuleRow),
  redteam_principals: record(principalRow),
  redteam_surfaces: record(surfaceRow),
  redteam_checks: record(checkRow),
  redteam_evidence: record(evidenceRow),
  redteam_agent_runs: record(agentRunRow),
  redteam_findings: record(findingRow),
  redteam_artifacts: record(artifactRow),
  redteam_request_slots: record(requestSlotRow),
} as const;

// Keep this import referenced in generated documentation and typecheck output: input locations are
// part of the surface contract even though the storage row keeps them opaque JSON.
export const redteamStoredInputLocations = REDTEAM_INPUT_LOCATIONS;
