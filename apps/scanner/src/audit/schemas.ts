// Strict Zod schemas matching the vendored cloudflare/security-audit-skill output contracts
// (FINDING, diff-review/review-schema.json, unit-review/verify.md and diff-review/verify.md).
// Every model response arrives as UntrustedText and is parsed fail-closed: malformed JSON,
// non-JSON prose, unknown fields, path traversal or out-of-unit file paths are rejected.
import { createHash } from 'node:crypto';
import {
  DEEP_AUDIT_CONFIDENCES,
  type DeepAuditVerdict,
  type UntrustedText,
  untrusted,
} from '@panoptes/core';
import { z } from 'zod';

const AUDIT_SEVERITIES = ['critical', 'high', 'medium', 'low'] as const;
const DIFF_CHANGES = ['introduced', 'reopened', 'exposed'] as const;
const BLAST_RADII = ['other-tenants', 'other-users', 'own', 'none'] as const;
const RAW_VERDICTS = [
  'confirmed',
  'primitive',
  'refuted',
  'not-security',
  'not_security',
  'unclear',
] as const;

const safeRelativePath = z
  .string()
  .min(1)
  .max(1000)
  .refine(
    (value) =>
      !value.startsWith('/') &&
      !value.includes('\0') &&
      !value.includes('\\') &&
      !value.split('/').includes('..'),
    'unsafe file path'
  );

const nonEmptyText = (max: number) =>
  z
    .string()
    .min(1)
    .max(max)
    .refine((value) => value.trim().length > 0, 'must not be blank');

const categorySchema = z
  .string()
  .min(1)
  .max(80)
  .regex(/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,79}$/);

export const unitReviewFindingSchema = z.strictObject({
  title: nonEmptyText(400),
  severity: z.enum(AUDIT_SEVERITIES),
  confidence: z.enum(DEEP_AUDIT_CONFIDENCES),
  category: categorySchema,
  cwe: z.string().max(40).nullish(),
  file: safeRelativePath,
  line: z.int().min(1).max(1_000_000),
  attacker: nonEmptyText(2000),
  path: nonEmptyText(4000),
  missing_control: nonEmptyText(2000),
  impact: nonEmptyText(2000),
  fix: nonEmptyText(4000),
  tracked: z.string().max(500).nullish(),
  holds_if: z.string().max(1000).nullish(),
  threat_model_refs: z.array(z.string().max(64)).max(20).nullish(),
  threat_model_conflict: z.string().max(1000).nullish(),
  previous: z.string().max(64).nullish(),
});
export type UnitReviewFinding = z.output<typeof unitReviewFindingSchema>;

const leadSchema = z.strictObject({
  file: safeRelativePath,
  line: z.int().min(1).max(1_000_000),
  question: nonEmptyText(1000),
});

const openItemSchema = z.strictObject({
  file: safeRelativePath,
  line: z.int().min(1).max(1_000_000),
  claim: nonEmptyText(1000),
  decides: nonEmptyText(1000),
  look: nonEmptyText(1000),
});

export const unitReviewResponseSchema = z.strictObject({
  findings: z.array(unitReviewFindingSchema).max(50),
  leads: z.array(leadSchema).max(50).nullish(),
  open: z.array(openItemSchema).max(50).nullish(),
  notes: z.string().max(10_000).nullish(),
});
export type UnitReviewResponse = z.output<typeof unitReviewResponseSchema>;

export const diffReviewFindingSchema = z.strictObject({
  title: nonEmptyText(400),
  severity: z.enum(AUDIT_SEVERITIES),
  confidence: z.enum(DEEP_AUDIT_CONFIDENCES),
  change: z.enum(DIFF_CHANGES),
  category: categorySchema,
  cwe: z.string().max(40).nullish(),
  file: safeRelativePath,
  line: z.int().min(1).max(1_000_000),
  attacker: nonEmptyText(2000),
  path: nonEmptyText(4000),
  missing_control: nonEmptyText(2000),
  impact: nonEmptyText(2000),
  fix: nonEmptyText(4000),
  threat_model_refs: z.array(z.string().max(64)).max(20).nullish(),
  threat_model_conflict: z.string().max(1000).nullish(),
});
export type DiffReviewFinding = z.output<typeof diffReviewFindingSchema>;

export const diffReviewResponseSchema = z.strictObject({
  findings: z.array(diffReviewFindingSchema).max(30),
  known: z.array(z.string().max(64)).max(100).nullish(),
  not_reviewed: z.array(z.string().max(500)).max(200).nullish(),
  threat_model_updates: z.array(z.string().max(1000)).max(50).nullish(),
  notes: z.string().max(10_000).nullish(),
});
export type DiffReviewResponse = z.output<typeof diffReviewResponseSchema>;

export const verifyVerdictSchema = z.strictObject({
  id: z.string().regex(/^F-[0-9a-f]{10}$/),
  input_controller: z.string().max(1000).nullish(),
  before: z.string().max(2000).nullish(),
  gain: z.string().max(2000).nullish(),
  blast_radius: z.enum(BLAST_RADII).nullish(),
  preconditions: z.string().max(2000).nullish(),
  verdict: z.enum(RAW_VERDICTS),
  severity: z.enum(AUDIT_SEVERITIES),
  would_need: z.string().max(2000).nullish(),
  would_give: z.string().max(2000).nullish(),
  reason: nonEmptyText(2000),
  evidence: nonEmptyText(1000),
});
export type RawVerifyVerdict = z.output<typeof verifyVerdictSchema>;

const verifyEnvelopeSchema = z.strictObject({
  verdicts: z.array(z.unknown()).max(50),
});

export const verifyResponseSchema = z.strictObject({
  verdicts: z.array(verifyVerdictSchema).max(50),
});

export interface NormalizedVerifyVerdict {
  readonly id: string;
  readonly verdict: DeepAuditVerdict;
  readonly severity: (typeof AUDIT_SEVERITIES)[number];
  readonly input_controller: string | null;
  readonly before: string | null;
  readonly gain: string | null;
  readonly blast_radius: (typeof BLAST_RADII)[number] | null;
  readonly preconditions: string | null;
  readonly would_need: string | null;
  readonly would_give: string | null;
  readonly reason: string;
  readonly evidence: string;
}

export function normalizeVerdict(raw: (typeof RAW_VERDICTS)[number]): DeepAuditVerdict {
  return raw === 'not-security' ? 'not_security' : raw;
}

/** Deterministic `F-<10 hex>` finding identifier matching Cloudflare's merge contract. */
export function candidateFindingId(
  unitId: string,
  finding: Pick<UnitReviewFinding, 'file' | 'line' | 'category' | 'title'>
): string {
  const digest = createHash('sha256')
    .update(unitId)
    .update('\0')
    .update(finding.file)
    .update('\0')
    .update(String(finding.line))
    .update('\0')
    .update(finding.category.toLowerCase())
    .update('\0')
    .update(finding.title.trim())
    .digest('hex');
  return 'F-' + digest.slice(0, 10);
}

/** Produces a valid `deep_audit:<category>` identifier for `findings.rule_id`. */
export function deepAuditRuleId(category: string): string {
  const normalized = category
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9._-]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 80);
  return 'deep_audit:' + (normalized || 'uncategorized');
}

/**
 * Extracts a single JSON object from model output. Allows an exact single markdown ```json fence
 * wrapping the entire reply, and rejects any surrounding prose or malformed JSON.
 */
function parseStrictJsonObject(
  raw: UntrustedText
): { ok: true; value: unknown } | { ok: false; reason: string } {
  const trimmed = raw.text.trim();
  if (trimmed === '') return { ok: false, reason: 'empty_response' };
  const fenced = /^```(?:json)?\r?\n([\s\S]*?)\r?\n```$/.exec(trimmed);
  const candidate = fenced?.[1] !== undefined ? fenced[1].trim() : trimmed;
  if (!candidate.startsWith('{') || !candidate.endsWith('}'))
    return { ok: false, reason: 'non_json_prose' };
  let parsed: unknown;
  try {
    parsed = JSON.parse(candidate);
  } catch {
    return { ok: false, reason: 'malformed_json' };
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed))
    return { ok: false, reason: 'not_object' };
  return { ok: true, value: parsed };
}

export type ParsedAuditOutput<T> =
  | { readonly ok: true; readonly data: T; readonly raw: UntrustedText }
  | { readonly ok: false; readonly reason: string; readonly raw: UntrustedText };

/** Strictly parses and validates a unit-review model reply against Cloudflare's FINDING contract. */
export function parseUnitReviewOutput(
  raw: UntrustedText,
  allowedFiles: ReadonlySet<string>
): ParsedAuditOutput<UnitReviewResponse> {
  const json = parseStrictJsonObject(raw);
  if (!json.ok) return { ok: false, reason: json.reason, raw };
  const parsed = unitReviewResponseSchema.safeParse(json.value);
  if (!parsed.success) return { ok: false, reason: 'schema_mismatch', raw };
  for (const finding of parsed.data.findings) {
    if (!allowedFiles.has(finding.file))
      return { ok: false, reason: 'finding_file_outside_unit', raw };
  }
  return { ok: true, data: parsed.data, raw: untrusted(raw.text) };
}

/** Strictly parses and validates a diff-review model reply against Cloudflare's review schema. */
export function parseDiffReviewOutput(
  raw: UntrustedText,
  allowedFiles: ReadonlySet<string>
): ParsedAuditOutput<DiffReviewResponse> {
  const json = parseStrictJsonObject(raw);
  if (!json.ok) return { ok: false, reason: json.reason, raw };
  const parsed = diffReviewResponseSchema.safeParse(json.value);
  if (!parsed.success) return { ok: false, reason: 'schema_mismatch', raw };
  for (const finding of parsed.data.findings) {
    if (!allowedFiles.has(finding.file))
      return { ok: false, reason: 'finding_file_outside_diff', raw };
  }
  return { ok: true, data: parsed.data, raw: untrusted(raw.text) };
}

/**
 * Strictly parses a second-pass verification reply and returns verdicts keyed by candidate id.
 * Parses each verdict independently so one malformed item (or null optional field) cannot discard
 * valid verdicts for the rest of the batch.
 */
export function parseVerifyOutput(
  raw: UntrustedText,
  expectedIds: ReadonlySet<string>
): ParsedAuditOutput<Map<string, NormalizedVerifyVerdict>> {
  const json = parseStrictJsonObject(raw);
  if (!json.ok) return { ok: false, reason: json.reason, raw };
  const envelope = verifyEnvelopeSchema.safeParse(json.value);
  if (!envelope.success) return { ok: false, reason: 'schema_mismatch', raw };
  const byId = new Map<string, NormalizedVerifyVerdict>();
  for (const rawItem of envelope.data.verdicts) {
    const parsedItem = verifyVerdictSchema.safeParse(rawItem);
    if (!parsedItem.success) continue;
    const item = parsedItem.data;
    if (!expectedIds.has(item.id) || byId.has(item.id)) continue;
    byId.set(item.id, {
      id: item.id,
      verdict: normalizeVerdict(item.verdict),
      severity: item.severity,
      input_controller: item.input_controller ?? null,
      before: item.before ?? null,
      gain: item.gain ?? null,
      blast_radius: item.blast_radius ?? null,
      preconditions: item.preconditions ?? null,
      would_need: item.would_need ?? null,
      would_give: item.would_give ?? null,
      reason: item.reason,
      evidence: item.evidence,
    });
  }
  return { ok: true, data: byId, raw: untrusted(raw.text) };
}
