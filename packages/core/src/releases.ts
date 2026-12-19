import { z } from 'zod';
import { ACTOR_KINDS, SEVERITIES } from './enums.js';
import { INTAKE_FORMATS, reportInput, reportLabel } from './intake.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

const source = reportInput.shape;
const severity = z.enum(SEVERITIES);
const version = z.int().positive().max(2147483647);
const stream = z.strictObject({ format: z.enum(INTAKE_FORMATS), channel: reportLabel });
export const releaseScope = reportInput.pick({ repository: true, workspace: true, branch: true });
export const releaseDraft = releaseScope.extend({
  previous_id: z.guid().nullable(),
  baseline_branch: source.branch,
  baseline_sha: source.commit_sha,
  threshold: severity,
  streams: z
    .array(stream)
    .min(1)
    .max(4)
    .refine(
      (list) => list.some((s) => s.format !== 'cyclonedx'),
      'Require at least one Issues v1, OpenGrep or SARIF report.'
    )
    .refine(
      (list) =>
        new Set(list.map((s) => JSON.stringify([s.format, s.channel]))).size === list.length,
      'Each report format and channel pair must be unique.'
    ),
});
export const releaseEvaluation = releaseScope.extend({
  version,
  commit_sha: source.commit_sha,
});
export type ReleaseDraft = z.output<typeof releaseDraft>;

const pinned = stream.extend({ baseline_id: z.guid() });
const rule = releaseDraft.omit({ previous_id: true, streams: true }).extend({
  id: z.guid(),
  version,
  active: z.boolean(),
  streams: z.array(pinned).min(1).max(4),
  created_by: z.guid(),
  created_at: z.date(),
});
const publicRule = rule.extend({
  repository: untrustedTextSchema,
  workspace: untrustedTextSchema,
  branch: untrustedTextSchema,
  baseline_branch: untrustedTextSchema,
  baseline_sha: untrustedTextSchema,
  streams: z.array(pinned.extend({ channel: untrustedTextSchema })),
});
const policy = {
  row: rule,
  schema: publicRule,
  untrusted: ['repository', 'workspace', 'branch', 'baseline_branch', 'baseline_sha', 'streams'],
  fromRow(this: void, raw: unknown) {
    const data = rule.parse(raw);
    return {
      ...data,
      repository: untrusted(data.repository),
      workspace: untrusted(data.workspace),
      branch: untrusted(data.branch),
      baseline_branch: untrusted(data.baseline_branch),
      baseline_sha: untrusted(data.baseline_sha),
      streams: data.streams.map((s) => ({ ...s, channel: untrusted(s.channel) })),
    };
  },
} as const;
export type ReleaseRule = z.output<typeof rule>;

export const releaseReport = z.object({
  id: z.guid().nullable(),
  state: z.enum(['complete', 'missing', 'skipped', 'empty_inventory', 'inconsistent']),
  count: z.int().nonnegative().max(4000),
  skipped: z.int().nonnegative().max(500),
});
export const releasePreview = z.object({
  version,
  baseline: z.array(releaseReport).min(1).max(4),
  digest: z
    .string()
    .regex(/^[a-f0-9]{64}$/)
    .nullable(),
});
export const releaseItem = z.object({
  id: z.guid(),
  report_id: z.guid(),
  current: severity.nullable(),
  prior: severity.nullable(),
  reason: z.enum([
    'new',
    'existing',
    'omitted',
    'below',
    'fixed',
    'false_positive',
    'review_required',
    'exception',
    'expired',
    'unverified',
  ]),
  blocks: z.boolean(),
  expires_at: z.iso.datetime().nullable(),
});
export const releaseOutcome = z.enum(['pass', 'block', 'incomplete']);
const decision = z.object({
  id: z.guid(),
  policy_id: z.guid(),
  commit_sha: source.commit_sha,
  actor_kind: z.enum(ACTOR_KINDS),
  actor_id: z.guid().nullable(),
  checked_at: z.date(),
  outcome: releaseOutcome,
  introduced: z.int().min(0).max(2000),
  existing: z.int().min(0).max(2000),
  omitted: z.int().min(0).max(2000),
  blocked: z.int().min(0).max(2000),
  evidence: z.array(releaseReport).min(1).max(4),
  items: z.array(releaseItem).max(4000),
});
const check = {
  row: decision,
  schema: decision.extend({ commit_sha: untrustedTextSchema }),
  untrusted: ['commit_sha'],
  fromRow(this: void, raw: unknown) {
    const data = decision.parse(raw);
    return { ...data, commit_sha: untrusted(data.commit_sha) };
  },
} as const;
export const releasesRecords = { release_policies: policy, release_decisions: check } as const;

// A wire summary never contains the full set of observations. Inspect a page
// through releases.get for historical issue details and current freshness.
export const releasePolicyView = publicRule.extend({ created_at: z.iso.datetime() });
export const releaseSummary = check.schema.omit({ items: true }).extend({
  checked_at: z.iso.datetime(),
  policy: releasePolicyView,
  stale: z.enum(['policy', 'reports', 'dispositions']).nullable(),
});
export const releaseDetails = z.object({
  decision: releaseSummary,
  items: z.array(releaseItem.extend({ name: untrustedTextSchema })),
  next_cursor: z.string().nullable(),
});
export type ReleasePolicyView = z.output<typeof releasePolicyView>;
export type ReleaseSummary = z.output<typeof releaseSummary>;
