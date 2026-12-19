import { z } from 'zod';
import { ACTOR_KINDS, SEVERITIES } from './enums.js';
import { untrusted, untrustedTextSchema } from './untrusted.js';

export const INTAKE_FORMATS = [
  'issues',
  'sarif',
  'cyclonedx',
  'opengrep',
  'burp',
  'zap',
  'nuclei',
  'trivy',
  'csv',
  'markdown',
] as const;
export type IntakeFormat = (typeof INTAKE_FORMATS)[number];

export const REPORT_BYTES = 448 * 1024;
const folders = /^[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)*$/;
function pathId(value: string) {
  return (
    folders.test(value) && value.split('/').every((segment) => segment !== '.' && segment !== '..')
  );
}
export const reportLabel = z
  .string()
  .trim()
  .regex(
    /^[A-Za-z0-9@][A-Za-z0-9@+_ ./-]{0,95}$/,
    'Use a channel of up to 96 characters starting with a letter, number or @.'
  );

/**
 * The channel of every receipt the desk's own scanner files. Report intake keeps the name for the
 * system, so the label on a receipt, in the workspace views and in a release policy stream means
 * the scanner read the repository itself. A pipeline or a person that used it could replace the
 * scanner's inventory of a workspace with its own.
 */
export const SCANNER_CHANNEL = 'scanner';
/** What a caller that names the scanner's channel is told. The site shows it beside the field. */
export const SCANNER_CHANNEL_KEPT =
  'The channel name scanner is kept for the desk scanner. Use another channel name.';
/** True for the scanner's channel in any letter case, so a look-alike is kept as well. */
export function isScannerChannel(channel: string): boolean {
  return channel.toLowerCase() === SCANNER_CHANNEL;
}
/** A channel an upload may name: any report label but the scanner's. */
const uploadChannel = reportLabel.refine((value) => !isScannerChannel(value), SCANNER_CHANNEL_KEPT);

export const reportInput = z.strictObject({
  repository: z
    .string()
    .max(100, 'Use a repository name up to 100 characters.')
    .refine(pathId, 'Use a repository name such as demo/shop.'),
  workspace: z
    .string()
    .max(300, 'Use a workspace path up to 300 characters.')
    .refine(
      (value) => value === '.' || pathId(value),
      'Use a workspace folder such as apps/web or . for the root.'
    ),
  branch: z
    .string()
    .max(100, 'Use a branch name up to 100 characters.')
    .refine(
      (value) =>
        pathId(value) &&
        /^[a-z0-9]/i.test(value) &&
        !value.includes('..') &&
        !value.endsWith('.') &&
        value.split('/').every((s) => !s.startsWith('.') && !s.endsWith('.lock')),
      'Use a branch name such as main.'
    ),
  commit_sha: z
    .string()
    .regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i, 'Use the full 40 or 64 character commit hash.')
    .toLowerCase(),
  channel: uploadChannel.optional(),
  report: z
    .string()
    .min(1)
    .max(REPORT_BYTES)
    .describe('One UTF-8 JSON document as a string, up to 448 KiB.'),
});

export type ReportInput = z.output<typeof reportInput>;
export const ciSource = reportInput.pick({ repository: true, workspace: true, branch: true });
export const ciAccess = ciSource.extend({ purpose: z.enum(['report', 'release']) });
export type CiAccess = z.output<typeof ciAccess>;
export const serviceScopes = ['read', 'triage', 'run'] as const;

// Read only the bounded fields an operator needs from an existing JSON export.
// Zod strips messages, source lines, metadata and rule context at every level.
// This projection is identical in the browser, the standalone CLI and the API.
export const openGrepSeverity = {
  ERROR: 'high',
  WARNING: 'medium',
  INFO: 'info',
  CRITICAL: 'critical',
  HIGH: 'high',
  MEDIUM: 'medium',
  LOW: 'low',
} as const;
export const openGrepReport = z.object({
  version: z.string().regex(/^\d+\.\d+\.\d+(?:[-+][0-9a-z.+-]{1,60})?$/i),
  results: z
    .array(
      z.object({
        check_id: z.string().regex(/^[A-Za-z0-9_@:+#./~-]{1,180}$/),
        path: z.string().min(1).max(700),
        start: z.object({
          line: z.int().positive().max(2147483647),
          col: z.int().positive().max(2147483647).optional(),
        }),
        extra: z.object({
          severity: z.enum(['ERROR', 'WARNING', 'INFO', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW']),
          is_ignored: z.boolean().optional(),
          fingerprint: z
            .string()
            .regex(/^[0-9a-f]{32,128}(?:_[0-9]{1,10})?$/i)
            .optional(),
        }),
      })
    )
    .max(500),
  errors: z.array(z.unknown()).length(0),
  skipped_rules: z.array(z.unknown()).length(0).optional(),
});

// Local shape checks keep actionable source errors in the browser. The API always
// verifies the entire file independently and never relies on a browser decision.
export function readReportContainer(
  text: string
):
  | { format: 'opengrep'; data: z.output<typeof openGrepReport> }
  | { format: 'issues' | 'sarif' | 'cyclonedx'; data: object }
  | { error: string } {
  let data: unknown;
  try {
    data = JSON.parse(text);
  } catch {
    return { error: 'Choose a valid UTF-8 JSON report.' };
  }
  if (!data || typeof data !== 'object' || Array.isArray(data))
    return { error: 'Expected a JSON document.' };
  const kinds = ['format', 'runs', 'bomFormat', 'results'].filter((k) => Object.hasOwn(data, k));
  if (kinds.length !== 1)
    return { error: 'Choose one Issues v1, SARIF, OpenGrep JSON or CycloneDX document.' };
  if (kinds[0] === 'results') {
    const report = openGrepReport.safeParse(data);
    if (!report.success)
      return {
        error:
          'Use a complete OpenGrep JSON report with a version, at most 500 results, an empty errors array and no skipped rules. Check rule IDs, locations and severity.',
      };
    return { format: 'opengrep', data: report.data };
  }
  if (kinds[0] === 'runs') return { format: 'sarif', data };
  if (kinds[0] === 'bomFormat') return { format: 'cyclonedx', data };
  return { format: 'issues', data };
}

const total = z.int().nonnegative().max(4000);
const receipt = z.object({
  id: z.guid(),
  previous_id: z.guid().nullable(),
  created_at: z.date(),
  actor_kind: z.enum(ACTOR_KINDS),
  actor_id: z.guid().nullable(),
  repository: z.string(),
  branch: z.string(),
  workspace: z.string(),
  channel: z.string(),
  commit_sha: z.string(),
  format: z.enum(INTAKE_FORMATS),
  digest: z.string().regex(/^[0-9a-f]{64}$/),
  count: total,
  skipped: total,
  duplicates: total,
});

const snapshot = z.object({
  report_id: z.guid(),
  ordinal: z.int().positive(),
  name: z.string(),
  asset_id: z.guid(),
  finding_id: z.guid().nullable(),
  severity: z.enum(SEVERITIES).nullable(),
  path: z.string().nullable(),
  line: z.int().positive().nullable(),
});

export const intakeRecords = {
  intake_reports: {
    row: receipt,
    schema: receipt.extend({
      repository: untrustedTextSchema,
      branch: untrustedTextSchema,
      workspace: untrustedTextSchema,
      channel: untrustedTextSchema,
      commit_sha: untrustedTextSchema,
    }),
    untrusted: ['repository', 'branch', 'workspace', 'channel', 'commit_sha'],
    fromRow(this: void, raw: unknown) {
      const { repository, branch, workspace, channel, commit_sha, ...details } = receipt.parse(raw);
      return {
        ...details,
        repository: untrusted(repository),
        branch: untrusted(branch),
        workspace: untrusted(workspace),
        channel: untrusted(channel),
        commit_sha: untrusted(commit_sha),
      };
    },
  },
  intake_entries: {
    row: snapshot,
    schema: snapshot.extend({ name: untrustedTextSchema, path: untrustedTextSchema.nullable() }),
    untrusted: ['name', 'path'],
    fromRow(this: void, raw: unknown) {
      const { name, path, ...details } = snapshot.parse(raw);
      return { ...details, name: untrusted(name), path: path === null ? null : untrusted(path) };
    },
  },
} as const;
