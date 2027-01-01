import { z } from 'zod';
import {
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  FINDING_SOURCES,
  FINDING_STATUSES,
  IDENTIFIER_PATTERN,
  SEVERITIES,
} from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const viewKindSchema = z.enum(['search', 'hunt', 'findings']);
export const FINDINGS_VIEW_GROUP_MODES = ['groups', 'all', 'shared_remediation'] as const;
export const FINDING_FAMILIES = [
  'agent-guard',
  'intent-drift',
  'auth-parity',
  'attack-delta',
  'hndl-pqc',
  'dogfood',
] as const;
export type FindingFamily = (typeof FINDING_FAMILIES)[number];
export const FINDINGS_VIEW_FAMILIES = ['', ...FINDING_FAMILIES] as const;

// How each family's stored rule IDs start. A scan adds its own namespace, such as `panoptes:`, and
// a CI upload adds `ci:` before that. Agent Guard names its MCP rules in full because the code
// checks file other `panoptes:mcp-*` rules.
const FAMILY_RULES: Record<FindingFamily, string> = {
  'agent-guard':
    '(panoptes:)?(agent-|ide-|mcp-(covert|cross|env|launcher|remote|rug-pull|unpinned)-)|agent_guard:',
  'intent-drift': '(supply:)?intent[-_]drift[-:]',
  'auth-parity': '(panoptes:)?auth[-_]parity[-:]',
  'attack-delta': '(panoptes-)?attack[-_]delta:',
  'hndl-pqc': '(hndl-pqc|hndl|pqc|pqc_tls|pqc_hndl):',
  dogfood: '(pentest:)?panoptes-dogfood',
};

/**
 * Matches the rule IDs of one scanner family, ignoring letter case. The badges read it as a
 * JavaScript expression and the filter as a PostgreSQL one, so use only syntax that means the same
 * in both.
 */
export function findingFamilyPattern(family: FindingFamily): string {
  return `^(ci:)?(${FAMILY_RULES[family]})`;
}

export function findingFamilyOf(ruleId: string): FindingFamily | null {
  return (
    FINDING_FAMILIES.find((family) => new RegExp(findingFamilyPattern(family), 'i').test(ruleId)) ??
    null
  );
}

export const viewNameSchema = z
  .string()
  .trim()
  .min(1)
  .max(80)
  .refine((value) => value.isWellFormed() && !/\p{Cc}/u.test(value));

const instant = z.iso
  .datetime()
  .refine((value) => Date.parse(value) % 60000 === 0 && new Date(value).getUTCFullYear() > 0);
export const savedWindowSchema = z.discriminatedUnion('type', [
  z
    .strictObject({ type: z.literal('fixed'), since: instant, until: instant })
    .refine((w) => Date.parse(w.until) > Date.parse(w.since)),
  z.strictObject({
    type: z.literal('relative'),
    minutes: z
      .int()
      .min(1)
      .max(92 * 1440),
  }),
]);
const fields = {
  window: savedWindowSchema,
  action: z.union([z.enum(EVENT_ACTIONS), z.literal('')]),
  actorKind: z.union([z.enum(EVENT_ACTOR_KINDS), z.literal('')]),
  source: z.union([z.literal(''), z.string().regex(/^[a-z0-9][a-z0-9._-]{0,99}$/)]),
};
const search = z.strictObject({
  ...fields,
  kind: z.literal('search'),
  actorId: z
    .string()
    .max(300)
    .refine((value) => value.isWellFormed() && !value.includes(String.fromCharCode(0))),
  address: z.union([z.literal(''), z.ipv4(), z.ipv6(), z.cidrv4(), z.cidrv6()]),
});
const hunt = z
  .strictObject({
    ...fields,
    kind: z.literal('hunt'),
    outcome: z.union([z.enum(EVENT_OUTCOMES), z.literal('')]),
    bucket: z.enum(['', 'minute', 'hour', 'day']),
    limit: z.int().min(1).max(500),
    groups: z
      .array(
        z.enum([
          'action',
          'actor_kind',
          'actor_id',
          'source',
          'outcome',
          'country',
          'asn',
          'network',
          'org_id',
          'project_id',
          'target_kind',
        ])
      )
      .max(4)
      .refine((items) => new Set(items).size === items.length),
  })
  .refine(
    (d) =>
      d.window.type === 'relative' ||
      Date.parse(d.window.until) - Date.parse(d.window.since) <= 92 * 86400000
  );

const safeFilterText = (max: number) =>
  z
    .string()
    .max(max)
    .refine((value) => value.isWellFormed() && !value.includes(String.fromCharCode(0)));

const findings = z.strictObject({
  kind: z.literal('findings'),
  repo: z
    .string()
    .max(295)
    .refine((value) => value === '' || IDENTIFIER_PATTERN.test(value)),
  branch: safeFilterText(256).refine((value) => !/\p{Cc}/u.test(value)),
  workspace: safeFilterText(300),
  severity: z.union([z.enum(SEVERITIES), z.literal('')]),
  status: z.union([z.enum(FINDING_STATUSES), z.literal('')]),
  source: z.union([z.enum(FINDING_SOURCES), z.literal('')]),
  family: z.enum(FINDINGS_VIEW_FAMILIES).default(''),
  q: safeFilterText(200),
  overdue: z.boolean().default(false),
  group_by: z.enum(FINDINGS_VIEW_GROUP_MODES).default('groups'),
});

export const savedDefinitionSchema = z.discriminatedUnion('kind', [search, hunt, findings]);
export type SavedDefinition = z.infer<typeof savedDefinitionSchema>;
export type SavedWindow = z.infer<typeof savedWindowSchema>;
export type SavedFindingsDefinition = Extract<SavedDefinition, { kind: 'findings' }>;

/**
 * Encodes a typed saved view for storage inside saved_event_views while preserving its existing
 * schema check constraint (kind in ('search','hunt') and object window) without requiring a migration.
 */
export function encodeSavedViewDefinition(definition: SavedDefinition): Record<string, unknown> {
  if (definition.kind !== 'findings') return definition;
  const copy: Record<string, unknown> = { ...definition };
  delete copy.kind;
  return {
    kind: 'search',
    surface: 'findings',
    window: {},
    ...copy,
  };
}

/** Restores the logical saved view kind from a stored saved_event_views JSONB payload. */
export function decodeSavedViewDefinition(raw: unknown): unknown {
  if (
    raw !== null &&
    typeof raw === 'object' &&
    !Array.isArray(raw) &&
    (raw as Record<string, unknown>).surface === 'findings'
  ) {
    const copy: Record<string, unknown> = { ...(raw as Record<string, unknown>) };
    delete copy.surface;
    delete copy.window;
    delete copy.kind;
    return { kind: 'findings', ...copy };
  }
  return raw;
}

const storedDefinitionSchema = z.preprocess(decodeSavedViewDefinition, savedDefinitionSchema);

const row = z.object({
  id: z.guid(),
  owner_account_id: z.guid(),
  name: viewNameSchema,
  definition: storedDefinitionSchema,
  shared: z.boolean(),
  revision: z.int().positive(),
  created_at: z.date(),
  updated_at: z.date(),
});
export const viewsRecords = {
  saved_event_views: {
    row,
    schema: row.extend({ name: untrustedTextSchema, definition: untrustedTextSchema }),
    untrusted: ['name', 'definition'],
    fromRow(raw: unknown) {
      const r = row.parse(raw);
      return { ...r, name: untrusted(r.name), definition: untrustedJson(r.definition) };
    },
  },
};

// A listing discloses no filter values. Fetching a definition by id always
// rechecks sharing and the expected revision.
export const viewSummarySchema = z.object({
  id: z.guid(),
  kind: viewKindSchema,
  name: untrustedTextSchema,
  owner: untrustedTextSchema,
  mine: z.boolean(),
  shared: z.boolean(),
  revision: z.int().positive(),
  updated_at: z.date(),
});
export const viewDetailSchema = viewSummarySchema.extend({ definition: untrustedTextSchema });
