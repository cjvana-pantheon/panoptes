// How a ticketing policy's facts map to Jira fields, and what Jira's own field metadata says about
// that mapping. Every option is named by its Jira id or its exact label. Nothing here guesses one.
import { z } from 'zod';
import { SEVERITIES, type Severity } from './enums.js';
import { TRUST_LEVELS, type TrustLevel } from './fleet-inventory.js';

const customFieldIdSchema = z.string().regex(/^customfield_[0-9]{1,8}$/);

/** One option of a Jira select field, by id or by its exact label. */
export const jiraOptionSchema = z.union([
  z.strictObject({ id: z.string().regex(/^[A-Za-z0-9_-]{1,64}$/) }),
  z.strictObject({
    value: z
      .string()
      .min(1)
      .max(255)
      .refine((text) => text === text.trim() && !/\p{C}/u.test(text), {
        message: 'use the exact label, with no surrounding space or control character',
      }),
  }),
]);
export type JiraOption = z.output<typeof jiraOptionSchema>;

const yesNoSchema = z.strictObject({ yes: jiraOptionSchema, no: jiraOptionSchema });
export type JiraYesNo = z.output<typeof yesNoSchema>;

const FIELD_ID_KEYS = [
  'severity_field_id',
  'squad_field_id',
  'criticality_field_id',
  'kev_field_id',
  'public_facing_field_id',
  'urgent_sla_field_id',
  'trust_level_field_id',
] as const;

/**
 * Which Jira custom field holds each fact. A select field needs its options too: severity and trust
 * level need one for every level, so no level can fall back to a label the site may not have.
 */
export const jiraFieldMappingSchema = z
  .strictObject({
    severity_field_id: customFieldIdSchema.optional(),
    severity_options: z.record(z.enum(SEVERITIES), jiraOptionSchema).optional(),
    squad_field_id: customFieldIdSchema.optional(),
    /** By owner team. A team with no option is left out of the field, and the run says so. */
    squad_options: z.record(z.string().min(1).max(120), jiraOptionSchema).optional(),
    /** A number field. Takes the risk score, 1 to 5. */
    criticality_field_id: customFieldIdSchema.optional(),
    kev_field_id: customFieldIdSchema.optional(),
    kev_options: yesNoSchema.optional(),
    public_facing_field_id: customFieldIdSchema.optional(),
    public_facing_options: yesNoSchema.optional(),
    urgent_sla_field_id: customFieldIdSchema.optional(),
    urgent_sla_options: yesNoSchema.optional(),
    trust_level_field_id: customFieldIdSchema.optional(),
    trust_level_options: z.record(z.enum(TRUST_LEVELS), jiraOptionSchema).optional(),
  })
  .superRefine((mapping, ctx) => {
    for (const name of ['severity', 'squad', 'kev', 'public_facing', 'urgent_sla', 'trust_level']) {
      const field = mapping[`${name}_field_id` as keyof typeof mapping];
      const options = mapping[`${name}_options` as keyof typeof mapping];
      if ((field === undefined) !== (options === undefined)) {
        ctx.addIssue({
          code: 'custom',
          path: [field === undefined ? `${name}_field_id` : `${name}_options`],
          message: `${name}_field_id and ${name}_options go together`,
        });
      }
    }
    const used = FIELD_ID_KEYS.flatMap((key) => mapping[key] ?? []);
    if (new Set(used).size !== used.length) {
      ctx.addIssue({ code: 'custom', message: 'each Jira field can hold one fact' });
    }
  });
export type JiraFieldMapping = z.output<typeof jiraFieldMappingSchema>;

export type YesNoUnknown = 'yes' | 'no' | 'unknown';

/** What a new ticket's fields say. Unknown and null are left out, never written as a No. */
export interface TicketFacts {
  readonly severity: Severity;
  readonly owner_teams: readonly (string | null)[];
  readonly risk_score: number;
  readonly kev: YesNoUnknown;
  readonly public_facing: YesNoUnknown;
  readonly urgent_sla: YesNoUnknown;
  readonly trust_level: TrustLevel | null;
}

export interface TicketFields {
  readonly fields: Readonly<Record<string, JiraOption | number>>;
  /** Mapped fields left empty, and why. */
  readonly omitted: readonly string[];
}

export function ticketFields(mapping: JiraFieldMapping, facts: TicketFacts): TicketFields {
  const fields: Record<string, JiraOption | number> = {};
  const omitted: string[] = [];
  if (mapping.severity_field_id && mapping.severity_options) {
    fields[mapping.severity_field_id] = mapping.severity_options[facts.severity];
  }
  if (mapping.squad_field_id && mapping.squad_options) {
    const [team, ...others] = [...new Set(facts.owner_teams)];
    const option =
      typeof team === 'string' && Object.hasOwn(mapping.squad_options, team)
        ? mapping.squad_options[team]
        : undefined;
    if (others.length > 0) omitted.push('squad: the findings have more than one owner');
    else if (typeof team !== 'string') omitted.push('squad: no owner is recorded');
    else if (option === undefined) omitted.push(`squad: no Jira option is mapped for ${team}`);
    else fields[mapping.squad_field_id] = option;
  }
  if (mapping.criticality_field_id) fields[mapping.criticality_field_id] = facts.risk_score;
  const yesNo = [
    ['KEV', mapping.kev_field_id, mapping.kev_options, facts.kev],
    [
      'public facing',
      mapping.public_facing_field_id,
      mapping.public_facing_options,
      facts.public_facing,
    ],
    ['urgent SLA', mapping.urgent_sla_field_id, mapping.urgent_sla_options, facts.urgent_sla],
  ] as const;
  for (const [name, field, options, answer] of yesNo) {
    if (!field || !options) continue;
    if (answer === 'unknown') omitted.push(`${name}: not known`);
    else fields[field] = options[answer];
  }
  if (mapping.trust_level_field_id && mapping.trust_level_options) {
    if (facts.trust_level === null) omitted.push('trust level: a resource is not classified');
    else fields[mapping.trust_level_field_id] = mapping.trust_level_options[facts.trust_level];
  }
  return { fields, omitted };
}

const optionShape = z.object({ id: z.string().optional(), value: z.string().optional() });

export const sameJiraOption = (a: JiraOption, b: JiraOption): boolean =>
  JSON.stringify(a) === JSON.stringify(b);

const isOption = (live: z.output<typeof optionShape>, option: JiraOption): boolean =>
  'id' in option ? live.id === option.id : live.value === option.value;

/** A live select value: the mapped names it stands for, or the raw label when none does. */
export type LiveOption<K extends string> =
  | { readonly kind: 'empty' }
  | { readonly kind: 'mapped'; readonly names: readonly K[] }
  | { readonly kind: 'unmapped'; readonly label: string };

export function readJiraOption<K extends string>(
  options: Readonly<Record<K, JiraOption>>,
  raw: unknown
): LiveOption<K> {
  if (raw === null || raw === undefined) return { kind: 'empty' };
  const live = optionShape.safeParse(raw);
  if (!live.success) return { kind: 'unmapped', label: 'a value that is not a single option' };
  const names = (Object.keys(options) as K[]).filter((name) => isOption(live.data, options[name]));
  if (names.length > 0) return { kind: 'mapped', names };
  return { kind: 'unmapped', label: live.data.value ?? live.data.id ?? 'an unnamed option' };
}

/** The level a live severity stands for: the highest one, when several levels share an option. */
export function liveSeverity(
  mapping: JiraFieldMapping,
  raw: unknown
): Severity | 'empty' | { readonly unmapped: string } {
  if (!mapping.severity_options) return 'empty';
  const live = readJiraOption(mapping.severity_options, raw);
  if (live.kind === 'empty') return 'empty';
  if (live.kind === 'unmapped') return { unmapped: live.label };
  return SEVERITIES.findLast((level) => live.names.includes(level))!;
}

export const jiraFieldMetadataSchema = z.object({
  fieldId: z.string(),
  name: z.string().default(''),
  required: z.boolean().default(false),
  hasDefaultValue: z.boolean().default(false),
  schema: z.object({ type: z.string().default('') }).default({ type: '' }),
  allowedValues: z.array(optionShape).optional(),
});
export type JiraFieldMetadata = z.output<typeof jiraFieldMetadataSchema>;

/** The Jira fields every ticket fills, whatever the policy maps. */
const ALWAYS_FILLED = new Set(['project', 'issuetype', 'summary', 'description', 'labels']);

/**
 * Compares a mapping with the fields Jira lists for the project and issue type. Live mode needs an
 * empty answer: a missing option would refuse every ticket, or leave a severity that can't be read
 * back.
 */
export function checkJiraFields(
  mapping: JiraFieldMapping,
  metadata: readonly JiraFieldMetadata[]
): string[] {
  const byId = new Map(metadata.map((field) => [field.fieldId, field]));
  const problems: string[] = [];
  for (const id of ['summary', 'description', 'labels']) {
    if (!byId.has(id)) problems.push(`The issue type has no ${id} field on its create screen.`);
  }
  const selects: (readonly [string, string | undefined, Readonly<Record<string, JiraOption>>])[] = [
    ['severity', mapping.severity_field_id, mapping.severity_options ?? {}],
    ['squad', mapping.squad_field_id, mapping.squad_options ?? {}],
    ['KEV', mapping.kev_field_id, mapping.kev_options ?? {}],
    ['public facing', mapping.public_facing_field_id, mapping.public_facing_options ?? {}],
    ['urgent SLA', mapping.urgent_sla_field_id, mapping.urgent_sla_options ?? {}],
    ['trust level', mapping.trust_level_field_id, mapping.trust_level_options ?? {}],
  ];
  for (const [name, id, options] of selects) {
    if (id === undefined) continue;
    const field = byId.get(id);
    if (field === undefined) {
      problems.push(`${id} (${name}) is not on the create screen of this issue type.`);
      continue;
    }
    if (field.schema.type !== 'option') {
      problems.push(`${id} (${name}) is not a single-select field.`);
      continue;
    }
    for (const [key, option] of Object.entries(options)) {
      if (!(field.allowedValues ?? []).some((allowed) => isOption(allowed, option))) {
        problems.push(
          `${id} (${name}) has no option ${'id' in option ? `with id ${option.id}` : `named ${option.value}`} for ${key}.`
        );
      }
    }
  }
  if (mapping.criticality_field_id !== undefined) {
    const field = byId.get(mapping.criticality_field_id);
    if (field === undefined) {
      problems.push(
        `${mapping.criticality_field_id} (criticality) is not on the create screen of this issue type.`
      );
    } else if (field.schema.type !== 'number') {
      problems.push(`${mapping.criticality_field_id} (criticality) is not a number field.`);
    }
  }
  // Only these are filled on every ticket. The rest are left out when the fact is not known.
  const filled = new Set([
    ...ALWAYS_FILLED,
    ...[mapping.severity_field_id, mapping.criticality_field_id].flatMap((id) => id ?? []),
  ]);
  for (const field of metadata) {
    if (field.required && !field.hasDefaultValue && !filled.has(field.fieldId)) {
      problems.push(
        `Jira requires ${field.name || field.fieldId} (${field.fieldId}), which this policy does not always fill.`
      );
    }
  }
  return problems;
}
