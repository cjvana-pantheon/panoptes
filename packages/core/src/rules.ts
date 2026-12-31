// A rule can only select fields that the application already records. Every matcher
// operates on local records. There is no free-form query, script, or network step.
import { z } from 'zod';
import {
  ADDRESS_LISTS,
  EVENT_ACTIONS,
  EVENT_ACTOR_KINDS,
  EVENT_OUTCOMES,
  SEVERITIES,
} from './enums.js';

export const RULE_FIELD_TYPES = {
  action: 'text',
  outcome: 'text',
  source: 'text',
  actor_kind: 'text',
  actor_id: 'text',
  target_id: 'text',
  target_kind: 'text',
  identity: 'text',
  target_identity: 'text',
  country: 'text',
  asn: 'number',
  network: 'text',
  ip: 'address',
  user_agent: 'text',
  hour_utc: 'number',
  address_lists: 'set',
} as const;
export type RuleField = keyof typeof RULE_FIELD_TYPES;
export const RULE_FIELDS = Object.keys(RULE_FIELD_TYPES) as RuleField[];
export const IDENTITY_FIELDS = ['identity', 'target_identity'] as const;
export const BASELINE_FIELDS = ['country', 'asn', 'network'] as const;
export const SPRAY_ENTROPY_FIELDS = [
  'target_id',
  'identity',
  'target_identity',
  'network',
  'country',
  'asn',
  'user_agent',
] as const;
export const MATCH_KINDS = ['single', 'threshold', 'sequence', 'first_seen', 'anomaly'] as const;
export type MatchKind = (typeof MATCH_KINDS)[number];
export const RULE_WINDOW_MAX_DAYS = 90;
export const MAX_FIXTURE_EVENTS = 1000;

const text = (size: number) =>
  z
    .string()
    .trim()
    .min(1)
    .max(size)
    .refine((value) => !value.includes(String.fromCharCode(0)) && value.isWellFormed());
const units: Record<string, number> = { s: 1000, m: 60000, h: 3600000, d: 86400000 };
export function parseDuration(input: string): number {
  if (!/^[+-]?\d{1,5}[smhd]$/.test(input)) throw new Error('Use a duration like 15m or 2h.');
  return Number(input.slice(0, -1)) * (units[input.slice(-1)] ?? 0);
}
const duration = z
  .string()
  .regex(/^\d{1,5}[smhd]$/)
  .refine(
    (s) =>
      /^\d{1,5}[smhd]$/.test(s) &&
      parseDuration(s) > 0 &&
      parseDuration(s) <= RULE_WINDOW_MAX_DAYS * 86_400_000,
    'Use a positive window of at most 90 days.'
  );
const field = z.enum(RULE_FIELDS);
const action = z.enum(EVENT_ACTIONS);
const scalar = z.union([text(300), z.number().finite()]);
const name = z.string().regex(/^[a-z][a-z0-9_]{0,59}$/);
export const CONDITION_OPERATORS = [
  'equals',
  'in',
  'prefix',
  'exists',
  'gt',
  'gte',
  'lt',
  'lte',
  'in_list',
  'not_in_list',
] as const;
export const conditionSchema = z
  .strictObject({
    field,
    equals: scalar.optional(),
    in: z.array(scalar).min(1).max(100).optional(),
    prefix: text(300).optional(),
    exists: z.boolean().optional(),
    gt: z.number().optional(),
    gte: z.number().optional(),
    lt: z.number().optional(),
    lte: z.number().optional(),
    in_list: name.optional(),
    not_in_list: name.optional(),
  })
  .refine(
    (c) => CONDITION_OPERATORS.filter((k) => c[k] !== undefined).length === 1,
    'Choose one comparison per condition.'
  );
export type RuleCondition = z.infer<typeof conditionSchema>;
export function operatorOf(c: RuleCondition) {
  const key = CONDITION_OPERATORS.find((k) => c[k] !== undefined);
  if (key === undefined) throw new Error('The condition is missing its operator.');
  return key;
}
const total = z.int().min(1).max(10000);
const group = z.enum(['identity', 'network']);
export const ALERT_SUBJECTS = ['identity', 'network', 'target', 'user_agent'] as const;
export type AlertSubject = (typeof ALERT_SUBJECTS)[number];
const alertSubject = z.enum(ALERT_SUBJECTS);
const match = z
  .strictObject({
    single: z.strictObject({}).optional(),
    threshold: z
      .strictObject({
        window: duration,
        group_by: z.array(field).min(1).max(3),
        count: total.optional(),
        distinct: z
          .array(
            z.strictObject({
              field,
              fallback: z.union([field, z.array(field).min(1).max(3)]).optional(),
              count: total,
            })
          )
          .min(1)
          .max(3)
          .optional(),
      })
      .optional(),
    sequence: z
      .strictObject({
        window: duration,
        by: group,
        steps: z
          .array(
            z.strictObject({
              name,
              actions: z.array(action).min(1).max(12),
              key: z.enum(['identity', 'target_identity', 'network']).optional(),
              count: total.optional(),
              where: z.array(conditionSchema).max(20).optional(),
              unless: z.array(conditionSchema).max(20).optional(),
            })
          )
          .min(2)
          .max(4),
      })
      .optional(),
    first_seen: z
      .strictObject({
        by: z.literal('identity'),
        fields: z
          .array(
            z.strictObject({
              field: z.enum(BASELINE_FIELDS),
              fallback: z.enum(BASELINE_FIELDS).optional(),
            })
          )
          .min(1)
          .max(3),
        combine: z.enum(['any', 'all']).optional(),
        needs_history: z.boolean().optional(),
      })
      .optional(),
    anomaly: z
      .strictObject({
        window: duration,
        by: alertSubject,
        min_events: total.optional(),
        baseline_multiplier: z.number().finite().min(1.5).max(100).optional(),
        mad_zscore_min: z.number().finite().min(1).max(25).optional(),
        off_hours_circadian_min: z.number().finite().min(0.1).max(1).optional(),
        spray_entropy: z
          .strictObject({
            field: z.enum(SPRAY_ENTROPY_FIELDS),
            min_distinct: z.int().min(2).max(10000),
            min_entropy: z.number().finite().min(0).max(1).optional(),
          })
          .optional(),
        beaconing: z
          .strictObject({
            max_cv: z.number().finite().gt(0).max(1).optional(),
            min_regularity: z.number().finite().min(0.2).max(1),
            min_intervals: z.int().min(3).max(500).optional(),
          })
          .optional(),
        needs_history: z.boolean().optional(),
      })
      .optional(),
  })
  .refine(
    (value) => MATCH_KINDS.filter((name) => value[name] !== undefined).length === 1,
    'Choose one match type.'
  );
const fixture = z.strictObject({
  at: z.string().regex(/^[+-]?\d{1,5}[smhd]$/),
  action,
  outcome: z.enum(EVENT_OUTCOMES).optional(),
  actor: z.strictObject({ kind: z.enum(EVENT_ACTOR_KINDS), id: text(200).optional() }).optional(),
  target: z.strictObject({ kind: text(100), id: text(200).optional() }).optional(),
  source: name.optional(),
  country: z
    .string()
    .regex(/^[A-Z]{2}$/)
    .optional(),
  asn: z.int().min(0).max(4294967295).optional(),
  ip: text(45).optional(),
  user_agent: text(500).optional(),
  address_lists: z.array(z.enum(ADDRESS_LISTS)).max(3).optional(),
  repeat: z.int().min(1).max(200).optional(),
  every: duration.optional(),
});
export type FixtureEvent = z.infer<typeof fixture>;
const test = z.strictObject({
  name: text(120),
  expect: z.enum(['fire', 'no_fire']),
  events: z.array(fixture).min(1).max(100),
  lists: z.record(name, z.array(text(300)).max(100)).optional(),
  context: z
    .array(z.strictObject({ identity: text(320), team_admin: z.boolean() }))
    .max(50)
    .optional(),
});
export type RuleTest = z.infer<typeof test>;
export const ruleDocumentSchema = z.strictObject({
  key: z.string().regex(/^[a-z][a-z_]{0,59}$/),
  title: text(150),
  description: text(1200),
  severity: z.enum(SEVERITIES),
  events: z.strictObject({
    actions: z.array(action).min(1).max(24),
    where: z.array(conditionSchema).max(20).optional(),
    unless: z.array(conditionSchema).max(20).optional(),
    action_where: z.partialRecord(action, z.array(conditionSchema).min(1).max(10)).optional(),
  }),
  match,
  alert: z.strictObject({
    subject: z.array(alertSubject).min(1).max(2),
    title: text(250),
    severity_for_team_admins: z.enum(SEVERITIES).optional(),
  }),
  tests: z.array(test).max(20).optional(),
});
export type RuleDocument = z.infer<typeof ruleDocumentSchema>;
export type RuleValidation = { ok: true; document: RuleDocument } | { ok: false; issues: string[] };
export function hasBothTestKinds(d: RuleDocument) {
  return new Set(d.tests?.map((t) => t.expect)).size === 2;
}
function allRuleConditions(d: RuleDocument): RuleCondition[] {
  const actionWhere = Object.values(d.events.action_where ?? {}).flatMap((list) => list ?? []);
  const stepConditions =
    d.match.sequence?.steps.flatMap((s) => [...(s.where ?? []), ...(s.unless ?? [])]) ?? [];
  return [...(d.events.where ?? []), ...(d.events.unless ?? []), ...actionWhere, ...stepConditions];
}
export function ruleListNames(d: RuleDocument) {
  return [...new Set(allRuleConditions(d).flatMap((c) => c.in_list ?? c.not_in_list ?? []))].sort();
}
export function matchKindOf(d: RuleDocument) {
  return MATCH_KINDS.find((k) => d.match[k] !== undefined) ?? 'single';
}
export function validateRuleDocument(value: unknown): RuleValidation {
  const result = ruleDocumentSchema.safeParse(value);
  if (!result.success)
    return {
      ok: false,
      issues: result.error.issues
        .slice(0, 20)
        .map((issue) => [issue.path.join('.'), issue.message].filter(Boolean).join(' - ')),
    };
  const d = result.data;
  const issues: string[] = [];
  const { threshold, sequence, first_seen: first, anomaly } = d.match;
  if (new Set(d.events.actions).size !== d.events.actions.length)
    issues.push('Select each action once.');
  if (new Set(d.alert.subject).size !== d.alert.subject.length)
    issues.push('Select each subject once.');
  if (d.alert.subject.includes('target') && d.alert.subject.includes('user_agent'))
    issues.push('Choose either target or user_agent as the subject, not both.');
  if (/\{|\}/.test(d.alert.title.replaceAll('{count}', '').replaceAll('{minutes}', '')))
    issues.push('Only {count} and {minutes} can be inserted into a summary.');
  for (const act of Object.keys(d.events.action_where ?? {})) {
    if (!d.events.actions.some((selected) => selected === act))
      issues.push('Scope action_where only to selected actions.');
  }
  for (const c of allRuleConditions(d)) {
    const kind = RULE_FIELD_TYPES[c.field];
    const op = operatorOf(c);
    if (
      (['gt', 'gte', 'lt', 'lte'].includes(op) && kind !== 'number') ||
      (op === 'prefix' && kind !== 'text')
    )
      issues.push('Comparison does not match ' + c.field + '.');
    if (kind === 'set' && !['equals', 'in', 'exists'].includes(op))
      issues.push('Use equals, in or exists for labels.');
    const values = c.in ?? (c.equals === undefined ? [] : [c.equals]);
    if (values.some((v) => typeof v !== (kind === 'number' ? 'number' : 'string')))
      issues.push('Check the value type for ' + c.field + '.');
  }
  if (threshold) {
    if (!threshold.distinct && !threshold.count) issues.push('Give at least one threshold.');
    for (const s of d.alert.subject) {
      const matched =
        s === 'target'
          ? threshold.group_by.includes('target_id') && threshold.group_by.includes('target_kind')
          : s === 'user_agent'
            ? threshold.group_by.includes('user_agent')
            : threshold.group_by.includes(s) ||
              (s === 'identity' && threshold.group_by.includes('target_identity'));
      if (!matched) issues.push('Group the threshold by its subject.');
    }
    if (
      threshold.distinct?.some((entry) => {
        const distinctFields = [
          entry.field,
          ...(entry.fallback === undefined
            ? []
            : Array.isArray(entry.fallback)
              ? entry.fallback
              : [entry.fallback]),
        ];
        return distinctFields.some((f) => RULE_FIELD_TYPES[f] === 'set');
      })
    )
      issues.push('Count distinct values only on single-value fields.');
    if (threshold.group_by.some((k) => RULE_FIELD_TYPES[k] === 'set'))
      issues.push('Group by individual values.');
  }
  if (sequence) {
    if (d.alert.subject.length !== 1 || d.alert.subject[0] !== sequence.by)
      issues.push('Use one subject matching the sequence key.');
    const names = new Set<string>();
    const actions = new Set<string>();
    for (const [i, s] of sequence.steps.entries()) {
      if (names.has(s.name)) issues.push('Give each stage a different name.');
      names.add(s.name);
      if (s.count !== undefined && i !== sequence.steps.length - 1)
        issues.push('Only the last stage can require a count.');
      if (((s.key ?? sequence.by) === 'network') !== (sequence.by === 'network'))
        issues.push('Use compatible keys for every stage.');
      for (const a of s.actions) {
        if (actions.has(a) || !d.events.actions.includes(a))
          issues.push('Each stage needs its own selected actions.');
        actions.add(a);
      }
    }
  }
  if (first && (d.alert.subject.length !== 1 || d.alert.subject[0] !== 'identity'))
    issues.push('A history comparison requires one identity.');
  if (anomaly) {
    if (d.alert.subject.length !== 1 || d.alert.subject[0] !== anomaly.by)
      issues.push('Use one subject matching the anomaly key.');
    const hasCriterion =
      anomaly.baseline_multiplier !== undefined ||
      anomaly.mad_zscore_min !== undefined ||
      anomaly.off_hours_circadian_min !== undefined ||
      anomaly.spray_entropy !== undefined ||
      anomaly.beaconing !== undefined;
    if (!hasCriterion) issues.push('Specify at least one anomaly criterion.');
  }
  let size = 0;
  const titles = new Set<string>();
  for (const t of d.tests ?? []) {
    if (titles.has(t.name)) issues.push('Give each example a different name.');
    titles.add(t.name);
    for (const event of t.events) {
      size += event.repeat ?? 1;
      if (!d.events.actions.includes(event.action))
        issues.push('Use a selected action in the examples.');
      if (event.every !== undefined && (event.repeat ?? 1) < 2)
        issues.push('Spacing applies to repeated events.');
    }
  }
  if (size > MAX_FIXTURE_EVENTS) issues.push('Use at most 1000 sample records in total.');
  return issues.length > 0
    ? { ok: false, issues: [...new Set(issues)] }
    : { ok: true, document: d };
}
