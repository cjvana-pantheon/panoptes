// What the ticketing screen reads, edits and checks before it sends anything.
import {
  COVERAGE_STATUSES,
  type JiraFieldMapping,
  type JiraOption,
  SEVERITIES,
  TICKETING_FIELD_CHECKS,
  TICKETING_GROUPING_MODES,
  TICKETING_ITEM_STATES,
  TICKETING_SYNC_LINK_STATES,
  TICKETING_SYNC_MODES,
  TICKETING_SYNC_RUN_STATUSES,
  TICKET_ACTIONS,
  TICKET_ACTION_OUTCOMES,
  TRUST_LEVELS,
  type TicketAction,
  type TicketActionOutcome,
  type TicketingGroupingMode,
  type TicketingItemState,
  type TicketingSyncLinkState,
  type TicketingSyncRunStatus,
  jiraFieldMappingSchema,
} from '@panoptes/core';
import { z } from 'zod';
import type { Problems } from './fleet-model.js';
import { endOfDay, entriesOf } from './licenses-model.js';
import { type Tone, safeJsonParse } from './parity-ui.js';
import { outside } from './workflow-ui.js';

const count = z.int().min(0);
const time = z.string().nullable();
const severity = z.enum(SEVERITIES);
const ISSUE_KEY = /^[A-Z][A-Z0-9_]{1,15}-[0-9]{1,10}$/;

export const policySchema = z.object({
  id: z.guid(),
  name: outside,
  alert_sink_id: z.guid().nullable(),
  project_key: z.string(),
  issue_type: z.string(),
  mode: z.enum(TICKETING_SYNC_MODES),
  grouping_mode: z.enum(TICKETING_GROUPING_MODES),
  min_severity: severity,
  kev_bypasses_min_severity: z.boolean(),
  require_fix_available: z.boolean(),
  bypass_fix_gate_for_kev: z.boolean(),
  exclude_sandbox: z.boolean(),
  skip_p2_not_exploitable: z.boolean(),
  honor_vex_not_affected: z.boolean(),
  allow_lower_only_writeback: z.boolean(),
  auto_close_resolved: z.boolean(),
  reopen_window_days: count,
  close_transitions: z.array(z.string()),
  reopen_transitions: z.array(z.string()),
  max_creates_per_run: count,
  sync_interval_minutes: count,
  max_description_chars: count,
  exclude_path_globs: z.array(z.string()),
  field_mapping: jiraFieldMappingSchema,
  labels: z.array(z.string()),
  enabled: z.boolean(),
  approved_at: time,
  next_run_at: time,
  last_run_at: time,
  last_run_status: z.enum(TICKETING_SYNC_RUN_STATUSES).nullable(),
});
export type Policy = z.output<typeof policySchema>;
export const policiesSchema = z.object({ items: z.array(policySchema) });

export const runSchema = z.object({
  id: z.guid(),
  policy_id: z.guid(),
  mode: z.enum(TICKETING_SYNC_MODES),
  status: z.enum(TICKETING_SYNC_RUN_STATUSES),
  finding_count: count,
  tracked_count: count,
  created_count: count,
  updated_count: count,
  closed_count: count,
  reopened_count: count,
  deferred_count: count,
  error_count: count,
  unresolved_create_count: count,
  skipped_counts: z.record(z.string(), count),
  field_check: z.enum(TICKETING_FIELD_CHECKS),
  field_problems: z.array(outside),
  coverage_status: z.enum(COVERAGE_STATUSES).nullable(),
  summary: outside,
  started_at: z.string(),
  finished_at: z.string(),
});
export type Run = z.output<typeof runSchema>;

export const actionSchema = z.object({
  position: count,
  action: z.enum(TICKET_ACTIONS),
  outcome: z.enum(TICKET_ACTION_OUTCOMES),
  group_label: outside,
  part_index: count,
  issue_key: z.string().nullable(),
  note: outside.nullable(),
  detail: outside,
});
export type Action = z.output<typeof actionSchema>;

export const planSchema = z.object({
  as_of: z.string(),
  mode: z.enum(TICKETING_SYNC_MODES),
  coverage_status: z.enum(COVERAGE_STATUSES),
  finding_count: count,
  tracked_count: count,
  skipped_counts: z.record(z.string(), count),
  new_tickets: count,
  actions_total: count,
  actions: z.array(actionSchema),
});
export type Plan = z.output<typeof planSchema>;

export const linkSchema = z.object({
  id: z.guid(),
  policy_id: z.guid(),
  group_label: outside,
  part_index: count,
  marker: z.string().regex(/^panoptes-[0-9a-f]{24}$/),
  // Both become part of a link's address.
  site_url: z.string().regex(/^https:\/\/[^/?#@\s]+$/),
  /** Where the policy's connection points now. Only the list has it. */
  sink_site_url: z
    .string()
    .regex(/^https:\/\/[^/?#@\s]+$/)
    .nullable()
    .default(null),
  external_issue_key: z.string().regex(ISSUE_KEY).nullable(),
  state: z.enum(TICKETING_SYNC_LINK_STATES),
  original_severity: severity,
  synced_severity: severity.nullable(),
  kev_flagged: z.boolean(),
  manual_override_fields: z.array(z.string()),
  excepted_at: time,
  exception_until: time,
  exception_note: outside.nullable(),
  last_error: outside.nullable(),
  closed_at: time,
  last_synced_at: time,
  created_at: z.string(),
});
export type TicketLink = z.output<typeof linkSchema>;

export const itemSchema = z.object({
  id: z.guid(),
  vuln_id: z.string(),
  resource_name: outside,
  package_name: outside,
  installed_versions: z.array(outside),
  fixed_versions: z.array(outside),
  fixed_os_builds: z.array(outside),
  location_path: outside,
  original_severity: severity,
  effective_severity: severity.nullable(),
  first_detected: z.string(),
  state: z.enum(TICKETING_ITEM_STATES),
  state_reason: z.string(),
  superseded_at: time,
});
export type Item = z.output<typeof itemSchema>;

export const sinksSchema = z.object({
  items: z.array(z.object({ id: z.guid(), name: outside })),
});
export type Sink = z.output<typeof sinksSchema>['items'][number];

interface Shown {
  readonly title: string;
  readonly tone: Tone;
}

export const GROUPING_TEXT: Record<TicketingGroupingMode, string> = {
  per_resource_severity_date: 'One per resource group, severity and day first seen',
  per_owner_remediation_unit: 'One per owner and package',
  per_finding: 'One per finding',
};
export const RUN_TEXT: Record<TicketingSyncRunStatus, Shown> = {
  ok: { title: 'Finished', tone: 'go' },
  partial: { title: 'Finished in part', tone: 'warn' },
  error: { title: 'Failed', tone: 'stop' },
};
export const LINK_TEXT: Record<TicketingSyncLinkState, Shown> = {
  creating: { title: 'Being created', tone: 'neutral' },
  create_unknown: { title: 'Create not confirmed', tone: 'stop' },
  create_failed: { title: 'Not created yet', tone: 'warn' },
  open: { title: 'Open', tone: 'neutral' },
  closed_by_automation: { title: 'Closed by Panoptes', tone: 'go' },
  closed_manual: { title: 'Closed by a person', tone: 'neutral' },
  missing: { title: 'Missing in Jira', tone: 'stop' },
};
/** The states `ticketing.link_resolve` takes an answer for. */
const UNSETTLED: readonly TicketingSyncLinkState[] = ['creating', 'create_unknown', 'missing'];
type Placed = Pick<TicketLink, 'site_url' | 'sink_site_url'>;
/** Whether the policy's connection now points at another Jira site than this ticket is on. */
export const isElsewhere = (link: Placed): boolean =>
  link.sink_site_url !== null && link.sink_site_url !== link.site_url;
export const needsAnswer = (link: Placed & Pick<TicketLink, 'state'>): boolean =>
  UNSETTLED.includes(link.state) || isElsewhere(link);

export const ITEM_TEXT: Record<TicketingItemState, Shown> = {
  open: { title: 'Open', tone: 'warn' },
  resolved: { title: 'Fixed', tone: 'go' },
  withdrawn_claim: { title: 'Claim withdrawn', tone: 'warn' },
  resource_retired: { title: 'Resource gone', tone: 'neutral' },
  filtered_by_policy: { title: 'Left out by a rule', tone: 'neutral' },
  moved: { title: 'Would go on another ticket', tone: 'neutral' },
};
export const ACTION_TEXT: Record<TicketAction, string> = {
  create: 'Create a ticket',
  adopt: 'Track a ticket Jira already has',
  set_severity: 'Lower the severity',
  set_kev: 'Mark as known exploited',
  update_description: 'Update the description',
  comment: 'Add a comment',
  attach: 'Attach the findings file',
  close: 'Close the ticket',
  reopen: 'Reopen the ticket',
  attention: 'Needs a person',
};
export const OUTCOME_TEXT: Record<TicketActionOutcome, Shown> = {
  planned: { title: 'Planned', tone: 'neutral' },
  done: { title: 'Done', tone: 'go' },
  deferred: { title: 'Left for a later run', tone: 'warn' },
  blocked: { title: 'Blocked', tone: 'stop' },
  failed: { title: 'Failed', tone: 'stop' },
  unknown: { title: 'No answer from Jira', tone: 'stop' },
};

const REASON_TEXT: Readonly<Record<string, string>> = {
  fixed_build: 'the running OS build has the fix',
  excluded_path: 'on an excluded path',
  excluded_resource: 'on a resource a classification rule hides',
  sandbox: 'on a sandbox resource',
  vex_not_affected: 'cleared by a VEX statement',
  not_exploitable: 'rated not exploitable',
  no_fix_available: 'no fix is known',
  severity_unknown: 'no severity is known',
  below_min_severity: 'below the lowest severity',
  affected: 'still affected',
  os_build_fixed: 'the running OS build has the fix',
  group_changed: 'its group changed',
  resource_retired: 'the resource is gone',
  claim_withdrawn: 'the same version is still installed, so this is not a fix',
  not_confirmed: 'no newer full package list confirms a fix',
  package_removed: 'the package is gone',
  version_changed: 'the package has another version, and that one was checked',
  not_checked: 'the package has another version that nobody checked yet',
  left_out: 'left out of the inventory',
};
export const reasonText = (reason: string): string =>
  Object.hasOwn(REASON_TEXT, reason)
    ? (REASON_TEXT[reason] ?? '')
    : reason.replaceAll('_', ' ').toLowerCase();

/** Why findings get no ticket, the biggest group first. */
export const skippedLines = (counts: Readonly<Record<string, number>>): string[] =>
  Object.entries(counts)
    .filter(([, found]) => found > 0)
    .sort(([a, x], [b, y]) => y - x || a.localeCompare(b))
    .map(([reason, found]) => `${found.toLocaleString('en-US')}: ${reasonText(reason)}`);

export const COVERAGE_TEXT: Record<(typeof COVERAGE_STATUSES)[number], string> = {
  complete: '',
  partial: 'Some resources are missing, old or not checked, so findings can be missing here.',
  no_data: 'No resource has sent a full package list, so there is nothing to plan from.',
};

const detailShape = z
  .object({
    summary: z.string().optional(),
    severity: severity.nullable().optional(),
    from: severity.nullable().optional(),
    to: severity.optional(),
    findings: count.optional(),
    added: count.optional(),
    labels: z.array(z.string()).optional(),
    fields: z.record(z.string(), z.unknown()).optional(),
    left_empty: z.array(z.string()).optional(),
    description: z.string().optional(),
  })
  .catch({});
const optionShape = z.union([
  z.object({ value: z.string() }).transform((option) => option.value),
  z.object({ id: z.string() }).transform((option) => `option ${option.id}`),
  z.number().transform(String),
]);

/** The parts of a planned write that a person can check, and the ticket text on its own. */
export function actionDetail(action: Pick<Action, 'detail'>): {
  readonly lines: readonly string[];
  readonly description: string | null;
} {
  const detail = detailShape.parse(safeJsonParse(action.detail.text));
  const lines: string[] = [];
  if (detail.to !== undefined) lines.push(`Severity: ${detail.from ?? 'none'} to ${detail.to}`);
  else if (detail.severity) lines.push(`Severity: ${detail.severity}`);
  if (detail.findings !== undefined) lines.push(`Findings: ${String(detail.findings)}`);
  if (detail.added !== undefined) lines.push(`New findings: ${String(detail.added)}`);
  if (detail.labels?.length) lines.push(`Labels: ${detail.labels.join(', ')}`);
  for (const [field, value] of Object.entries(detail.fields ?? {})) {
    const shown = optionShape.safeParse(value);
    lines.push(`${field}: ${shown.success ? shown.data : JSON.stringify(value)}`);
  }
  for (const left of detail.left_empty ?? []) lines.push(`Left empty, ${left}`);
  return { lines, description: detail.description ?? null };
}

export function stateOf(policy: Pick<Policy, 'enabled' | 'mode'>): Shown {
  if (!policy.enabled) return { title: 'Off', tone: 'neutral' };
  return policy.mode === 'live'
    ? { title: 'Live', tone: 'signal' }
    : { title: 'Preview', tone: 'neutral' };
}

/** When the plan of a policy as it is now would be carried out. */
export const planNote = (policy: Pick<Policy, 'enabled' | 'mode'>): string =>
  !policy.enabled
    ? 'This policy is off, so no run makes these changes.'
    : policy.mode === 'live'
      ? 'The next run makes these changes.'
      : 'Nothing is written to Jira. To approve a plan, open a stored preview under Runs.';

/** Why this preview can't be approved, as far as the screen can tell. The server checks the rest. */
export function approvalBlock(
  policy: Pick<Policy, 'enabled' | 'alert_sink_id'>,
  run: Pick<Run, 'status' | 'field_check'>
): string | null {
  if (!policy.enabled) return 'Turn the policy on first.';
  if (policy.alert_sink_id === null) return 'Choose a Jira connection for the policy first.';
  if (run.status === 'error') return 'This preview failed, so there is no plan to approve.';
  if (run.field_check === 'failed')
    return 'Jira does not have every mapped field and option. Fix them, then use the next preview.';
  if (run.field_check === 'not_checked')
    return 'Jira could not be asked about the mapped fields, so this preview cannot be approved.';
  return null;
}

/** What a run did, without the zeros. */
export function runCounts(run: Run): string {
  const parts = [
    [run.created_count, run.mode === 'live' ? 'created' : 'to create'],
    [run.updated_count, run.mode === 'live' ? 'updated' : 'to update'],
    [run.closed_count, run.mode === 'live' ? 'closed' : 'to close'],
    [run.reopened_count, run.mode === 'live' ? 'reopened' : 'to reopen'],
    [run.deferred_count, 'left for later'],
    [run.error_count, 'failed'],
  ] as const;
  const shown = parts.flatMap(([found, what]) =>
    found === 0 ? [] : [`${found.toLocaleString('en-US')} ${what}`]
  );
  return shown.length === 0 ? 'No changes' : shown.join(', ');
}

export const issueUrl = (link: Pick<TicketLink, 'site_url' | 'external_issue_key'>) =>
  link.external_issue_key === null ? null : `${link.site_url}/browse/${link.external_issue_key}`;
/** The Jira search that finds a ticket by its marker label. */
export const markerUrl = (link: Placed & Pick<TicketLink, 'marker'>): string =>
  `${link.sink_site_url ?? link.site_url}/issues/?jql=${encodeURIComponent(`labels = "${link.marker}"`)}`;

/** The key as Jira writes it, or null when it is not one. */
export function issueKey(text: string): string | null {
  const key = text.trim().toUpperCase();
  return ISSUE_KEY.test(key) ? key : null;
}

/** Whether an exception counts at `now`. One with a past end date is over by itself. */
export const underException = (
  link: Pick<TicketLink, 'excepted_at' | 'exception_until'>,
  now: number
): boolean =>
  link.excepted_at !== null &&
  (link.exception_until === null || Date.parse(link.exception_until) > now);
export function exceptionProblem(day: string, now: Date): string | undefined {
  if (day === '') return undefined;
  const end = endOfDay(day);
  return Number.isNaN(end.getTime()) || end <= now ? 'Choose a day that is not over.' : undefined;
}

const LEVELS = [...SEVERITIES].reverse();
export const SELECT_OPTIONS = {
  severity: LEVELS,
  kev: ['yes', 'no'],
  public_facing: ['yes', 'no'],
  urgent_sla: ['yes', 'no'],
  trust_level: TRUST_LEVELS,
} as const;
type SelectFact = keyof typeof SELECT_OPTIONS;
export const FACTS = [
  'severity',
  'squad',
  'criticality',
  'kev',
  'public_facing',
  'urgent_sla',
  'trust_level',
] as const;
export type Fact = (typeof FACTS)[number];
export const FACT_TEXT: Record<Fact, { title: string; help: string }> = {
  severity: { title: 'Severity', help: 'A single-select field.' },
  squad: { title: 'Squad', help: 'A single-select field, filled from the owner.' },
  criticality: { title: 'Criticality', help: 'A number field. Takes the risk score, 1 to 5.' },
  kev: { title: 'Known exploited', help: 'A single-select field.' },
  public_facing: { title: 'Public facing', help: 'A single-select field.' },
  urgent_sla: { title: 'Urgent SLA', help: 'A single-select field.' },
  trust_level: { title: 'Trust level', help: 'A single-select field.' },
};
export const isSelect = (fact: Fact): fact is SelectFact => fact in SELECT_OPTIONS;

export interface MappingDraft {
  readonly field: Record<Fact, string>;
  /** By fact, then by the value it stands for. */
  readonly options: Record<SelectFact, Record<string, string>>;
  readonly squads: string;
}

/** `id:` marks an option by its Jira id. A label that starts like one of the marks gets `label:`. */
const optionText = (option: JiraOption): string =>
  'id' in option
    ? `id:${option.id}`
    : /^(id|label):/i.test(option.value)
      ? `label:${option.value}`
      : option.value;
function optionOf(text: string): JiraOption | null {
  const trimmed = text.trim();
  const id = /^id:\s*([A-Za-z0-9_-]{1,64})$/i.exec(trimmed)?.[1];
  if (id !== undefined) return { id };
  if (/^id:/i.test(trimmed)) return null;
  const value = trimmed.replace(/^label:/i, '').trim();
  return value === '' || value.length > 255 || /\p{C}/u.test(value) ? null : { value };
}

function mappingDraft(mapping: JiraFieldMapping): MappingDraft {
  const texts = (fact: SelectFact) => {
    const stored = mapping[`${fact}_options`] as Readonly<Record<string, JiraOption>> | undefined;
    return Object.fromEntries(
      SELECT_OPTIONS[fact].map((name) => {
        const option = stored?.[name];
        return [name, option === undefined ? '' : optionText(option)];
      })
    );
  };
  return {
    field: Object.fromEntries(
      FACTS.map((fact) => [fact, mapping[`${fact}_field_id`] ?? ''])
    ) as Record<Fact, string>,
    options: {
      severity: texts('severity'),
      kev: texts('kev'),
      public_facing: texts('public_facing'),
      urgent_sla: texts('urgent_sla'),
      trust_level: texts('trust_level'),
    },
    squads: Object.entries(mapping.squad_options ?? {})
      .map(([team, option]) => `${team} = ${optionText(option)}`)
      .join('\n'),
  };
}

const fieldId = (text: string): string | null =>
  /^(?:customfield_)?([0-9]{1,8})$/.exec(text.trim())?.[1] ?? null;

/** Owner teams and their options, or what is wrong with a line. */
function squadsOf(text: string): Record<string, JiraOption> | string {
  const squads: Record<string, JiraOption> = {};
  for (const line of entriesOf(text)) {
    const at = line.indexOf('=');
    const team = line.slice(0, Math.max(at, 0)).trim();
    const option = optionOf(line.slice(at + 1));
    if (at < 1 || team === '' || team.length > 120 || option === null)
      return `"${line.slice(0, 60)}": write the owner, = and the Jira option.`;
    if (Object.hasOwn(squads, team)) return `"${team.slice(0, 60)}" is listed twice.`;
    Object.defineProperty(squads, team, { value: option, enumerable: true });
  }
  return squads;
}

/** A field, the squad list, or one option such as `severity.high`: the box that needs the fix. */
export type MappingField = Fact | 'squads' | `${SelectFact}.${string}`;
export function mappingProblems(draft: MappingDraft): Problems<MappingField> {
  const problems: Problems<MappingField> = {};
  const used = new Map<string, Fact>();
  for (const fact of FACTS) {
    const text = draft.field[fact].trim();
    const texts = isSelect(fact) ? draft.options[fact] : {};
    const filled = fact === 'squad' ? draft.squads.trim() !== '' : hasText(texts);
    if (text === '') {
      if (filled) problems[fact] = 'Give the field ID too, or clear the options.';
      continue;
    }
    const id = fieldId(text);
    const other = id === null ? undefined : used.get(id);
    if (id === null) problems[fact] = 'Use a field ID such as customfield_10050.';
    else if (other !== undefined)
      problems[fact] = `${FACT_TEXT[other].title} already uses this field.`;
    else used.set(id, fact);
    if (fact === 'squad') {
      const squads = squadsOf(draft.squads);
      if (typeof squads === 'string') problems.squads = squads;
      else if (Object.keys(squads).length === 0) problems.squads = 'Give an option for each owner.';
    }
    if (isSelect(fact))
      for (const name of SELECT_OPTIONS[fact])
        if (optionOf(draft.options[fact][name] ?? '') === null)
          problems[`${fact}.${name}`] = 'Give the Jira option.';
  }
  return problems;
}
const hasText = (texts: Readonly<Record<string, string>>): boolean =>
  Object.values(texts).some((text) => text.trim() !== '');

/** Only for a draft without problems. */
function mappingInput(draft: MappingDraft): JiraFieldMapping {
  const mapping: Record<string, unknown> = {};
  for (const fact of FACTS) {
    const id = fieldId(draft.field[fact]);
    if (id === null) continue;
    mapping[`${fact}_field_id`] = `customfield_${id}`;
    if (fact === 'squad') mapping.squad_options = squadsOf(draft.squads);
    if (isSelect(fact)) {
      mapping[`${fact}_options`] = Object.fromEntries(
        SELECT_OPTIONS[fact].map((name) => [name, optionOf(draft.options[fact][name] ?? '')])
      );
    }
  }
  return jiraFieldMappingSchema.parse(mapping);
}

export const SWITCHES = [
  'kev_bypasses_min_severity',
  'require_fix_available',
  'bypass_fix_gate_for_kev',
  'exclude_sandbox',
  'skip_p2_not_exploitable',
  'honor_vex_not_affected',
  'auto_close_resolved',
  'allow_lower_only_writeback',
  'enabled',
] as const;
export type Switch = (typeof SWITCHES)[number];
export const NUMBERS = {
  reopen_window_days: { min: 0, max: 90 },
  max_creates_per_run: { min: 1, max: 200 },
  sync_interval_minutes: { min: 15, max: 1440 },
  max_description_chars: { min: 4000, max: 32000 },
} as const;
export type NumberField = keyof typeof NUMBERS;
const LISTS = ['close_transitions', 'reopen_transitions', 'exclude_path_globs', 'labels'] as const;
export type ListField = (typeof LISTS)[number];

export interface PolicyDraft
  extends Record<Switch, boolean>, Record<NumberField | ListField, string> {
  readonly name: string;
  readonly alert_sink_id: string;
  readonly project_key: string;
  readonly issue_type: string;
  readonly grouping_mode: TicketingGroupingMode;
  readonly min_severity: Policy['min_severity'];
  readonly mapping: MappingDraft;
}

/** A new policy starts here. Every value is sent, so what the form shows is what gets stored. */
const NEW_POLICY: Omit<
  Policy,
  | 'id'
  | 'name'
  | 'mode'
  | 'approved_at'
  | 'next_run_at'
  | 'last_run_at'
  | 'last_run_status'
  | 'project_key'
> = {
  alert_sink_id: null,
  issue_type: 'Task',
  grouping_mode: 'per_resource_severity_date',
  min_severity: 'medium',
  kev_bypasses_min_severity: true,
  require_fix_available: true,
  bypass_fix_gate_for_kev: true,
  exclude_sandbox: true,
  skip_p2_not_exploitable: true,
  honor_vex_not_affected: false,
  allow_lower_only_writeback: false,
  auto_close_resolved: true,
  reopen_window_days: 7,
  close_transitions: ['Done', 'Closed', 'Resolved'],
  reopen_transitions: ['Reopen', 'Reopened', 'To Do', 'Open'],
  max_creates_per_run: 25,
  sync_interval_minutes: 60,
  max_description_chars: 32000,
  exclude_path_globs: [],
  field_mapping: {},
  labels: ['panoptes'],
  enabled: false,
};

export function policyDraft(stored: Policy | null, sinks: readonly Sink[] = []): PolicyDraft {
  const from = stored ?? NEW_POLICY;
  const only = sinks.length === 1 ? sinks[0]!.id : '';
  return {
    ...(Object.fromEntries(SWITCHES.map((key) => [key, from[key]])) as Record<Switch, boolean>),
    ...(Object.fromEntries([
      ...(Object.keys(NUMBERS) as NumberField[]).map((key) => [key, String(from[key])]),
      ...LISTS.map((key) => [key, from[key].join('\n')]),
    ]) as Record<NumberField | ListField, string>),
    name: stored?.name.text ?? '',
    alert_sink_id: stored === null ? only : (stored.alert_sink_id ?? ''),
    project_key: stored?.project_key ?? '',
    issue_type: from.issue_type,
    grouping_mode: from.grouping_mode,
    min_severity: from.min_severity,
    mapping: mappingDraft(from.field_mapping),
  };
}

export type PolicyField =
  'name' | 'alert_sink_id' | 'project_key' | 'issue_type' | NumberField | ListField;

export function policyProblems(
  draft: PolicyDraft,
  taken: readonly string[],
  sinks: readonly Sink[]
): Problems<PolicyField> {
  const problems: Problems<PolicyField> = {};
  const name = draft.name.trim();
  if (name === '') problems.name = 'Give it a name.';
  else if (taken.some((other) => other.trim() === name))
    problems.name = 'Another policy has this name. Edit that one instead.';
  const sink = sinks.some((item) => item.id === draft.alert_sink_id);
  if (draft.alert_sink_id !== '' && !sink)
    problems.alert_sink_id = 'This connection was removed. Choose another one.';
  else if (draft.enabled && !sink)
    problems.alert_sink_id = 'Choose a Jira connection, or leave the policy off.';
  if (!/^[A-Z][A-Z0-9_]{1,15}$/.test(draft.project_key.trim().toUpperCase()))
    problems.project_key = 'Use a project key such as SEC.';
  if (draft.issue_type.trim() === '') problems.issue_type = 'Give an issue type such as Task.';
  for (const key of Object.keys(NUMBERS) as NumberField[]) {
    const { min, max } = NUMBERS[key];
    const text = draft[key].trim();
    const value = Number(text);
    if (!/^[0-9]{1,6}$/.test(text) || value < min || value > max)
      problems[key] = `Use a whole number from ${String(min)} to ${String(max)}.`;
  }
  for (const key of ['close_transitions', 'reopen_transitions'] as const) {
    const names = entriesOf(draft[key]);
    if (names.length < 1 || names.length > 10 || names.some((entry) => entry.length > 120))
      problems[key] = 'Give 1 to 10 names, each up to 120 characters.';
  }
  const globs = entriesOf(draft.exclude_path_globs);
  if (globs.length > 32 || globs.some((glob) => glob.length > 200))
    problems.exclude_path_globs = 'Use at most 32 paths, each up to 200 characters.';
  const labels = entriesOf(draft.labels);
  const wrong = labels.find(
    (text) => !/^[A-Za-z0-9._-]{1,64}$/.test(text) || /^panoptes-[0-9a-f]{24}$/.test(text)
  );
  if (labels.length > 10) problems.labels = 'Use at most 10 labels.';
  else if (wrong !== undefined)
    problems.labels = `"${wrong.slice(0, 40)}": use letters, digits, dots, dashes and underscores. The form that marks one ticket is taken.`;
  return problems;
}

/**
 * What to send: every setting for a new policy, and only what changed for a stored one. Only for a
 * draft without problems.
 */
export function policyInput(draft: PolicyDraft, stored: Policy | null) {
  const next = {
    alert_sink_id: draft.alert_sink_id === '' ? null : draft.alert_sink_id,
    project_key: draft.project_key.trim().toUpperCase(),
    issue_type: draft.issue_type.trim(),
    grouping_mode: draft.grouping_mode,
    min_severity: draft.min_severity,
    ...Object.fromEntries(SWITCHES.map((key) => [key, draft[key]])),
    ...Object.fromEntries(
      (Object.keys(NUMBERS) as NumberField[]).map((k) => [k, Number(draft[k])])
    ),
    ...Object.fromEntries(LISTS.map((key) => [key, entriesOf(draft[key])])),
  };
  if (stored === null)
    return { name: draft.name.trim(), ...next, field_mapping: mappingInput(draft.mapping) };
  // Compared as text, because the stored mapping comes back with its keys in another order.
  const remapped =
    JSON.stringify(draft.mapping) !== JSON.stringify(mappingDraft(stored.field_mapping));
  return {
    name: stored.name.text,
    ...Object.fromEntries(
      Object.entries(next).filter(
        ([key, value]) => JSON.stringify(value) !== JSON.stringify(stored[key as keyof Policy])
      )
    ),
    ...(remapped ? { field_mapping: mappingInput(draft.mapping) } : {}),
  };
}
