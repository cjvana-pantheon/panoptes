// The stored rows of a ticketing policy, its tickets, their findings, and its runs.
import { z } from 'zod';
import { SEVERITIES } from './enums.js';
import { KEV_STATES } from './exploitability.js';
import { RESOURCE_SOFTWARE_LAYERS } from './fleet-inventory.js';
import { TICKET_ACTIONS, TICKET_ACTION_OUTCOMES } from './ticketing-actions.js';
import { jiraFieldMappingSchema } from './ticketing-fields.js';
import {
  TICKETING_GROUPING_MODES,
  TICKETING_ITEM_STATES,
  TICKETING_SYNC_LINK_STATES,
  TICKETING_SYNC_MODES,
  utcDate,
} from './ticketing-plan.js';
import { canonicalHash } from './ticketing-render.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

export const TICKETING_SYNC_RUN_STATUSES = ['ok', 'partial', 'error'] as const;
export type TicketingSyncRunStatus = (typeof TICKETING_SYNC_RUN_STATUSES)[number];

/** `not_checked`: Jira could not be asked, so the run says nothing about the mapped fields. */
export const TICKETING_FIELD_CHECKS = ['ok', 'failed', 'not_checked'] as const;
export type TicketingFieldCheck = (typeof TICKETING_FIELD_CHECKS)[number];

export const COVERAGE_STATUSES = ['complete', 'partial', 'no_data'] as const;

const uuid = z.guid();
const time = z.date();
const text = z.string();
const flag = z.boolean();
const count = z.int().min(0);
const outside = untrustedTextSchema;
const optionalOutside = outside.nullable();
const mark = (value: string | null) => (value === null ? null : untrusted(value));
const markAll = (values: readonly string[]) => values.map((value) => untrusted(value));

const ticketingSyncPolicyRow = z.object({
  id: uuid,
  name: text,
  alert_sink_id: uuid.nullable(),
  project_key: text,
  issue_type: text,
  mode: z.enum(TICKETING_SYNC_MODES),
  grouping_mode: z.enum(TICKETING_GROUPING_MODES),
  min_severity: z.enum(SEVERITIES),
  kev_bypasses_min_severity: flag,
  require_fix_available: flag,
  bypass_fix_gate_for_kev: flag,
  exclude_sandbox: flag,
  skip_p2_not_exploitable: flag,
  honor_vex_not_affected: flag,
  allow_lower_only_writeback: flag,
  auto_close_resolved: flag,
  reopen_window_days: z.int().min(0).max(90),
  close_transitions: z.array(text),
  reopen_transitions: z.array(text),
  max_creates_per_run: z.int().min(1).max(200),
  sync_interval_minutes: z.int().min(15).max(1440),
  max_description_chars: z.int().min(4000).max(32000),
  exclude_path_globs: z.array(text),
  field_mapping: jiraFieldMappingSchema,
  labels: z.array(text),
  enabled: flag,
  approved_config_hash: text.nullable(),
  approved_by: uuid.nullable(),
  approved_at: time.nullable(),
  lease_id: uuid.nullable(),
  lease_expires_at: time.nullable(),
  next_run_at: time.nullable(),
  last_run_at: time.nullable(),
  last_run_status: z.enum(TICKETING_SYNC_RUN_STATUSES).nullable(),
  jira_accounts: z.record(text, z.coerce.date()),
  created_by: uuid.nullable(),
  created_at: time,
  updated_at: time,
});
export type StoredTicketingPolicy = z.output<typeof ticketingSyncPolicyRow>;
export const readTicketingPolicy = (input: unknown): StoredTicketingPolicy =>
  ticketingSyncPolicyRow.parse(input);

export const ticketingSyncPolicySchema = ticketingSyncPolicyRow.extend({
  name: outside,
  jira_accounts: outside,
});
export type TicketingSyncPolicyRecord = z.output<typeof ticketingSyncPolicySchema>;
export function ticketingSyncPolicyFromRow(input: unknown): TicketingSyncPolicyRecord {
  const row = ticketingSyncPolicyRow.parse(input);
  return ticketingSyncPolicySchema.parse({
    ...row,
    name: untrusted(row.name),
    jira_accounts: untrustedJson(row.jira_accounts),
  });
}

/** The settings that decide what a policy writes to Jira. Its approval covers exactly these. */
const APPROVED_SETTINGS = [
  'alert_sink_id',
  'project_key',
  'issue_type',
  'grouping_mode',
  'min_severity',
  'kev_bypasses_min_severity',
  'require_fix_available',
  'bypass_fix_gate_for_kev',
  'exclude_sandbox',
  'skip_p2_not_exploitable',
  'honor_vex_not_affected',
  'allow_lower_only_writeback',
  'auto_close_resolved',
  'reopen_window_days',
  'close_transitions',
  'reopen_transitions',
  'max_description_chars',
  'exclude_path_globs',
  'field_mapping',
  'labels',
] as const satisfies readonly (keyof StoredTicketingPolicy)[];

/**
 * The sink's site and login are part of it, because both can change under the same sink id. Without
 * an email, the token is the login.
 */
export const ticketingConfigHash = (
  policy: Pick<StoredTicketingPolicy, (typeof APPROVED_SETTINGS)[number]>,
  sink: {
    readonly site_url: string;
    readonly email?: string | undefined;
    readonly secret_fingerprint: string | null;
  } | null
): string =>
  canonicalHash([
    sink?.site_url ?? null,
    sink?.email?.toLowerCase() ?? sink?.secret_fingerprint ?? null,
    Object.fromEntries(APPROVED_SETTINGS.map((key) => [key, policy[key]])),
  ]);

const ticketingSyncLinkRow = z.object({
  id: uuid,
  policy_id: uuid,
  group_key: text,
  group_label: text,
  part_index: z.int().min(1),
  marker: text,
  site_url: text,
  project_key: text,
  external_issue_key: text.nullable(),
  external_issue_id: text.nullable(),
  state: z.enum(TICKETING_SYNC_LINK_STATES),
  original_severity: z.enum(SEVERITIES),
  synced_severity: z.enum(SEVERITIES).nullable(),
  kev_flagged: flag,
  manual_override_fields: z.array(text),
  content_hash: text.nullable(),
  attachment_hash: text.nullable(),
  pending_action: z.enum(['close', 'reopen']).nullable(),
  pending_after: time.nullable(),
  excepted_at: time.nullable(),
  exception_until: time.nullable(),
  exception_note: text.nullable(),
  last_error: text.nullable(),
  closed_at: time.nullable(),
  last_synced_at: time.nullable(),
  created_at: time,
  updated_at: time,
});
export type StoredTicketingLink = z.output<typeof ticketingSyncLinkRow>;
export const readTicketingLink = (input: unknown): StoredTicketingLink =>
  ticketingSyncLinkRow.parse(input);

export const ticketingSyncLinkSchema = ticketingSyncLinkRow.extend({
  group_label: outside,
  exception_note: optionalOutside,
  last_error: optionalOutside,
});
export type TicketingSyncLinkRecord = z.output<typeof ticketingSyncLinkSchema>;
export function ticketingSyncLinkFromRow(input: unknown): TicketingSyncLinkRecord {
  const row = ticketingSyncLinkRow.parse(input);
  return ticketingSyncLinkSchema.parse({
    ...row,
    group_label: untrusted(row.group_label),
    exception_note: mark(row.exception_note),
    last_error: mark(row.last_error),
  });
}

const ticketingSyncItemRow = z.object({
  id: uuid,
  policy_id: uuid,
  link_id: uuid,
  vuln_id: text,
  claimed_as: z.array(text),
  cloud_resource_id: uuid.nullable(),
  resource_uid: text,
  resource_name: text,
  owner_team: text.nullable(),
  software_ids: z.array(uuid),
  package_name: text,
  installed_versions: z.array(text),
  fixed_versions: z.array(text),
  fixed_os_builds: z.array(text),
  source_layer: z.enum(RESOURCE_SOFTWARE_LAYERS),
  location_path: text,
  original_severity: z.enum(SEVERITIES),
  effective_severity: z.enum(SEVERITIES).nullable(),
  kev_state: z.enum(KEV_STATES),
  first_detected: time,
  affected_at: time,
  state: z.enum(TICKETING_ITEM_STATES),
  state_reason: text,
  state_changed_at: time,
  listed_at: time.nullable(),
  superseded_at: time.nullable(),
  created_at: time,
  updated_at: time,
});
export type StoredTicketingItem = z.output<typeof ticketingSyncItemRow>;
export const readTicketingItem = (input: unknown): StoredTicketingItem =>
  ticketingSyncItemRow.parse(input);

export const ticketingSyncItemSchema = ticketingSyncItemRow.extend({
  resource_uid: outside,
  resource_name: outside,
  owner_team: optionalOutside,
  package_name: outside,
  installed_versions: z.array(outside),
  fixed_versions: z.array(outside),
  fixed_os_builds: z.array(outside),
  location_path: outside,
  first_detected: z.iso.date(),
});
export type TicketingSyncItemRecord = z.output<typeof ticketingSyncItemSchema>;
export function ticketingSyncItemFromRow(input: unknown): TicketingSyncItemRecord {
  const row = ticketingSyncItemRow.parse(input);
  return ticketingSyncItemSchema.parse({
    ...row,
    resource_uid: untrusted(row.resource_uid),
    resource_name: untrusted(row.resource_name),
    owner_team: mark(row.owner_team),
    package_name: untrusted(row.package_name),
    installed_versions: markAll(row.installed_versions),
    fixed_versions: markAll(row.fixed_versions),
    fixed_os_builds: markAll(row.fixed_os_builds),
    location_path: untrusted(row.location_path),
    first_detected: utcDate(row.first_detected),
  });
}

const ticketingSyncRunRow = z.object({
  id: uuid,
  policy_id: uuid,
  mode: z.enum(TICKETING_SYNC_MODES),
  status: z.enum(TICKETING_SYNC_RUN_STATUSES),
  config_hash: text,
  finding_count: count,
  tracked_count: count,
  created_count: count,
  updated_count: count,
  closed_count: count,
  reopened_count: count,
  deferred_count: count,
  error_count: count,
  unresolved_create_count: count,
  skipped_counts: z.record(text, count),
  field_check: z.enum(TICKETING_FIELD_CHECKS),
  field_problems: z.array(text),
  coverage_status: z.enum(COVERAGE_STATUSES).nullable(),
  plan_hash: text.nullable(),
  plan_run_id: uuid.nullable(),
  summary: text,
  started_at: time,
  finished_at: time,
});
export const ticketingSyncRunSchema = ticketingSyncRunRow.extend({
  field_problems: z.array(outside),
  summary: outside,
});
export type TicketingSyncRunRecord = z.output<typeof ticketingSyncRunSchema>;
export function ticketingSyncRunFromRow(input: unknown): TicketingSyncRunRecord {
  const row = ticketingSyncRunRow.parse(input);
  return ticketingSyncRunSchema.parse({
    ...row,
    field_problems: markAll(row.field_problems),
    summary: untrusted(row.summary),
  });
}

const ticketingSyncRunActionRow = z.object({
  run_id: uuid,
  position: z.int().min(1),
  action: z.enum(TICKET_ACTIONS),
  outcome: z.enum(TICKET_ACTION_OUTCOMES),
  group_label: text,
  part_index: z.int().min(1),
  issue_key: text.nullable(),
  note: text.nullable(),
  detail: z.record(text, z.unknown()),
});
export const ticketingSyncRunActionSchema = ticketingSyncRunActionRow.extend({
  group_label: outside,
  note: optionalOutside,
  detail: outside,
});
export type TicketingSyncRunActionRecord = z.output<typeof ticketingSyncRunActionSchema>;
export function ticketingSyncRunActionFromRow(input: unknown): TicketingSyncRunActionRecord {
  const row = ticketingSyncRunActionRow.parse(input);
  return ticketingSyncRunActionSchema.parse({
    ...row,
    group_label: untrusted(row.group_label),
    note: mark(row.note),
    detail: untrustedJson(row.detail),
  });
}

export const ticketingSyncRecords = {
  ticketing_sync_policies: {
    row: ticketingSyncPolicyRow,
    schema: ticketingSyncPolicySchema,
    fromRow: ticketingSyncPolicyFromRow,
    untrusted: ['name', 'jira_accounts'] as const,
  },
  ticketing_sync_links: {
    row: ticketingSyncLinkRow,
    schema: ticketingSyncLinkSchema,
    fromRow: ticketingSyncLinkFromRow,
    untrusted: ['group_label', 'exception_note', 'last_error'] as const,
  },
  ticketing_sync_items: {
    row: ticketingSyncItemRow,
    schema: ticketingSyncItemSchema,
    fromRow: ticketingSyncItemFromRow,
    untrusted: [
      'resource_uid',
      'resource_name',
      'owner_team',
      'package_name',
      'installed_versions',
      'fixed_versions',
      'fixed_os_builds',
      'location_path',
    ] as const,
  },
  ticketing_sync_runs: {
    row: ticketingSyncRunRow,
    schema: ticketingSyncRunSchema,
    fromRow: ticketingSyncRunFromRow,
    untrusted: ['field_problems', 'summary'] as const,
  },
  ticketing_sync_run_actions: {
    row: ticketingSyncRunActionRow,
    schema: ticketingSyncRunActionSchema,
    fromRow: ticketingSyncRunActionFromRow,
    untrusted: ['group_label', 'note', 'detail'] as const,
  },
} as const;
