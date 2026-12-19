// The PostgreSQL security monitor activity source: the core views of the `security_monitor` schema
// the collector reads, how each is read, which actions each can give events, config-driven extra
// views (`PANOPTES_MONITOR_EXTRA_VIEWS` / `PANOPTES_MONITOR_CONFIG_PATH`), the live catalog snapshot
// shape, and the storage records for activity_sources, activity_views and activity_state.
//
// A view is read one of five ways:
// - log: rows only ever added; read forward from a watermark (time and key), oldest first.
// - sessions: auth sessions, read in full; a new one is a sign-in, a refreshed one updates the
//   stored copy.
// - state: rows that change in place (memberships, invitations, staff admins, agent keys); read in
//   full, and each change since the last read is an event. The first read stores and emits nothing.
// - counter: attempt counters; a rise since the last read is an event. The first read is silent.
// - context: accounts, organisations and plans; read in full into the identities, never events.

import { z } from 'zod';
import { EVENT_ACTIONS, EVENT_ACTOR_KINDS, EVENT_OUTCOMES, type EventAction } from './enums.js';
import { untrusted, untrustedJson, untrustedTextSchema } from './untrusted.js';

/** Core generic views of the security_monitor schema, in the order the collector reads them. */
export const CORE_MONITOR_VIEWS = [
  'auth_audit_entries',
  'auth_sessions',
  'auth_users',
  'organizations',
  'subscriptions',
  'admin_users',
  'organization_members',
  'project_members',
  'organization_invites',
  'project_invites',
  'admin_ai_allowance_actions',
  'admin_credit_actions',
  'admin_subscription_actions',
  'admin_trial_extensions',
  'enterprise_access_audit',
  'app_config_changes',
  'agent_credentials',
  'agent_requests',
  'rate_limit_attempts',
  'agent_rate_limit_attempts',
  'catalog_rls_status',
  'catalog_definer_functions',
  'webhook_receipts',
  'cron_jobs',
  'share_lookup_events',
] as const;

/** Alias for the built-in core views of the security_monitor schema. */
export const MONITOR_VIEWS = CORE_MONITOR_VIEWS;
export type MonitorView = (typeof CORE_MONITOR_VIEWS)[number];

/** Safe PostgreSQL lowercase identifier pattern for built-in and custom monitor views. */
export const MONITOR_VIEW_NAME_PATTERN = /^[a-z][a-z0-9_]{0,62}$/;
export const monitorViewNameSchema = z.string().regex(MONITOR_VIEW_NAME_PATTERN);

export const MONITOR_VIEW_COLUMN_TYPES = [
  'uuid',
  'text',
  'text[]',
  'integer',
  'bigint',
  'boolean',
  'timestamptz',
  'timestamp',
] as const;
export type MonitorViewColumnType = (typeof MONITOR_VIEW_COLUMN_TYPES)[number];

const extraViewColumnSchema = z.tuple([monitorViewNameSchema, z.enum(MONITOR_VIEW_COLUMN_TYPES)]);
const qualifiedTableNameSchema = z.string().regex(/^[a-z][a-z0-9_]{0,62}\.[a-z][a-z0-9_]{0,62}$/);
const extraViewGroupSchema = z.enum(['telemetry', 'catalog', 'webhooks', 'cron', 'shares']);

const extraViewCommon = {
  view: monitorViewNameSchema,
  columns: z.array(extraViewColumnSchema).min(1).max(64),
  group: extraViewGroupSchema.optional(),
};

const extraLogViewSchema = z.strictObject({
  ...extraViewCommon,
  kind: z.literal('log'),
  time_col: monitorViewNameSchema,
  key_col: monitorViewNameSchema,
  action: z.enum(EVENT_ACTIONS).default('admin_action'),
  outcome: z.enum(EVENT_OUTCOMES).optional(),
  actor_col: monitorViewNameSchema.optional(),
  actor_kind: z.enum(EVENT_ACTOR_KINDS).optional(),
  target_kind: monitorViewNameSchema.optional(),
  target_col: monitorViewNameSchema.optional(),
  ip_col: monitorViewNameSchema.optional(),
  org_col: monitorViewNameSchema.optional(),
  project_col: monitorViewNameSchema.optional(),
});

const extraCounterViewSchema = z.strictObject({
  ...extraViewCommon,
  kind: z.literal('counter'),
  key_cols: z.array(monitorViewNameSchema).min(1).max(6),
  count_col: monitorViewNameSchema.default('attempt_count'),
  window_col: monitorViewNameSchema.default('window_start'),
  updated_col: monitorViewNameSchema.optional(),
  locked_until_col: monitorViewNameSchema.optional(),
  action: z.enum(EVENT_ACTIONS).default('rate_limit_counted'),
  outcome: z.enum(EVENT_OUTCOMES).optional(),
  per_attempt: z.boolean().default(false),
  opaque_key: z.boolean().default(false),
  ip_col: monitorViewNameSchema.optional(),
  actor_col: monitorViewNameSchema.optional(),
  actor_kind: z.enum(EVENT_ACTOR_KINDS).optional(),
  target_kind: monitorViewNameSchema.optional(),
  target_col: monitorViewNameSchema.optional(),
});

const extraStateViewSchema = z.strictObject({
  ...extraViewCommon,
  kind: z.literal('state'),
  key_cols: z.array(monitorViewNameSchema).min(1).max(6),
  created_col: monitorViewNameSchema.optional(),
  updated_col: monitorViewNameSchema.optional(),
  action: z.enum(EVENT_ACTIONS).default('admin_action'),
  removed_action: z.enum(EVENT_ACTIONS).optional(),
  actor_col: monitorViewNameSchema.optional(),
  actor_kind: z.enum(EVENT_ACTOR_KINDS).optional(),
  target_kind: monitorViewNameSchema.optional(),
  target_col: monitorViewNameSchema.optional(),
});

const extraContextViewSchema = z.strictObject({
  ...extraViewCommon,
  kind: z.literal('context'),
  key_cols: z.array(monitorViewNameSchema).min(1).max(6),
});

/** Configuration entry for an additional app-specific security_monitor view. */
export const extraMonitorViewSchema = z
  .discriminatedUnion('kind', [
    extraLogViewSchema,
    extraCounterViewSchema,
    extraStateViewSchema,
    extraContextViewSchema,
  ])
  .superRefine((spec, ctx) => {
    if ((CORE_MONITOR_VIEWS as readonly string[]).includes(spec.view)) {
      ctx.addIssue({
        code: 'custom',
        path: ['view'],
        message: 'extra view cannot reuse a core security_monitor view name',
      });
    }
    const columnNames = new Set<string>();
    for (const [colName] of spec.columns) {
      if (columnNames.has(colName)) {
        ctx.addIssue({
          code: 'custom',
          path: ['columns'],
          message: `duplicate column name ${colName}`,
        });
      }
      columnNames.add(colName);
    }
    const requireCol = (field: string, col: string | undefined) => {
      if (col !== undefined && !columnNames.has(col)) {
        ctx.addIssue({
          code: 'custom',
          path: [field],
          message: `column ${col} is not listed in columns`,
        });
      }
    };
    if (spec.kind === 'log') {
      requireCol('time_col', spec.time_col);
      requireCol('key_col', spec.key_col);
      requireCol('actor_col', spec.actor_col);
      requireCol('target_col', spec.target_col);
      requireCol('ip_col', spec.ip_col);
      requireCol('org_col', spec.org_col);
      requireCol('project_col', spec.project_col);
    } else if (spec.kind === 'counter') {
      for (const col of spec.key_cols) requireCol('key_cols', col);
      requireCol('count_col', spec.count_col);
      requireCol('window_col', spec.window_col);
      requireCol('updated_col', spec.updated_col);
      requireCol('locked_until_col', spec.locked_until_col);
      requireCol('ip_col', spec.ip_col);
      requireCol('actor_col', spec.actor_col);
      requireCol('target_col', spec.target_col);
    } else if (spec.kind === 'state') {
      for (const col of spec.key_cols) requireCol('key_cols', col);
      requireCol('created_col', spec.created_col);
      requireCol('updated_col', spec.updated_col);
      requireCol('actor_col', spec.actor_col);
      requireCol('target_col', spec.target_col);
    } else {
      for (const col of spec.key_cols) requireCol('key_cols', col);
    }
  });
export type ExtraMonitorView = z.output<typeof extraMonitorViewSchema>;

/** File / environment monitor extension config (`PANOPTES_MONITOR_CONFIG_PATH`). */
export const monitorConfigSchema = z
  .strictObject({
    extra_views: z.array(extraMonitorViewSchema).max(64).default([]),
    extra_base_tables: z.array(qualifiedTableNameSchema).max(64).default([]),
  })
  .superRefine((cfg, ctx) => {
    const seen = new Set<string>();
    for (const entry of cfg.extra_views) {
      if (seen.has(entry.view)) {
        ctx.addIssue({
          code: 'custom',
          path: ['extra_views'],
          message: `duplicate extra view ${entry.view}`,
        });
      }
      seen.add(entry.view);
    }
  });
export type MonitorConfig = z.output<typeof monitorConfigSchema>;

export const EMPTY_MONITOR_CONFIG: MonitorConfig = Object.freeze({
  extra_views: [],
  extra_base_tables: [],
});

export const MONITOR_VIEW_KINDS = ['log', 'sessions', 'state', 'counter', 'context'] as const;
export type MonitorViewKind = (typeof MONITOR_VIEW_KINDS)[number];

export interface MonitorViewSpec {
  kind: MonitorViewKind;
  /** The view's columns in its own order, each with the type the stand-in gives it. */
  columns: readonly (readonly [name: string, type: string])[];
  /** The actions the view's rows can become. */
  actions: readonly EventAction[];
  /** True when its events carry the client's address (most do not). */
  addressed: boolean;
}

const STAFF_ACTION: readonly EventAction[] = ['admin_action'];
const MEMBER_ACTIONS: readonly EventAction[] = ['member_added', 'member_removed', 'role_change'];
const INVITE_ACTIONS: readonly EventAction[] = [
  'invite_created',
  'invite_accepted',
  'invite_expired',
  'invite_revoked',
];

/** How each view is read and what it gives. */
export const MONITOR_VIEW_SPECS: Readonly<Record<MonitorView, MonitorViewSpec>> = {
  auth_audit_entries: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['created_at', 'timestamptz'],
      ['ip_address', 'text'],
      ['action', 'text'],
      ['actor_id', 'text'],
      ['log_type', 'text'],
    ],
    actions: [
      'sign_in',
      'sign_out',
      'account_created',
      'admin_action',
      'password_changed',
      'password_reset_requested',
      'mfa_changed',
      'session_refreshed',
      'session_revoked',
      'account_changed',
      'verification_requested',
    ],
    addressed: false,
  },
  auth_sessions: {
    kind: 'sessions',
    columns: [
      ['id', 'uuid'],
      ['user_id', 'uuid'],
      ['created_at', 'timestamptz'],
      ['updated_at', 'timestamptz'],
      ['refreshed_at', 'timestamp'],
      ['not_after', 'timestamptz'],
      ['aal', 'text'],
      ['ip_address', 'text'],
      ['user_agent', 'text'],
    ],
    actions: ['sign_in'],
    addressed: true,
  },
  auth_users: {
    kind: 'context',
    columns: [
      ['id', 'uuid'],
      ['email', 'text'],
      ['created_at', 'timestamptz'],
      ['last_sign_in_at', 'timestamptz'],
      ['banned_until', 'timestamptz'],
      ['deleted_at', 'timestamptz'],
    ],
    actions: [],
    addressed: false,
  },
  organizations: {
    kind: 'context',
    columns: [
      ['id', 'uuid'],
      ['created_at', 'timestamptz'],
      ['owner_user_id', 'uuid'],
    ],
    actions: [],
    addressed: false,
  },
  subscriptions: {
    kind: 'context',
    columns: [
      ['id', 'uuid'],
      ['user_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['tier', 'text'],
      ['status', 'text'],
      ['paused_at', 'timestamptz'],
      ['created_at', 'timestamptz'],
      ['updated_at', 'timestamptz'],
    ],
    actions: [],
    addressed: false,
  },
  admin_users: {
    kind: 'state',
    columns: [
      ['user_id', 'uuid'],
      ['role', 'text'],
      ['created_at', 'timestamptz'],
    ],
    actions: ['role_change'],
    addressed: false,
  },
  organization_members: {
    kind: 'state',
    columns: [
      ['id', 'uuid'],
      ['organization_id', 'uuid'],
      ['user_id', 'uuid'],
      ['role', 'text'],
      ['created_at', 'timestamptz'],
      ['updated_at', 'timestamptz'],
    ],
    actions: MEMBER_ACTIONS,
    addressed: false,
  },
  project_members: {
    kind: 'state',
    columns: [
      ['id', 'uuid'],
      ['project_id', 'uuid'],
      ['user_id', 'uuid'],
      ['role', 'text'],
      ['added_by', 'uuid'],
      ['created_at', 'timestamptz'],
      ['updated_at', 'timestamptz'],
      ['expires_at', 'timestamptz'],
    ],
    actions: [...MEMBER_ACTIONS, 'member_expiry_changed'],
    addressed: false,
  },
  organization_invites: {
    kind: 'state',
    columns: [
      ['id', 'uuid'],
      ['organization_id', 'uuid'],
      ['role', 'text'],
      ['status', 'text'],
      ['invited_by', 'uuid'],
      ['created_at', 'timestamptz'],
      ['expires_at', 'timestamptz'],
      ['accepted_at', 'timestamptz'],
    ],
    actions: INVITE_ACTIONS,
    addressed: false,
  },
  project_invites: {
    kind: 'state',
    columns: [
      ['id', 'uuid'],
      ['project_id', 'uuid'],
      ['role', 'text'],
      ['status', 'text'],
      ['invited_by', 'uuid'],
      ['created_at', 'timestamptz'],
      ['expires_at', 'timestamptz'],
      ['accepted_at', 'timestamptz'],
    ],
    actions: INVITE_ACTIONS,
    addressed: false,
  },
  admin_ai_allowance_actions: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['request_id', 'uuid'],
      ['grant_id', 'uuid'],
      ['action', 'text'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  admin_credit_actions: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['request_id', 'uuid'],
      ['user_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['action', 'text'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  admin_subscription_actions: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['subscription_id', 'uuid'],
      ['user_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['action', 'text'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  admin_trial_extensions: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['user_id', 'uuid'],
      ['previous_ends_at', 'timestamptz'],
      ['new_ends_at', 'timestamptz'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  enterprise_access_audit: {
    kind: 'log',
    columns: [
      ['request_id', 'uuid'],
      ['grant_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['action', 'text'],
      ['operator_role', 'text'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  app_config_changes: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['setting_name', 'text'],
      ['changed_by', 'uuid'],
      ['created_at', 'timestamptz'],
    ],
    actions: STAFF_ACTION,
    addressed: false,
  },
  agent_credentials: {
    kind: 'state',
    columns: [
      ['id', 'uuid'],
      ['user_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['project_id', 'uuid'],
      ['scopes', 'text[]'],
      ['audience', 'text'],
      ['expires_at', 'timestamptz'],
      ['last_used_at', 'timestamptz'],
      ['revoked_at', 'timestamptz'],
      ['created_at', 'timestamptz'],
    ],
    actions: ['key_created', 'key_revoked', 'key_used'],
    addressed: false,
  },
  agent_requests: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['agent_credential_id', 'uuid'],
      ['user_id', 'uuid'],
      ['organization_id', 'uuid'],
      ['project_id', 'uuid'],
      ['op', 'text'],
      ['http_status', 'integer'],
      ['error_kind', 'text'],
      ['dry_run', 'text'],
      ['surface', 'text'],
      ['created_at', 'timestamptz'],
    ],
    actions: ['key_used'],
    addressed: false,
  },
  rate_limit_attempts: {
    kind: 'counter',
    columns: [
      ['id', 'uuid'],
      ['address', 'text'],
      ['subject_kind', 'text'],
      ['user_id', 'uuid'],
      ['endpoint_name', 'text'],
      ['attempt_count', 'integer'],
      ['window_start', 'timestamptz'],
      ['created_at', 'timestamptz'],
    ],
    actions: ['rate_limit_counted'],
    addressed: true,
  },
  agent_rate_limit_attempts: {
    kind: 'counter',
    columns: [
      ['id', 'uuid'],
      ['agent_credential_id', 'uuid'],
      ['op_class', 'text'],
      ['attempt_count', 'integer'],
      ['window_start', 'timestamptz'],
      ['expires_at', 'timestamptz'],
      ['created_at', 'timestamptz'],
    ],
    actions: ['rate_limit_counted'],
    addressed: false,
  },
  catalog_rls_status: {
    kind: 'state',
    columns: [
      ['table_schema', 'text'],
      ['table_name', 'text'],
      ['rls_enabled', 'boolean'],
      ['rls_forced', 'boolean'],
      ['policy_count', 'integer'],
    ],
    actions: ['catalog_rls_disabled'],
    addressed: false,
  },
  catalog_definer_functions: {
    kind: 'state',
    columns: [
      ['function_schema', 'text'],
      ['function_name', 'text'],
      ['identity_args', 'text'],
      ['has_search_path', 'boolean'],
      ['anon_execute', 'boolean'],
      ['authenticated_execute', 'boolean'],
      ['public_execute', 'boolean'],
    ],
    actions: ['catalog_definer_unpinned'],
    addressed: false,
  },
  webhook_receipts: {
    kind: 'log',
    columns: [
      ['provider', 'text'],
      ['event_id', 'text'],
      ['event_type', 'text'],
      ['status', 'text'],
      ['attempts', 'integer'],
      ['received_at', 'timestamptz'],
      ['processed_at', 'timestamptz'],
      ['updated_at', 'timestamptz'],
    ],
    actions: ['webhook_failed', 'webhook_replayed'],
    addressed: false,
  },
  cron_jobs: {
    kind: 'state',
    columns: [
      ['jobid', 'bigint'],
      ['jobname', 'text'],
      ['schedule', 'text'],
      ['active', 'boolean'],
      ['nodename', 'text'],
      ['database', 'text'],
      ['username', 'text'],
    ],
    actions: ['cron_job_changed'],
    addressed: false,
  },
  share_lookup_events: {
    kind: 'log',
    columns: [
      ['id', 'uuid'],
      ['occurred_at', 'timestamptz'],
      ['share_family', 'text'],
      ['outcome', 'text'],
      ['token_hash_prefix', 'text'],
      ['client_address', 'text'],
    ],
    actions: ['share_verify', 'share_verify_failed', 'share_not_found'],
    addressed: true,
  },
};

/** The names a source may carry, besides none: which deployment environment it reads. */
export const MONITOR_SOURCE_LABELS = ['staging', 'production'] as const;
export type MonitorSourceLabel = (typeof MONITOR_SOURCE_LABELS)[number];

/** The events' source name for a label: `monitor`, `monitor-staging` or `monitor-production`. */
export function monitorSourceName(label: MonitorSourceLabel | null): string {
  return label === null ? 'monitor' : `monitor-${label}`;
}

/**
 * Why a collection, or the read of one view, did not succeed: a fixed class, never the server's
 * own text (which can name the host or the role).
 */
export const SOURCE_ERROR_CLASSES = [
  'not_configured',
  'invalid_setting',
  'tls_required',
  'ca_missing',
  'unreachable',
  'connect_failed',
  'certificate_untrusted',
  'certificate_wrong_host',
  'auth_failed',
  'settings_wrong',
  'role_too_broad',
  'timeout',
  'not_permitted',
  'query_failed',
  'too_many_rows',
] as const;
export type SourceErrorClass = (typeof SOURCE_ERROR_CLASSES)[number];

/** How a collection ended. */
export const COLLECTION_OUTCOMES = ['collected', 'failed', 'not_run'] as const;
export type CollectionOutcome = (typeof COLLECTION_OUTCOMES)[number];

/**
 * How the configured connection checks the server: verify-full (the certificate is checked against
 * the authorities and the host), require (encrypted, the certificate not checked), or none (a
 * plain connection to this machine).
 */
export const SOURCE_TLS = ['verify-full', 'require', 'none'] as const;
export type SourceTls = (typeof SOURCE_TLS)[number];

/** How a catalog snapshot run ended: read and stored, failed with a class, or not run. */
export const CATALOG_OUTCOMES = ['read', 'failed', 'not_run'] as const;
export type CatalogOutcome = (typeof CATALOG_OUTCOMES)[number];

// Live catalog snapshot shape and policy narrowing helper (used by sources.catalog and drift).

const roleFlags = z.record(z.string(), z.boolean().nullable());

/** One catalog snapshot, as monitor.catalog reads it from the live database. */
export const catalogSnapshotSchema = z.object({
  taken_at: z.string(),
  as_role: z.string(),
  server_version: z.string(),
  schemas: z
    .array(z.object({ name: z.string(), usage: roleFlags.nullable() }))
    .nullable()
    .transform((rows) => rows ?? []),
  relations: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        kind: z.string(),
        rls: z.boolean(),
        rls_forced: z.boolean(),
        options: z.string(),
        select: roleFlags.nullable(),
        write: roleFlags.nullable(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
  policies: z
    .array(
      z.object({
        schema: z.string(),
        table: z.string(),
        name: z.string(),
        cmd: z.string(),
        permissive: z.boolean(),
        roles: z.array(z.string()),
        using_true: z.boolean().nullable(),
        check_true: z.boolean().nullable(),
        has_using: z.boolean(),
        has_check: z.boolean(),
        using_md5: z.string(),
        check_md5: z.string(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
  functions: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        args: z.string(),
        kind: z.string(),
        definer: z.boolean(),
        has_search_path: z.boolean().optional(),
        language: z.string(),
        returns_trigger: z.boolean(),
        execute: roleFlags.nullable(),
        public_execute: z.boolean(),
        body_md5: z.string(),
      })
    )
    .nullable()
    .transform((rows) => rows ?? []),
  rls_disabled_tables: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        policy_count: z.int().optional(),
      })
    )
    .optional(),
  unpinned_definers: z
    .array(
      z.object({
        schema: z.string(),
        name: z.string(),
        args: z.string(),
        anon_execute: z.boolean().optional(),
        authenticated_execute: z.boolean().optional(),
        public_execute: z.boolean().optional(),
      })
    )
    .optional(),
  cron_jobs: z
    .array(
      z.object({
        jobid: z.union([z.string(), z.int()]),
        jobname: z.string().nullable(),
        schedule: z.string().nullable(),
        active: z.boolean().nullable(),
        nodename: z.string().nullable().optional(),
        database: z.string().nullable().optional(),
        username: z.string().nullable().optional(),
      })
    )
    .optional(),
});
export type CatalogSnapshot = z.infer<typeof catalogSnapshotSchema>;

/** What a snapshot holds, by kind. */
export function catalogCounts(snapshot: CatalogSnapshot): Record<string, number> {
  return {
    schemas: snapshot.schemas.length,
    relations: snapshot.relations.length,
    tables: snapshot.relations.filter((r) => r.kind === 'r' || r.kind === 'p').length,
    views: snapshot.relations.filter((r) => r.kind === 'v' || r.kind === 'm').length,
    policies: snapshot.policies.length,
    restrictive_policies: snapshot.policies.filter((p) => !p.permissive).length,
    functions: snapshot.functions.length,
    ...(snapshot.rls_disabled_tables === undefined
      ? {}
      : { rls_disabled_tables: snapshot.rls_disabled_tables.length }),
    ...(snapshot.unpinned_definers === undefined
      ? {}
      : { unpinned_definers: snapshot.unpinned_definers.length }),
    ...(snapshot.cron_jobs === undefined ? {} : { cron_jobs: snapshot.cron_jobs.length }),
  };
}

/** A live policy in the shape the narrowing check reads. */
export interface LivePolicy {
  name: string;
  permissive: boolean;
  roles: readonly string[];
  command: 'all' | 'select' | 'insert' | 'update' | 'delete';
  usingTrue: boolean;
  checkTrue: boolean;
}

type RowCommand = 'select' | 'insert' | 'update' | 'delete';

/** The restrictive live policy that narrows `role`'s `commands`, if every command is narrowed. */
export function narrowing(
  policies: readonly LivePolicy[],
  role: string,
  commands: readonly RowCommand[]
): LivePolicy | undefined {
  let first: LivePolicy | undefined;
  for (const command of commands) {
    const found = policies.find((p) => {
      if (p.permissive) return false;
      if (!p.roles.includes(role) && !p.roles.includes('public')) return false;
      if (p.command !== 'all' && p.command !== command) return false;
      return !(command === 'insert' ? p.checkTrue : p.usingTrue);
    });
    if (found === undefined) return undefined;
    first ??= found;
  }
  return first;
}

// Storage records: activity_sources, activity_views, activity_state.

const sourceIdentifier = z.string().regex(/^[A-Za-z0-9._:/@+#~=-]{1,300}$/);
const jsonObject = z.record(z.string(), z.unknown());
const bigintText = z.string().regex(/^[0-9]+$/);

export const activitySourceSchema = z.object({
  source: sourceIdentifier,
  label: z.enum(MONITOR_SOURCE_LABELS).nullable(),
  configured: z.boolean(),
  last_run_at: z.date().nullable(),
  last_outcome: z.enum(COLLECTION_OUTCOMES).nullable(),
  last_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  tls: z.enum(SOURCE_TLS).nullable(),
  updated_at: z.date(),
});
export type ActivitySource = z.output<typeof activitySourceSchema>;

const activitySourceRowSchema = activitySourceSchema.extend({
  catalog_repo: z.string().nullable(),
  catalog_branch: z.string().nullable(),
  catalog_taken_at: z.date().nullable(),
  catalog_run_at: z.date().nullable(),
  catalog_outcome: z.enum(CATALOG_OUTCOMES).nullable(),
  catalog_error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  catalog_counts: jsonObject,
  catalog: jsonObject,
});
export const activitySourceRecordSchema = activitySourceRowSchema.extend({
  catalog: untrustedTextSchema,
});
export type ActivitySourceRecord = z.output<typeof activitySourceRecordSchema>;
export function activitySourceFromRow(this: void, input: unknown): ActivitySourceRecord {
  const row = activitySourceRowSchema.parse(input);
  return { ...row, catalog: untrustedJson(row.catalog) };
}

export const activityViewSchema = z.object({
  source: z.string(),
  view: monitorViewNameSchema,
  last_collected_at: z.date().nullable(),
  rows_read_last: z.int(),
  rows_read_total: bigintText,
  watermark_at: z.date().nullable(),
  watermark_key: z.string().nullable(),
  lag_seconds: z.int().nullable(),
  missing: z.boolean(),
  error_class: z.enum(SOURCE_ERROR_CLASSES).nullable(),
  initialised: z.boolean(),
});
export type ActivityView = z.output<typeof activityViewSchema>;

const activityStateRowSchema = z.object({
  source: z.string(),
  view: sourceIdentifier,
  key: z.string(),
  value: jsonObject,
  version: z.int(),
  seen_at: z.date(),
});
export const activityStateSchema = activityStateRowSchema.extend({
  key: untrustedTextSchema,
  value: untrustedTextSchema,
});
export type ActivityState = z.output<typeof activityStateSchema>;
export function activityStateFromRow(this: void, input: unknown): ActivityState {
  const row = activityStateRowSchema.parse(input);
  return { ...row, key: untrusted(row.key), value: untrustedJson(row.value) };
}

export const monitorRecords = {
  activity_sources: {
    row: activitySourceRowSchema,
    schema: activitySourceRecordSchema,
    untrusted: ['catalog'],
    fromRow: activitySourceFromRow,
  },
  activity_views: {
    row: activityViewSchema,
    schema: activityViewSchema,
    untrusted: [],
    fromRow(this: void, input: unknown) {
      return activityViewSchema.parse(input);
    },
  },
  activity_state: {
    row: activityStateRowSchema,
    schema: activityStateSchema,
    untrusted: ['key', 'value'],
    fromRow: activityStateFromRow,
  },
} as const;
