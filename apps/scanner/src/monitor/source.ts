// The connection to the monitored PostgreSQL source and every query the collector sends it. One
// connection, direct (no pooler): the session's read-only default and statement timeout are set at
// login (the startup packet) and read back with SHOW before anything else runs, and the collector
// refuses to read when either reads wrong. Then the role is checked: it may hold no role attribute,
// read or write none of the base tables the views read, and write nothing in security_monitor; a
// collector handed the service role, or any login broader than security_monitor_reader, does not
// run.
//
// Nothing the server says reaches a log, a job or the database: every failure becomes a
// SourceError with a fixed message and class (classify), so a host, role or password the server
// names in its own text never leaves this file.

import {
  type ExtraMonitorView,
  MONITOR_VIEW_SPECS,
  type MonitorView,
  type SourceErrorClass,
} from '@panoptes/core';
import { type ReservedSql, type Sql, createPostgresClient } from '@panoptes/db';
import type { SourceConnection } from './settings.js';

/** A failure to read the source, by class only. */
export class SourceError extends Error {
  constructor(readonly errorClass: SourceErrorClass) {
    super(`the monitor source could not be read (${errorClass})`);
    this.name = 'SourceError';
  }
}

/** The statement timeout the session runs under, and the most SHOW may read back. */
export const STATEMENT_TIMEOUT_MS = 15_000;

/** Base tables the views read: a role that may read or write any of these is refused. */
export const BASE_TABLES = [
  'auth.users',
  'auth.sessions',
  'auth.audit_log_entries',
  'public.organization_members',
  'public.project_members',
  'public.agent_api_keys',
  'public.subscriptions',
  'public.admin_users',
  'public.ops_email_provider_events',
  'internal.stripe_webhook_receipts',
  'internal.share_lookup_events',
] as const;

function codeOf(error: unknown): string {
  if (typeof error !== 'object' || error === null || !('code' in error)) return '';
  const code: unknown = error.code;
  return typeof code === 'string' ? code : '';
}

/**
 * Codes for a host whose name did not resolve, or where nothing answered: a server whose compose
 * network has no IPv6 meets these for a host with only an IPv6 address.
 */
const UNREACHABLE = new Set([
  'ENOTFOUND',
  'EAI_AGAIN',
  'EAI_NONAME',
  'ENETUNREACH',
  'EHOSTUNREACH',
  'EADDRNOTAVAIL',
  'ECONNREFUSED',
  'ETIMEDOUT',
  'CONNECT_TIMEOUT',
]);

/** Node's codes for a certificate chain no trusted authority signed (or that is not valid now). */
const UNTRUSTED = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'CERT_UNTRUSTED',
  'CERT_SIGNATURE_FAILURE',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'CERT_REVOKED',
  'INVALID_CA',
]);

/** The class of a failure the driver or the server raised. Never reads the error's text. */
export function classify(error: unknown): SourceErrorClass {
  if (error instanceof SourceError) return error.errorClass;
  const code = codeOf(error);
  if (code === 'ERR_TLS_CERT_ALTNAME_INVALID') return 'certificate_wrong_host';
  if (UNTRUSTED.has(code)) return 'certificate_untrusted';
  if (UNREACHABLE.has(code)) return 'unreachable';
  if (code === '57014' || code === 'QUERY_TIMEOUT') return 'timeout';
  if (code.startsWith('28') || code === 'AUTH_METHOD_REFUSED') return 'auth_failed';
  if (code === '42501') return 'not_permitted';
  if (/^[0-9A-Z]{5}$/.test(code) && !code.startsWith('08')) return 'query_failed';
  return 'connect_failed';
}

/** Runs `work`, turning any failure into a SourceError. */
export async function guarded<T>(work: () => Promise<T>): Promise<T> {
  try {
    return await work();
  } catch (error) {
    throw new SourceError(classify(error));
  }
}

/** `15s`, `15000ms`, `1min` and bare milliseconds as milliseconds; NaN for anything else. */
export function durationMs(text: string): number {
  const match = /^([0-9]+)\s*(ms|s|min|h)?$/.exec(text.trim());
  if (match === null) return Number.NaN;
  const value = Number(match[1]);
  const unit = match[2] ?? 'ms';
  const factor = unit === 'ms' ? 1 : unit === 's' ? 1_000 : unit === 'min' ? 60_000 : 3_600_000;
  return value * factor;
}

export interface Source {
  sql: Sql;
  close: () => Promise<void>;
}

/**
 * Connects to the source, checks the session settings and the role, and returns the client.
 * Throws a SourceError (settings_wrong, role_too_broad, auth_failed, connect_failed, ...).
 */
export async function openSource(
  connection: SourceConnection,
  options: { connectTimeoutSeconds?: number; extraBaseTables?: readonly string[] } = {}
): Promise<Source> {
  const sql = createPostgresClient({
    host: connection.host,
    port: connection.port,
    database: connection.database,
    username: connection.username,
    password: connection.password,
    // verify-full: the certificate must chain to the given authorities (or the system's) and
    // name the host; require: encrypted, not checked; false: this machine only.
    ssl:
      connection.ssl === 'verify-full'
        ? {
            rejectUnauthorized: true,
            ...(connection.ca === null ? {} : { ca: connection.ca }),
          }
        : connection.ssl,
    max: 1,
    connect_timeout: options.connectTimeoutSeconds ?? 15,
    idle_timeout: 30,
    max_lifetime: null,
    onnotice: false,
    connection: {
      application_name: 'panoptes-collector',
      default_transaction_read_only: true,
      statement_timeout: STATEMENT_TIMEOUT_MS,
      TimeZone: 'UTC',
    },
  });
  const close = async (): Promise<void> => {
    await sql.end({ timeout: 5 }).catch(() => undefined);
  };
  try {
    await guarded(() => checkSession(sql));
    await guarded(() => checkRole(sql, options.extraBaseTables));
  } catch (error) {
    await close();
    throw error;
  }
  return { sql, close };
}

/** Refuses a session that does not read back as read-only with a timeout of at most 15 s. */
export async function checkSession(sql: Sql | ReservedSql): Promise<void> {
  const [readOnly] = await sql<{ default_transaction_read_only: string }[]>`
    show default_transaction_read_only`;
  const [timeout] = await sql<{ statement_timeout: string }[]>`show statement_timeout`;
  const ms = durationMs(timeout?.statement_timeout ?? '');
  if (readOnly?.default_transaction_read_only !== 'on' || !(ms > 0 && ms <= STATEMENT_TIMEOUT_MS)) {
    throw new SourceError('settings_wrong');
  }
}

async function checkRole(sql: Sql, extraBaseTables: readonly string[] = []): Promise<void> {
  const baseTables = [...new Set([...BASE_TABLES, ...extraBaseTables])];
  const [role] = await sql<
    {
      attributes: boolean;
      base_tables: number;
      writable: number;
      schema_create: boolean;
    }[]
  >`
    select
      (r.rolsuper or r.rolbypassrls or r.rolcreaterole or r.rolcreatedb or r.rolreplication)
        as attributes,
      -- Looked up through the catalog, not by name: naming a table in a schema the role has no
      -- usage on (auth, as the real login) is refused outright instead of answering.
      (select count(*)::int from unnest(${baseTables}::text[]) t
       join pg_namespace bn on bn.nspname = split_part(t, '.', 1)
       join pg_class bc on bc.relnamespace = bn.oid and bc.relname = split_part(t, '.', 2)
       where has_table_privilege(bc.oid, 'SELECT,INSERT,UPDATE,DELETE')) as base_tables,
      (select count(*)::int from pg_class c join pg_namespace n on n.oid = c.relnamespace
       where n.nspname = 'security_monitor'
         and has_table_privilege(c.oid, 'INSERT,UPDATE,DELETE,TRUNCATE')) as writable,
      coalesce(has_schema_privilege(
        (select oid from pg_namespace where nspname = 'security_monitor'), 'CREATE'), false)
        as schema_create
    from pg_roles r
    where r.rolname = current_user`;
  if (
    role === undefined ||
    role.attributes ||
    role.base_tables > 0 ||
    role.writable > 0 ||
    role.schema_create
  ) {
    throw new SourceError('role_too_broad');
  }
}

/** The views of `views` the source does not have yet. */
export async function missingViews(sql: Sql, views: readonly string[]): Promise<Set<string>> {
  const rows = await guarded(
    () => sql<{ view: string }[]>`
      select v as view from unnest(${[...views]}::text[]) v
      where to_regclass('security_monitor.' || v) is null`
  );
  return new Set(rows.map((row) => row.view));
}

/** The select list of a view: every contract column, a timestamp without zone read as UTC. */
function columnListFor(columns: readonly (readonly [string, string])[]): string {
  return columns
    .map(([name, type]) =>
      type === 'timestamp' ? `(${name} at time zone 'UTC') as ${name}` : name
    )
    .join(', ');
}

function viewNameAndColumns(view: MonitorView | ExtraMonitorView): {
  name: string;
  columns: string;
} {
  if (typeof view === 'string') {
    return { name: view, columns: columnListFor(MONITOR_VIEW_SPECS[view].columns) };
  }
  return { name: view.view, columns: columnListFor(view.columns) };
}

/** The time and key column a log view is read forward by. */
export const LOG_ORDER: Readonly<Partial<Record<MonitorView, { time: string; key: string }>>> = {
  auth_audit_entries: { time: 'created_at', key: 'id' },
  admin_ai_allowance_actions: { time: 'created_at', key: 'id' },
  admin_credit_actions: { time: 'created_at', key: 'id' },
  admin_subscription_actions: { time: 'created_at', key: 'id' },
  admin_trial_extensions: { time: 'created_at', key: 'id' },
  enterprise_access_audit: { time: 'created_at', key: 'request_id' },
  app_config_changes: { time: 'created_at', key: 'id' },
  agent_requests: { time: 'created_at', key: 'id' },
  share_lookup_events: { time: 'occurred_at', key: 'id' },
  webhook_receipts: {
    time: 'updated_at',
    key: "coalesce(provider, '') || ':' || coalesce(event_id, '')",
  },
};

/** The key a view read in full is paged by: its id, or the columns that name a row. */
export const STATE_KEY: Readonly<Partial<Record<MonitorView, string>>> = {
  auth_sessions: 'id::text',
  auth_users: 'id::text',
  organizations: 'id::text',
  subscriptions: 'id::text',
  admin_users:
    "coalesce(user_id::text, '') || ':' || coalesce(created_at::text, '') || ':' || coalesce(role::text, '')",
  organization_members: 'id::text',
  project_members: 'id::text',
  organization_invites: 'id::text',
  project_invites: 'id::text',
  agent_credentials: 'id::text',
  rate_limit_attempts: 'id::text',
  agent_rate_limit_attempts: 'id::text',
  catalog_rls_status: "coalesce(table_schema, '') || '.' || coalesce(table_name, '')",
  catalog_definer_functions:
    "coalesce(function_schema, '') || '.' || coalesce(function_name, '') || '(' || coalesce(identity_args, '') || ')'",
  cron_jobs: 'jobid::text',
};

function logOrderOf(view: MonitorView | ExtraMonitorView): { time: string; key: string } {
  if (typeof view === 'string') {
    const order = LOG_ORDER[view];
    if (order === undefined) throw new Error('not a log view');
    return order;
  }
  if (view.kind !== 'log') throw new Error('not a log view');
  return { time: view.time_col, key: view.key_col };
}

function stateKeyOf(view: MonitorView | ExtraMonitorView): string {
  if (typeof view === 'string') {
    const key = STATE_KEY[view];
    if (key === undefined) throw new Error('not a view read in full');
    return key;
  }
  if (view.kind === 'log') throw new Error('not a view read in full');
  return view.key_cols.map((col) => `coalesce(${col}::text, '')`).join(" || ':' || ");
}

/** A watermark: the time (microsecond UTC text) and key of the last row read forward. */
export interface Watermark {
  at: string;
  key: string;
  /** Number of rows already read at `(at, key)` so duplicate-key ties never drop across pages. */
  sameKeyOffset?: number;
}

/** The time format a watermark is kept in, microseconds and UTC, as both databases print it. */
export const MICROSECOND_FORMAT = 'YYYY-MM-DD"T"HH24:MI:SS.US"Z"';

/**
 * One page of a log view, oldest first after `after`: rows at least `holdBackMs` old by the
 * source's own clock, ordered by time and key. Each row carries `_wm_at` and `_wm_key`.
 */
export async function readLogPage(
  sql: Sql,
  view: MonitorView | ExtraMonitorView,
  after: Watermark | null,
  limit: number,
  holdBackMs: number
): Promise<Record<string, unknown>[]> {
  const order = logOrderOf(view);
  const { name, columns } = viewNameAndColumns(view);
  const time = order.time;
  const key = `(${order.key})::text`;
  const params: (string | number)[] = [MICROSECOND_FORMAT, holdBackMs / 1_000, limit];
  let where = `${time} <= now() - make_interval(secs => $2)`;
  let offsetClause = '';
  if (after !== null) {
    params.push(after.at, after.key);
    if (after.sameKeyOffset !== undefined && after.sameKeyOffset > 0) {
      params.push(after.sameKeyOffset);
      where += ` and (${time}, ${key}) >= ($4::timestamptz, $5::text)`;
      offsetClause = 'offset $6';
    } else {
      where += ` and (${time}, ${key}) > ($4::timestamptz, $5::text)`;
    }
  }
  return guarded(() =>
    sql.unsafe(
      `select ${columns},
              to_char(${time} at time zone 'UTC', $1) as _wm_at, ${key} as _wm_key
       from security_monitor.${name} _v
       where ${where}
       order by ${time}, ${key}, md5(to_jsonb(_v)::text)
       ${offsetClause}
       limit $3`,
      params
    )
  );
}

/** The newest time in a log view, as the lag is measured against; null when it is empty. */
export async function newestTime(
  sql: Sql,
  view: MonitorView | ExtraMonitorView
): Promise<Date | null> {
  const order = logOrderOf(view);
  const { name } = viewNameAndColumns(view);
  const rows = await guarded(() =>
    sql.unsafe(`select max(${order.time}) as newest from security_monitor.${name}`)
  );
  const newest: unknown = rows[0]?.newest;
  return newest instanceof Date ? newest : null;
}

/** Every row of a view read in full, in pages of `page` by its key; refuses past `max` rows. */
export async function readAll(
  sql: Sql,
  view: MonitorView | ExtraMonitorView,
  page: number,
  max: number,
  signal?: AbortSignal
): Promise<Record<string, unknown>[]> {
  const key = stateKeyOf(view);
  const { name, columns } = viewNameAndColumns(view);
  const keyExpr = `coalesce((${key}), '')`;
  const isAborted = (): boolean => signal?.aborted === true;
  const rows: Record<string, unknown>[] = [];
  let after: string | null = null;
  let sameKeyOffset = 0;
  for (;;) {
    if (isAborted()) throw new Error('the collection was stopped');
    const params: (string | number)[] = [page];
    if (after !== null) params.push(after, sameKeyOffset);
    const batch: Record<string, unknown>[] = await guarded(() =>
      sql.unsafe(
        `select ${columns}, ${keyExpr} as _page_key from security_monitor.${name} _v
         ${after === null ? '' : `where ${keyExpr} >= $2`}
         order by ${keyExpr}, md5(to_jsonb(_v)::text)
         ${after === null ? '' : 'offset $3'}
         limit $1`,
        params
      )
    );
    if (isAborted()) throw new Error('the collection was stopped');
    if (batch.length === 0) return rows;
    for (const row of batch) {
      const { _page_key: pageKey, ...rest } = row;
      rows.push(rest);
      const nextKey = typeof pageKey === 'string' ? pageKey : '';
      if (nextKey === after) {
        sameKeyOffset += 1;
      } else {
        after = nextKey;
        sameKeyOffset = 1;
      }
    }
    if (rows.length > max) throw new SourceError('too_many_rows');
    if (batch.length < page) return rows;
  }
}

/**
 * For each login entry (id, user and time), the session of that user created within `windowMs`,
 * the closest one; read from the source.
 */
export async function sessionTiesForLogins(
  sql: Sql,
  logins: readonly { id: string; user: string; at: Date }[],
  windowMs: number
): Promise<
  Map<string, { session_id: string; ip_address: string | null; user_agent: string | null }>
> {
  const ties = new Map<
    string,
    { session_id: string; ip_address: string | null; user_agent: string | null }
  >();
  if (logins.length === 0) return ties;
  const rows = await guarded(
    () => sql<
      { login: string; session_id: string; ip_address: string | null; user_agent: string | null }[]
    >`
      select distinct on (k.login) k.login, s.id::text as session_id, s.ip_address, s.user_agent
      from unnest(${logins.map((l) => l.id)}::text[], ${logins.map((l) => l.user)}::text[],
                  ${logins.map((l) => l.at.toISOString())}::timestamptz[]) as k(login, uid, at)
      join security_monitor.auth_sessions s
        on s.user_id::text = k.uid
       and s.created_at between k.at - make_interval(secs => ${windowMs / 1_000})
                            and k.at + make_interval(secs => ${windowMs / 1_000})
      order by k.login, abs(extract(epoch from (s.created_at - k.at))), s.id`
  );
  for (const row of rows) {
    ties.set(row.login, {
      session_id: row.session_id,
      ip_address: row.ip_address,
      user_agent: row.user_agent,
    });
  }
  return ties;
}

/**
 * For each session (id, user and time), the login entry of that user written within `windowMs`,
 * the closest one; read from the source.
 */
export async function loginTiesForSessions(
  sql: Sql,
  sessions: readonly { id: string; user: string; at: Date }[],
  windowMs: number
): Promise<Map<string, string>> {
  const ties = new Map<string, string>();
  if (sessions.length === 0) return ties;
  const rows = await guarded(
    () => sql<{ session: string; login: string }[]>`
      select distinct on (k.session) k.session, e.id::text as login
      from unnest(${sessions.map((s) => s.id)}::text[], ${sessions.map((s) => s.user)}::text[],
                  ${sessions.map((s) => s.at.toISOString())}::timestamptz[]) as k(session, uid, at)
      join security_monitor.auth_audit_entries e
        on e.actor_id = k.uid
       and e.action = 'login'
       and e.created_at between k.at - make_interval(secs => ${windowMs / 1_000})
                            and k.at + make_interval(secs => ${windowMs / 1_000})
      order by k.session, abs(extract(epoch from (e.created_at - k.at))), e.id`
  );
  for (const row of rows) ties.set(row.session, row.login);
  return ties;
}
