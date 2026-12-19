// monitor.catalog: reads the structure of the configured monitor source through the collector's
// connection and its guard (read-only session, the role check), stores it on the source, checks
// the chains of the branch the source is tied to against it (when chain recomputation is wired),
// and files the drift.
//
// Only structure is read and stored: names, flags and hashes. No row, no policy text, no function
// body. The query never casts a name to regclass and never calls to_regclass (the login has no
// USAGE on auth, storage and other schemas, and the call fails outright): it joins pg_class to
// pg_namespace by oid and passes oids to the has_*_privilege functions, which need no USAGE.

import {
  type CatalogSnapshot,
  type MonitorSourceLabel,
  type SourceErrorClass,
  catalogCounts,
  catalogSnapshotSchema,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { cutText } from '../close.js';
import { recordSourceState } from './collect.js';
import {
  type DriftNodeReader,
  type FiledDrift,
  type LivePostureCompleteness,
  fileDrift,
} from './drift.js';
import type { MonitorSettings } from './settings.js';
import { type Source, SourceError, classify, guarded, openSource } from './source.js';

/** The catalog query: one row, one JSON object in the shape of catalogSnapshotSchema. */
export const CATALOG_QUERY = `
with ns as (
  select n.oid, n.nspname
  from pg_namespace n
  where left(n.nspname, 3) <> 'pg_' and n.nspname <> 'information_schema'
), roles as (
  select r from unnest(array['anon', 'authenticated', 'service_role']) r
  where exists (select 1 from pg_roles pr where pr.rolname = r)
)
select jsonb_build_object(
  'taken_at', now(),
  'as_role', current_user,
  'server_version', current_setting('server_version'),
  'schemas', (
    select jsonb_agg(jsonb_build_object(
      'name', ns.nspname,
      'usage', (select jsonb_object_agg(r, has_schema_privilege(r, ns.oid, 'USAGE')) from roles)
    ) order by ns.nspname) from ns),
  'relations', (
    select jsonb_agg(jsonb_build_object(
      'schema', ns.nspname, 'name', c.relname, 'kind', c.relkind::text,
      'rls', c.relrowsecurity, 'rls_forced', c.relforcerowsecurity,
      'options', coalesce(c.reloptions::text, ''),
      'select', (select jsonb_object_agg(r, has_table_privilege(r, c.oid, 'SELECT')) from roles),
      'write', (select jsonb_object_agg(r, has_table_privilege(r, c.oid, 'INSERT')
                  or has_table_privilege(r, c.oid, 'UPDATE')
                  or has_table_privilege(r, c.oid, 'DELETE')) from roles)
    ) order by ns.nspname, c.relname)
    from pg_class c join ns on ns.oid = c.relnamespace
    where c.relkind in ('r', 'v', 'm', 'p', 'f')),
  'policies', (
    select jsonb_agg(jsonb_build_object(
      'schema', ns.nspname, 'table', c.relname, 'name', p.polname,
      'cmd', p.polcmd::text, 'permissive', p.polpermissive,
      'roles', (select coalesce(jsonb_agg(case when x.o = 0 then 'public'
                  else (select pr.rolname from pg_roles pr where pr.oid = x.o) end), '[]'::jsonb)
                from unnest(p.polroles) x(o)),
      'using_true', pg_get_expr(p.polqual, p.polrelid) = 'true',
      'check_true', pg_get_expr(p.polwithcheck, p.polrelid) = 'true',
      'has_using', p.polqual is not null, 'has_check', p.polwithcheck is not null,
      'using_md5', md5(coalesce(pg_get_expr(p.polqual, p.polrelid), '')),
      'check_md5', md5(coalesce(pg_get_expr(p.polwithcheck, p.polrelid), ''))
    ) order by ns.nspname, c.relname, p.polname)
    from pg_policy p join pg_class c on c.oid = p.polrelid join ns on ns.oid = c.relnamespace),
  'functions', (
    select jsonb_agg(jsonb_build_object(
      'schema', ns.nspname, 'name', f.proname,
      'args', pg_get_function_identity_arguments(f.oid),
      'kind', f.prokind::text, 'definer', f.prosecdef,
      'has_search_path', exists (
        select 1 from unnest(coalesce(f.proconfig, array[]::text[])) cfg
        where cfg like 'search_path=%'),
      'language', (select l.lanname from pg_language l where l.oid = f.prolang),
      'returns_trigger', f.prorettype = 'trigger'::regtype,
      'execute', (select jsonb_object_agg(r, has_function_privilege(r, f.oid, 'EXECUTE')) from roles),
      'public_execute', exists (
        select 1 from aclexplode(coalesce(f.proacl, acldefault('f', f.proowner))) a
        where a.grantee = 0 and a.privilege_type = 'EXECUTE'),
      'body_md5', md5(coalesce(f.prosrc, ''))
    ) order by ns.nspname, f.proname, pg_get_function_identity_arguments(f.oid))
    from pg_proc f join ns on ns.oid = f.pronamespace)
) as snapshot`;

const LIVE_POSTURE_VIEWS = [
  'catalog_rls_status',
  'catalog_definer_functions',
  'cron_jobs',
] as const;

/** Maximum rows read from each live security_monitor posture view in one catalog run. */
const LIVE_POSTURE_MAX = 500;

interface CatalogReadResult {
  snapshot: CatalogSnapshot;
  liveComplete: LivePostureCompleteness;
}

function cutOptionalText(value: unknown, max: number): string | null {
  return typeof value === 'string' ? cutText(value, max) : null;
}

async function readLivePostureViews(
  sql: Sql,
  signal?: AbortSignal
): Promise<{
  rls_disabled_tables?: NonNullable<CatalogSnapshot['rls_disabled_tables']>;
  unpinned_definers?: NonNullable<CatalogSnapshot['unpinned_definers']>;
  cron_jobs?: NonNullable<CatalogSnapshot['cron_jobs']>;
  liveComplete: LivePostureCompleteness;
}> {
  const liveComplete: LivePostureCompleteness = { rls: false, definer: false, cron: false };
  const checkAbort = (): void => {
    if (signal?.aborted === true) throw new Error('the catalog read was stopped');
  };
  checkAbort();
  let available: Set<string>;
  try {
    const rows = await sql<{ view: string }[]>`
      select c.relname::text as view
      from pg_class c
      join pg_namespace n on n.oid = c.relnamespace
      where n.nspname = 'security_monitor'
        and c.relname = any(${[...LIVE_POSTURE_VIEWS]}::text[])
        and has_table_privilege(c.oid, 'SELECT')`;
    available = new Set(rows.map((row) => row.view));
  } catch {
    checkAbort();
    return { liveComplete };
  }

  const extra: {
    rls_disabled_tables?: NonNullable<CatalogSnapshot['rls_disabled_tables']>;
    unpinned_definers?: NonNullable<CatalogSnapshot['unpinned_definers']>;
    cron_jobs?: NonNullable<CatalogSnapshot['cron_jobs']>;
  } = {};

  if (available.has('catalog_rls_status')) {
    checkAbort();
    try {
      const rows = await sql<
        { table_schema: string; table_name: string; policy_count: number | null }[]
      >`
        select table_schema::text as table_schema, table_name::text as table_name,
               policy_count::int as policy_count
        from security_monitor.catalog_rls_status
        where rls_enabled = false
        order by table_schema, table_name
        limit ${LIVE_POSTURE_MAX + 1}`;
      const truncated = rows.length > LIVE_POSTURE_MAX;
      extra.rls_disabled_tables = rows.slice(0, LIVE_POSTURE_MAX).map((row) => ({
        schema: cutText(row.table_schema, 200),
        name: cutText(row.table_name, 200),
        ...(typeof row.policy_count === 'number' ? { policy_count: row.policy_count } : {}),
      }));
      liveComplete.rls = !truncated;
    } catch {
      checkAbort();
    }
  }

  if (available.has('catalog_definer_functions')) {
    checkAbort();
    try {
      const rows = await sql<
        {
          function_schema: string;
          function_name: string;
          identity_args: string | null;
          anon_execute: boolean | null;
          authenticated_execute: boolean | null;
          public_execute: boolean | null;
        }[]
      >`
        select function_schema::text as function_schema, function_name::text as function_name,
               coalesce(identity_args, '')::text as identity_args,
               anon_execute, authenticated_execute, public_execute
        from security_monitor.catalog_definer_functions
        where has_search_path = false
        order by function_schema, function_name, identity_args
        limit ${LIVE_POSTURE_MAX + 1}`;
      const truncated = rows.length > LIVE_POSTURE_MAX;
      extra.unpinned_definers = rows.slice(0, LIVE_POSTURE_MAX).map((row) => ({
        schema: cutText(row.function_schema, 200),
        name: cutText(row.function_name, 200),
        args: cutText(row.identity_args ?? '', 500),
        ...(typeof row.anon_execute === 'boolean' ? { anon_execute: row.anon_execute } : {}),
        ...(typeof row.authenticated_execute === 'boolean'
          ? { authenticated_execute: row.authenticated_execute }
          : {}),
        ...(typeof row.public_execute === 'boolean' ? { public_execute: row.public_execute } : {}),
      }));
      liveComplete.definer = !truncated;
    } catch {
      checkAbort();
    }
  }

  if (available.has('cron_jobs')) {
    checkAbort();
    try {
      const rows = await sql<
        {
          jobid: string;
          jobname: string | null;
          schedule: string | null;
          active: boolean | null;
          nodename: string | null;
          database: string | null;
          username: string | null;
        }[]
      >`
        select jobid::text as jobid, jobname::text as jobname, schedule::text as schedule,
               active, nodename::text as nodename, database::text as database,
               username::text as username
        from security_monitor.cron_jobs
        order by jobid
        limit ${LIVE_POSTURE_MAX + 1}`;
      const truncated = rows.length > LIVE_POSTURE_MAX;
      extra.cron_jobs = rows.slice(0, LIVE_POSTURE_MAX).map((row) => ({
        jobid: cutText(String(row.jobid), 64),
        jobname: cutOptionalText(row.jobname, 200),
        schedule: cutOptionalText(row.schedule, 200),
        active: typeof row.active === 'boolean' ? row.active : null,
        nodename: cutOptionalText(row.nodename, 200),
        database: cutOptionalText(row.database, 200),
        username: cutOptionalText(row.username, 200),
      }));
      liveComplete.cron = !truncated;
    } catch {
      checkAbort();
    }
  }

  return { ...extra, liveComplete };
}

async function readCatalogWithMeta(sql: Sql, signal?: AbortSignal): Promise<CatalogReadResult> {
  if (signal?.aborted === true) throw new Error('the catalog read was stopped');
  const rows = await guarded(() => sql.unsafe<{ snapshot: unknown }[]>(CATALOG_QUERY));
  const parsed = catalogSnapshotSchema.safeParse(rows[0]?.snapshot);
  if (!parsed.success) throw new SourceError('query_failed');
  const live = await readLivePostureViews(sql, signal);
  const merged = catalogSnapshotSchema.safeParse({
    ...parsed.data,
    ...(live.rls_disabled_tables === undefined
      ? {}
      : { rls_disabled_tables: live.rls_disabled_tables }),
    ...(live.unpinned_definers === undefined ? {} : { unpinned_definers: live.unpinned_definers }),
    ...(live.cron_jobs === undefined ? {} : { cron_jobs: live.cron_jobs }),
  });
  if (!merged.success) throw new SourceError('query_failed');
  return { snapshot: merged.data, liveComplete: live.liveComplete };
}

/** Reads one snapshot through `sql`. Throws a SourceError (query_failed, timeout, ...). */
export async function readCatalog(sql: Sql, signal?: AbortSignal): Promise<CatalogSnapshot> {
  return (await readCatalogWithMeta(sql, signal)).snapshot;
}

/** The repository and branch a source is tied to, by settings. */
export interface CatalogTie {
  repo: string;
  branch: string;
}

/**
 * The tie from `env`: PANOPTES_MONITOR_CATALOG_REPO (required to tie a source to a repository)
 * and PANOPTES_MONITOR_CATALOG_BRANCH (defaults to `staging` for a staging source, `main` for
 * production). A source with no label is tied only when both are set; a tie can be switched off
 * with the branch `none`.
 */
export function catalogTie(
  env: Readonly<Record<string, string | undefined>>,
  label: MonitorSourceLabel | null
): CatalogTie | null {
  // Compose passes an unset setting as an empty string: that is the default too.
  const set = (value: string | undefined): string | undefined =>
    value === undefined || value.trim() === '' ? undefined : value.trim();
  const repo = set(env.PANOPTES_MONITOR_CATALOG_REPO);
  const branch =
    set(env.PANOPTES_MONITOR_CATALOG_BRANCH) ??
    (label === 'staging' ? 'staging' : label === 'production' ? 'main' : undefined);
  if (repo === undefined || branch === undefined || branch === 'none') return null;
  return { repo, branch };
}

/** Optional callback that recomputes chains against the new live catalog snapshot. */
export type ChainRecomputer = (
  tx: TransactionSql,
  repo: string,
  branch: string,
  at: Date
) => Promise<{ paths: number; combinations: number; contradicted: number }>;

export interface CatalogOptions {
  db: Sql;
  settings: MonitorSettings;
  tie: CatalogTie | null;
  now: () => Date;
  /** All configured source names to keep active across multi-env runs; defaults to [settings.source]. */
  configuredSources?: readonly string[];
  /** Opens the source; openSource by default. */
  open?: (
    settings: Extract<MonitorSettings, { connection: unknown }>['connection']
  ) => Promise<Source>;
  /** Recomputes branch chains when the graph/chains engine is wired; omitted skips chains cleanly. */
  recomputeChains?: ChainRecomputer;
  /** Overrides graph_nodes lookup for drift checks (tests). */
  readNodes?: DriftNodeReader;
  /** Optional abort signal from the job runner. */
  signal?: AbortSignal;
}

export interface CatalogResult {
  [key: string]: unknown;
  outcome: 'read' | 'failed' | 'not_run';
  error_class: SourceErrorClass | null;
  counts: Record<string, number>;
  checked: boolean;
  chains: { paths: number; combinations: number; contradicted: number } | null;
  drift: FiledDrift | null;
}

/** Runs the catalog snapshot. Never throws for the source's own failures: they are recorded. */
export async function runCatalog(options: CatalogOptions): Promise<CatalogResult> {
  const { db, settings, tie } = options;
  const started = options.now();
  const record = async (
    outcome: 'read' | 'failed' | 'not_run',
    errorClass: SourceErrorClass | null
  ): Promise<void> => {
    await db`
      update activity_sources set catalog_run_at = ${started}, catalog_outcome = ${outcome},
        catalog_error_class = ${errorClass}, updated_at = ${started}
      where source = ${settings.source}`;
  };
  const result = (
    outcome: CatalogResult['outcome'],
    errorClass: SourceErrorClass | null
  ): CatalogResult => ({
    outcome,
    error_class: errorClass,
    counts: {},
    checked: false,
    chains: null,
    drift: null,
  });
  // The source's row, as a collection records it, so a snapshot on demand has somewhere to go.
  await recordSourceState(db, settings, started, options.configuredSources);
  if (!settings.configured) return result('not_run', 'not_configured');
  if ('error' in settings) {
    await record('not_run', settings.error);
    return result('not_run', settings.error);
  }
  const isAborted = (): boolean => options.signal?.aborted === true;
  if (isAborted()) throw new Error('the catalog read was stopped');
  let source: Source | undefined;
  let read: CatalogReadResult;
  try {
    source = await (options.open ?? openSource)(settings.connection);
    if (isAborted()) throw new Error('the catalog read was stopped');
    read = await readCatalogWithMeta(source.sql, options.signal);
  } catch (error) {
    if (isAborted()) throw error;
    const errorClass = classify(error);
    await record('failed', errorClass);
    return result('failed', errorClass);
  } finally {
    await source?.close();
  }
  if (isAborted()) throw new Error('the catalog read was stopped');
  const { snapshot, liveComplete } = read;
  const at = options.now();
  const [prevRow] = await db<{ catalog: unknown }[]>`
    select catalog from activity_sources where source = ${settings.source}`;
  const prevParsed = catalogSnapshotSchema.safeParse(prevRow?.catalog);
  const previousSnapshot = prevParsed.success ? prevParsed.data : undefined;
  // Carry forward previously recorded live posture slices whenever a view failed or truncated,
  // so a transient outage or truncation never wipes the baseline (especially `cron_jobs`).
  const storedSnapshot: CatalogSnapshot = {
    ...snapshot,
    ...(!liveComplete.rls && previousSnapshot?.rls_disabled_tables !== undefined
      ? { rls_disabled_tables: previousSnapshot.rls_disabled_tables }
      : {}),
    ...(!liveComplete.definer && previousSnapshot?.unpinned_definers !== undefined
      ? { unpinned_definers: previousSnapshot.unpinned_definers }
      : {}),
    ...(!liveComplete.cron && previousSnapshot?.cron_jobs !== undefined
      ? { cron_jobs: previousSnapshot.cron_jobs }
      : {}),
  };
  const counts = catalogCounts(storedSnapshot);
  const saveCatalog = async (tx: TransactionSql): Promise<void> => {
    await tx`
      update activity_sources set catalog_repo = ${tie?.repo ?? null},
        catalog_branch = ${tie?.branch ?? null}, catalog_taken_at = ${new Date(storedSnapshot.taken_at)},
        catalog_run_at = ${started}, catalog_outcome = 'read', catalog_error_class = null,
        catalog_counts = ${tx.json(counts)}, catalog = ${tx.json(storedSnapshot)},
        updated_at = ${at}
      where source = ${settings.source}`;
  };
  const hasLivePosture =
    snapshot.rls_disabled_tables !== undefined ||
    snapshot.unpinned_definers !== undefined ||
    snapshot.cron_jobs !== undefined;
  const watchedCount =
    tie === null
      ? 0
      : ((
          await db<{ n: number }[]>`
            select count(*)::int as n from repos
            where name = ${tie.repo} and ${tie.branch} = any(branches)`
        )[0]?.n ?? 0);
  if (tie === null || watchedCount === 0) {
    const liveDrift = await db.begin(async (tx) => {
      await saveCatalog(tx);
      if (!hasLivePosture) return null;
      return fileDrift(tx, at, {
        source: settings.source,
        repo: null,
        branch: null,
        snapshot,
        ...(previousSnapshot === undefined ? {} : { previousSnapshot }),
        liveComplete,
        readNodes: () => Promise.resolve([]),
      });
    });
    return { ...result('read', null), counts, drift: liveDrift };
  }
  const checked = await db.begin(async (tx) => {
    await saveCatalog(tx);
    // When wired, recomputeChains takes the branch's graph lock so a build cannot interleave.
    const chains =
      options.recomputeChains === undefined
        ? null
        : await options.recomputeChains(tx, tie.repo, tie.branch, at);
    const drift = await fileDrift(tx, at, {
      source: settings.source,
      repo: tie.repo,
      branch: tie.branch,
      snapshot,
      ...(previousSnapshot === undefined ? {} : { previousSnapshot }),
      liveComplete,
      ...(options.readNodes === undefined ? {} : { readNodes: options.readNodes }),
    });
    return { chains, drift };
  });
  return {
    outcome: 'read',
    error_class: null,
    counts,
    checked: true,
    chains:
      checked.chains === null
        ? null
        : {
            paths: checked.chains.paths,
            combinations: checked.chains.combinations,
            contradicted: checked.chains.contradicted,
          },
    drift: checked.drift,
  };
}
