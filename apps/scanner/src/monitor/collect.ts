// monitor.collect: reads the monitored database's security_monitor views (built-in core views plus
// optional config-driven extra views) into events and identities. Logs are read forward from a
// watermark in bounded pages, oldest first, each page with its events and new watermark committed
// in one transaction of the platform database (so a stopped run resumes where it stopped and never
// holds one long transaction on either side). Sessions, state, counters and context are read in
// full and compared with their stored copies. A view the source does not have is reported missing;
// a view that fails is reported by its error class; neither stops the others.
//
// Without a source configured the job ends `not run` with the reason. Events go in through
// ingestEvents, the path events.ingest takes, under its lock; identities through upsertIdentities.

import {
  type IdentityEntry,
  eventInputSchema,
  ingestEvents,
  parseIdentityInput,
  upsertIdentities,
} from '@panoptes/capabilities';
import {
  EMPTY_MONITOR_CONFIG,
  MONITOR_VIEWS,
  type EventInput,
  type ExtraMonitorView,
  type MonitorConfig,
  type MonitorView,
  type SourceErrorClass,
} from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  COUNTER_VIEWS,
  type CounterView,
  HOLD_BACK_MS,
  LOG_VIEWS,
  type LogView,
  type MapContext,
  STATE_VIEWS,
  type StateChange,
  type StateView,
  type Stored,
  TIE_WINDOW_MS,
  auditEvents,
  boundedStateKey,
  counterChanges,
  extraCounterChanges,
  extraLogEvents,
  extraStateChanges,
  identitiesFrom,
  logEvents,
  sessionChanges,
  stateChanges,
} from './map.js';
import { type MonitorSettings, type SourceConnection, tlsOf } from './settings.js';
import {
  MICROSECOND_FORMAT,
  type Source,
  SourceError,
  type Watermark,
  classify,
  loginTiesForSessions,
  missingViews,
  newestTime,
  openSource,
  readAll,
  readLogPage,
  sessionTiesForLogins,
} from './source.js';

/** Rows of a log view read in one page. */
export const PAGE_SIZE = 500;
/** Pages of one log view read in one collection; the next collection reads on. */
export const PAGES_PER_VIEW = 40;
/**
 * Rows of a view read in full (in pages of 1,000) past which the read is refused: a hard ceiling,
 * reported as too_many_rows when it is hit.
 */
export const FULL_READ_MAX = 500_000;
/** How long one collection reads logs before leaving the rest to the next. */
export const BUDGET_MS = 240_000;

/** The stored copy of the identity context, by `<kind>:<external id>`. */
const IDENTITIES = 'identities';

export interface CollectOptions {
  db: Sql;
  settings: MonitorSettings;
  now: () => Date;
  signal: AbortSignal;
  heartbeat: () => Promise<void>;
  /** All configured source names to keep active across multi-env runs; defaults to [settings.source]. */
  configuredSources?: readonly string[];
  /** Optional config-driven extra security_monitor views and extra base tables. */
  monitorConfig?: MonitorConfig;
  /** Opens the source; openSource by default. */
  open?: (connection: SourceConnection) => Promise<Source>;
  pageSize?: number;
  pagesPerView?: number;
  budgetMs?: number;
  holdBackMs?: number;
}

export interface CollectResult {
  [count: string]: number | string;
}

/**
 * Records which source the scanner is configured with: every other source no longer configured, and
 * this one (when set) configured, with its label and, when the setting cannot be used, the class.
 * Run at start and by every collection, so the API can say whether a source is configured.
 */
export async function recordSourceState(
  db: Sql,
  settings: MonitorSettings,
  now: Date,
  configuredSources?: readonly string[]
): Promise<void> {
  const keep = [
    ...new Set([...(configuredSources ?? []), ...(settings.configured ? [settings.source] : [])]),
  ];
  await db.begin(async (tx) => {
    if (keep.length === 0) {
      await tx`update activity_sources set configured = false, updated_at = ${now}
               where configured`;
    } else {
      await tx`update activity_sources set configured = false, updated_at = ${now}
               where configured and not (source = any(${keep}::text[]))`;
    }
    if (!settings.configured) {
      if (!keep.includes(settings.source)) {
        await tx`update activity_sources set configured = false, updated_at = ${now}
                 where source = ${settings.source}`;
      }
      return;
    }
    const error = 'error' in settings ? settings.error : null;
    // How the connection checks the server: require (not checked) is a fallback sources.catalog reports.
    const tls = 'connection' in settings ? tlsOf(settings.connection) : null;
    await tx`
      insert into activity_sources (source, label, configured, last_error_class, tls, updated_at)
      values (${settings.source}, ${settings.label}, true, ${error}, ${tls}, ${now})
      on conflict (source) do update set
        label = excluded.label,
        configured = true,
        last_error_class = coalesce(excluded.last_error_class, activity_sources.last_error_class),
        tls = excluded.tls,
        updated_at = excluded.updated_at`;
  });
}

const viewRowSchema = z.object({
  view: z.string(),
  watermark_at: z.string().nullable(),
  watermark_key: z.string().nullable(),
  initialised: z.boolean(),
});

const stateRowSchema = z.object({
  view: z.string(),
  key: z.string(),
  value: z.record(z.string(), z.unknown()),
  version: z.int(),
});

/** One view's outcome in this collection. */
interface ViewOutcome {
  rows: number;
  missing: boolean;
  error: SourceErrorClass | null;
}

/** Runs the collection. Throws a SourceError (fixed message) when the source cannot be opened. */
export async function collectMonitor(options: CollectOptions): Promise<CollectResult> {
  const { db, settings } = options;
  const started = performance.now();
  const now = options.now();
  await recordSourceState(db, settings, now, options.configuredSources);
  if (!settings.configured) {
    return {
      not_run: 1,
      not_run_reason: 'no monitor source is configured (PANOPTES_MONITOR_DATABASE_URL is not set)',
    };
  }
  const source = settings.source;
  const finish = async (outcome: 'collected' | 'failed', error: SourceErrorClass | null) => {
    await db`
      update activity_sources set last_run_at = ${now}, last_outcome = ${outcome},
             last_error_class = ${error}, updated_at = ${now}
      where source = ${source}`;
  };
  if ('error' in settings) {
    await finish('failed', settings.error);
    throw new SourceError(settings.error);
  }
  const config = options.monitorConfig ?? EMPTY_MONITOR_CONFIG;
  let opened: Source;
  try {
    opened = await (
      options.open ??
      ((connection: SourceConnection) =>
        openSource(connection, { extraBaseTables: config.extra_base_tables }))
    )(settings.connection);
  } catch (error) {
    const errorClass = classify(error);
    await finish('failed', errorClass);
    throw new SourceError(errorClass);
  }
  const counts: Record<string, number> = {
    views_read: 0,
    views_missing: 0,
    views_failed: 0,
    rows_read: 0,
    events_inserted: 0,
    events_duplicate: 0,
    events_invalid: 0,
    rows_invalid: 0,
    actions_skipped: 0,
    state_changes: 0,
    identities_upserted: 0,
    logins_tied: 0,
    sessions_deferred: 0,
    counter_events_capped: 0,
    counter_windows_old: 0,
  };
  const bump = (name: string, by = 1): void => {
    counts[name] = (counts[name] ?? 0) + by;
  };
  const ctx: MapContext = { source, now };
  const outcomes = new Map<string, ViewOutcome>();
  let firstError: SourceErrorClass | null = null;
  try {
    const { sql } = opened;
    const allViewNames = [...MONITOR_VIEWS, ...config.extra_views.map((spec) => spec.view)];
    const missing = await missingViews(sql, allViewNames);
    // A use of a key is counted from the request log when it is there, else from last_used_at.
    ctx.keyUseLogged = !missing.has('agent_requests');
    const stored = await loadStored(db, source);
    const deadline = performance.now() + (options.budgetMs ?? BUDGET_MS);
    const run = new Runner(options, ctx, counts, stored);

    const readView = async (view: string, work: () => Promise<number>): Promise<void> => {
      if (missing.has(view)) {
        outcomes.set(view, { rows: 0, missing: true, error: null });
        bump('views_missing');
        await run.markView(view, { rows: 0, missing: true, error: null });
        return;
      }
      if (options.signal.aborted) throw new Error('the collection was stopped');
      try {
        const rows = await work();
        outcomes.set(view, { rows, missing: false, error: null });
        bump('views_read');
        bump('rows_read', rows);
      } catch (error) {
        if (options.signal.aborted) throw error;
        const errorClass = classify(error);
        firstError ??= errorClass;
        outcomes.set(view, { rows: 0, missing: false, error: errorClass });
        bump('views_failed');
        await run.markView(view, { rows: 0, missing: false, error: errorClass });
      }
      await options.heartbeat();
    };

    // Logins first, so a session read after them finds its sign-in already stored.
    await readView('auth_audit_entries', () => run.auditLog(sql, deadline));
    await readView('auth_sessions', () => run.sessions(sql));
    const full = new Map<MonitorView, Record<string, unknown>[]>();
    for (const view of ['auth_users', 'organizations', 'subscriptions'] as const) {
      await readView(view, async () => {
        const rows = await readAll(sql, view, 1_000, FULL_READ_MAX, options.signal);
        full.set(view, rows);
        await run.markView(view, { rows: rows.length, missing: false, error: null });
        return rows.length;
      });
    }
    for (const view of STATE_VIEWS) {
      await readView(view, async () => {
        const rows = await readAll(sql, view, 1_000, FULL_READ_MAX, options.signal);
        full.set(view, rows);
        return run.state(view, rows);
      });
    }
    // The identity context, when the accounts were read; release full-view arrays right after.
    if (full.has('auth_users')) await run.identities(full);
    full.clear();
    for (const view of LOG_VIEWS) await readView(view, () => run.log(sql, view, deadline));
    for (const view of COUNTER_VIEWS) {
      await readView(view, async () => {
        const rows = await readAll(sql, view, 1_000, FULL_READ_MAX, options.signal);
        return run.counter(view, rows);
      });
    }
    for (const spec of config.extra_views) {
      if (spec.kind === 'log') {
        await readView(spec.view, () => run.extraLog(sql, spec, deadline));
      } else if (spec.kind === 'counter') {
        await readView(spec.view, async () => {
          const rows = await readAll(sql, spec, 1_000, FULL_READ_MAX, options.signal);
          return run.extraCounter(spec, rows);
        });
      } else if (spec.kind === 'state') {
        await readView(spec.view, async () => {
          const rows = await readAll(sql, spec, 1_000, FULL_READ_MAX, options.signal);
          return run.extraState(spec, rows);
        });
      } else {
        await readView(spec.view, async () => {
          const rows = await readAll(sql, spec, 1_000, FULL_READ_MAX, options.signal);
          await run.markView(spec.view, { rows: rows.length, missing: false, error: null });
          return rows.length;
        });
      }
    }
  } finally {
    await opened.close();
  }
  const failed = counts.views_failed ?? 0;
  await finish(failed > 0 ? 'failed' : 'collected', firstError);
  counts.duration_ms = Math.round(performance.now() - started);
  // The job's result says how the server was checked: require is the unchecked fallback.
  return { ...counts, tls: tlsOf(settings.connection) };
}

async function loadStored(db: Sql, source: string) {
  const views = new Map(
    (
      await db`
        select view, to_char(watermark_at at time zone 'UTC', ${MICROSECOND_FORMAT}) as watermark_at,
               watermark_key, initialised
        from activity_views where source = ${source}`
    )
      .map((row) => viewRowSchema.parse(row))
      .map((row) => [row.view, row])
  );
  const state = new Map<string, Map<string, Stored>>();
  for (const row of (
    await db`select view, key, value, version from activity_state where source = ${source}`
  ).map((raw) => stateRowSchema.parse(raw))) {
    const forView = state.get(row.view) ?? new Map<string, Stored>();
    forView.set(row.key, { value: row.value, version: row.version });
    state.set(row.view, forView);
  }
  return { views, state };
}

type Loaded = Awaited<ReturnType<typeof loadStored>>;

/** The collection's steps, sharing the context, the counts and the stored copies. */
class Runner {
  constructor(
    private readonly options: CollectOptions,
    private readonly ctx: MapContext,
    private readonly counts: Record<string, number>,
    private readonly stored: Loaded
  ) {}

  private count(name: string, by: number): void {
    this.counts[name] = (this.counts[name] ?? 0) + by;
  }

  private storedOf(view: string): Map<string, Stored> {
    const existing = this.stored.state.get(view);
    if (existing !== undefined) return existing;
    const made = new Map<string, Stored>();
    this.stored.state.set(view, made);
    return made;
  }

  /** Runs `work` in one platform transaction under the capability layer's statement bound. */
  private async write<T>(work: (tx: TransactionSql) => Promise<T>): Promise<T> {
    return this.options.db.begin(async (tx) => {
      await tx`set local statement_timeout = '20s'`;
      return work(tx);
    });
  }

  /** Ingests `events` (checked as events.ingest checks them) through its own path. */
  private async ingest(tx: TransactionSql, events: readonly EventInput[]): Promise<void> {
    const parsed = [];
    for (const event of events) {
      const result = eventInputSchema.safeParse(event);
      if (result.success) parsed.push(result.data);
      else this.count('events_invalid', 1);
    }
    for (let at = 0; at < parsed.length; at += 1_000) {
      const result = await ingestEvents(tx, parsed.slice(at, at + 1_000));
      this.count('events_inserted', result.inserted);
      this.count('events_duplicate', result.duplicates);
    }
  }

  private async saveState(tx: TransactionSql, view: string, change: StateChange): Promise<void> {
    const copies = this.storedOf(view);
    const upserts = new Map<string, Stored>();
    for (const [rawKey, stored] of change.upserts) {
      upserts.set(boundedStateKey(rawKey), stored);
    }
    const deletes = [...new Set(change.deletes.map((rawKey) => boundedStateKey(rawKey)))];
    const rows = [...upserts].map(([key, stored]) => ({
      source: this.ctx.source,
      view,
      key,
      value: tx.json(stored.value),
      version: stored.version,
      seen_at: this.ctx.now,
    }));
    for (let at = 0; at < rows.length; at += 1_000) {
      await tx`
        insert into activity_state ${tx(rows.slice(at, at + 1_000), 'source', 'view', 'key', 'value', 'version', 'seen_at')}
        on conflict (source, view, key) do update set
          value = excluded.value, version = excluded.version, seen_at = excluded.seen_at`;
    }
    if (deletes.length > 0) {
      await tx`
        delete from activity_state
        where source = ${this.ctx.source} and view = ${view} and key = any(${deletes}::text[])`;
    }
    for (const [key, stored] of upserts) copies.set(key, stored);
    for (const key of deletes) copies.delete(key);
    this.count('state_changes', upserts.size + deletes.length);
    this.count('rows_invalid', change.invalid.length);
  }

  /** Records a view's read: when, how many rows, its watermark and lag, missing or its error. */
  async markView(
    view: string,
    fields: {
      rows: number;
      missing: boolean;
      error: SourceErrorClass | null;
      watermark?: Watermark | null;
      lagSeconds?: number | null;
      initialised?: boolean;
    },
    tx?: TransactionSql
  ): Promise<void> {
    const db = tx ?? this.options.db;
    const read = !fields.missing && fields.error === null;
    const wm = fields.watermark ?? null;
    await db`
      insert into activity_views (source, view, last_collected_at, rows_read_last, rows_read_total,
                                  watermark_at, watermark_key, lag_seconds, missing, error_class,
                                  initialised)
      values (${this.ctx.source}, ${view}, ${read ? this.ctx.now : null}, ${fields.rows},
              ${fields.rows}, ${wm === null ? null : wm.at}::timestamptz, ${wm?.key ?? null},
              ${fields.lagSeconds ?? null}, ${fields.missing}, ${fields.error},
              ${fields.initialised ?? false})
      on conflict (source, view) do update set
        last_collected_at = coalesce(excluded.last_collected_at, activity_views.last_collected_at),
        rows_read_last = excluded.rows_read_last,
        rows_read_total = activity_views.rows_read_total + excluded.rows_read_total,
        watermark_at = coalesce(excluded.watermark_at, activity_views.watermark_at),
        watermark_key = coalesce(excluded.watermark_key, activity_views.watermark_key),
        lag_seconds = coalesce(excluded.lag_seconds, activity_views.lag_seconds),
        missing = excluded.missing,
        error_class = excluded.error_class,
        initialised = activity_views.initialised or excluded.initialised`;
  }

  /** Reads a log view forward page by page, each page committed with its watermark. */
  private async forward(
    sql: Sql,
    view: MonitorView | ExtraMonitorView,
    deadline: number,
    // Maps a page to its events, reading the source if it must, before the platform transaction.
    page: (rows: Record<string, unknown>[]) => Promise<readonly EventInput[]>
  ): Promise<number> {
    const viewName = typeof view === 'string' ? view : view.view;
    const stored = this.stored.views.get(viewName);
    let watermark: Watermark | null =
      stored?.watermark_at !== null &&
      stored?.watermark_at !== undefined &&
      stored.watermark_key !== null
        ? { at: stored.watermark_at, key: stored.watermark_key }
        : null;
    const size = this.options.pageSize ?? PAGE_SIZE;
    const holdBack = this.options.holdBackMs ?? HOLD_BACK_MS;
    let total = 0;
    for (let n = 0; n < (this.options.pagesPerView ?? PAGES_PER_VIEW); n += 1) {
      if (this.options.signal.aborted) throw new Error('the collection was stopped');
      if (performance.now() > deadline) break;
      const rows = await readLogPage(sql, view, watermark, size, holdBack);
      if (this.options.signal.aborted) throw new Error('the collection was stopped');
      if (rows.length === 0) break;
      const last = rows.at(-1);
      let next: Watermark | null = null;
      if (typeof last?._wm_at === 'string' && typeof last._wm_key === 'string') {
        let tailSameKey = 0;
        for (let idx = rows.length - 1; idx >= 0; idx -= 1) {
          if (rows[idx]?._wm_at === last._wm_at && rows[idx]?._wm_key === last._wm_key) {
            tailSameKey += 1;
          } else {
            break;
          }
        }
        const sameKeyOffset =
          watermark !== null && watermark.at === last._wm_at && watermark.key === last._wm_key
            ? (watermark.sameKeyOffset ?? 0) + tailSameKey
            : tailSameKey;
        next = { at: last._wm_at, key: last._wm_key, sameKeyOffset };
      }
      const events = await page(rows);
      if (this.options.signal.aborted) throw new Error('the collection was stopped');
      await this.write(async (tx) => {
        await this.ingest(tx, events);
        await this.markView(
          viewName,
          { rows: rows.length, missing: false, error: null, watermark: next },
          tx
        );
      });
      total += rows.length;
      watermark = next;
      await this.options.heartbeat();
      if (rows.length < size) break;
    }
    if (this.options.signal.aborted) throw new Error('the collection was stopped');
    // The lag: the newest row in the view against the watermark, rows held back included.
    const newest = await newestTime(sql, view);
    const lag =
      newest === null || watermark === null
        ? 0
        : Math.max(0, Math.round((newest.getTime() - Date.parse(watermark.at)) / 1_000));
    await this.markView(viewName, { rows: 0, missing: false, error: null, lagSeconds: lag });
    await this.options.db`
      update activity_views set rows_read_last = ${total}
      where source = ${this.ctx.source} and view = ${viewName}`;
    return total;
  }

  /** Auth audit entries, each login tied to its session when there is one. */
  async auditLog(sql: Sql, deadline: number): Promise<number> {
    const sessions = this.storedOf('auth_sessions');
    return this.forward(sql, 'auth_audit_entries', deadline, async (rows) => {
      const logins = rows.flatMap((row) =>
        row.action === 'login' && typeof row.actor_id === 'string' && row.created_at instanceof Date
          ? [{ id: String(row.id), user: row.actor_id, at: row.created_at }]
          : []
      );
      const ties = await sessionTiesForLogins(sql, logins, TIE_WINDOW_MS);
      const mapped = auditEvents(
        this.ctx,
        rows,
        ties,
        (session) => sessions.get(session)?.value.emitted === 'session'
      );
      this.count('logins_tied', mapped.tied);
      this.count('rows_invalid', mapped.invalid.length);
      for (const skipped of mapped.skipped) this.count('actions_skipped', skipped.count);
      return mapped.events;
    });
  }

  /** Sessions read in full: a new one is a sign-in, a refreshed one updates its copy. */
  async sessions(sql: Sql): Promise<number> {
    const rows = await readAll(sql, 'auth_sessions', 1_000, FULL_READ_MAX, this.options.signal);
    const copies = this.storedOf('auth_sessions');
    const fresh = rows.flatMap((row) =>
      typeof row.id === 'string' &&
      !copies.has(row.id) &&
      typeof row.user_id === 'string' &&
      row.created_at instanceof Date
        ? [{ id: row.id, user: row.user_id, at: row.created_at }]
        : []
    );
    const ties = await loginTiesForSessions(sql, fresh, TIE_WINDOW_MS);
    const change = sessionChanges(this.ctx, copies, rows, ties);
    this.count('sessions_deferred', change.deferred);
    await this.write(async (tx) => {
      await this.ingest(tx, change.events);
      await this.saveState(tx, 'auth_sessions', change);
      await this.markView('auth_sessions', { rows: rows.length, missing: false, error: null }, tx);
    });
    return rows.length;
  }

  /** A state view read in full; its first read stores and emits nothing. */
  async state(view: StateView, rows: Record<string, unknown>[]): Promise<number> {
    const initialised = this.stored.views.get(view)?.initialised === true;
    const change = stateChanges(this.ctx, view, this.storedOf(view), rows, initialised);
    await this.write(async (tx) => {
      await this.ingest(tx, change.events);
      await this.saveState(tx, view, change);
      await this.markView(
        view,
        { rows: rows.length, missing: false, error: null, initialised: true },
        tx
      );
    });
    return rows.length;
  }

  /** A counter view read in full; its first read is silent. */
  async counter(view: CounterView, rows: Record<string, unknown>[]): Promise<number> {
    const initialised = this.stored.views.get(view)?.initialised === true;
    const change = counterChanges(this.ctx, view, this.storedOf(view), rows, initialised);
    this.count('counter_events_capped', change.capped);
    this.count('counter_windows_old', change.skipped_old);
    await this.write(async (tx) => {
      await this.ingest(tx, change.events);
      await this.saveState(tx, view, change);
      await this.markView(
        view,
        { rows: rows.length, missing: false, error: null, initialised: true },
        tx
      );
    });
    return rows.length;
  }

  /** A staff-action log or the agent request log, read forward. */
  async log(sql: Sql, view: LogView, deadline: number): Promise<number> {
    return this.forward(sql, view, deadline, (rows) => {
      const mapped = logEvents(this.ctx, view, rows);
      this.count('rows_invalid', mapped.invalid.length);
      return Promise.resolve(mapped.events);
    });
  }

  /** A config-driven extra log view, read forward. */
  async extraLog(
    sql: Sql,
    spec: Extract<ExtraMonitorView, { kind: 'log' }>,
    deadline: number
  ): Promise<number> {
    return this.forward(sql, spec, deadline, (rows) => {
      const mapped = extraLogEvents(this.ctx, spec, rows);
      this.count('rows_invalid', mapped.invalid.length);
      return Promise.resolve(mapped.events);
    });
  }

  /** A config-driven extra state view read in full; its first read stores and emits nothing. */
  async extraState(
    spec: Extract<ExtraMonitorView, { kind: 'state' }>,
    rows: Record<string, unknown>[]
  ): Promise<number> {
    const initialised = this.stored.views.get(spec.view)?.initialised === true;
    const change = extraStateChanges(this.ctx, spec, this.storedOf(spec.view), rows, initialised);
    await this.write(async (tx) => {
      await this.ingest(tx, change.events);
      await this.saveState(tx, spec.view, change);
      await this.markView(
        spec.view,
        { rows: rows.length, missing: false, error: null, initialised: true },
        tx
      );
    });
    return rows.length;
  }

  /** A config-driven extra counter view read in full; its first read is silent. */
  async extraCounter(
    spec: Extract<ExtraMonitorView, { kind: 'counter' }>,
    rows: Record<string, unknown>[]
  ): Promise<number> {
    const initialised = this.stored.views.get(spec.view)?.initialised === true;
    const change = extraCounterChanges(this.ctx, spec, this.storedOf(spec.view), rows, initialised);
    this.count('counter_events_capped', change.capped);
    this.count('counter_windows_old', change.skipped_old);
    await this.write(async (tx) => {
      await this.ingest(tx, change.events);
      await this.saveState(tx, spec.view, change);
      await this.markView(
        spec.view,
        { rows: rows.length, missing: false, error: null, initialised: true },
        tx
      );
    });
    return rows.length;
  }

  /** The identity context: identities whose computed context changed since it was last stored. */
  async identities(full: ReadonlyMap<MonitorView, Record<string, unknown>[]>): Promise<void> {
    if (this.options.signal.aborted) throw new Error('the collection was stopped');
    const of = (view: MonitorView) => full.get(view) ?? [];
    const identities = identitiesFrom({
      users: of('auth_users'),
      organizations: of('organizations'),
      subscriptions: of('subscriptions'),
      admins: of('admin_users'),
      organizationMembers: of('organization_members'),
      projectMembers: of('project_members'),
    });
    const copies = this.storedOf(IDENTITIES);
    const changed: IdentityEntry[] = [];
    const upserts = new Map<string, Stored>();
    for (const identity of identities) {
      const key = boundedStateKey(`${identity.kind}:${identity.external_id}`);
      const value = { identity: JSON.stringify(identity) };
      const known = copies.get(key);
      if (known?.value.identity === value.identity) continue;
      const entry = parseIdentityInput(identity);
      if (entry === undefined) {
        this.count('rows_invalid', 1);
        continue;
      }
      changed.push(entry);
      upserts.set(key, { value, version: (known?.version ?? 0) + 1 });
    }
    for (let at = 0; at < changed.length; at += 500) {
      if (this.options.signal.aborted) throw new Error('the collection was stopped');
      const batch = changed.slice(at, at + 500);
      const keys = new Set(
        batch.map((entry) => boundedStateKey(`${entry.kind}:${entry.external_id}`))
      );
      await this.write(async (tx) => {
        await upsertIdentities(tx, batch, this.ctx.now);
        await this.saveState(tx, IDENTITIES, {
          events: [],
          upserts: new Map([...upserts].filter(([key]) => keys.has(key))),
          deletes: [],
          invalid: [],
        });
      });
      this.count('identities_upserted', batch.length);
    }
  }
}
