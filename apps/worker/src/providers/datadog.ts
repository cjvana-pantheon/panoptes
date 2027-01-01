// Read-only Datadog collector (https://api.<site>/api/v2/*).
// Reads Cloud SIEM Security Monitoring Signals (/api/v2/security_monitoring/signals/search)
// and Audit Logs (/api/v2/audit/events/search) using DD-API-KEY + DD-APPLICATION-KEY headers.
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { logGap } from './log-gap.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const PAGE_SIZE = 250;
// For each of the two lists. Together they fill the 12 requests a poll gets.
const MAX_NEW_PAGES = 4;
const MAX_REPLAY_PAGES = 2;
// Asking again with a smaller page, down to one row, when an answer is too large.
const SMALLER_PAGES = 4;
const MAX_REQUESTS = 2 * (MAX_NEW_PAGES + MAX_REPLAY_PAGES) + 4 * SMALLER_PAGES;
// Both lists share this. A site that needs a few seconds per search must still reach the second one.
const TIMEOUT_MS = 20_000;
// How old the checkpoint may get while it waits for the audit list or for rows that arrived late,
// and how much of the audit list the worker gives up at a time after that.
const HOLD_MS = 30 * 60_000;

const pageMeta = z.object({ page: z.object({ after: z.string().max(4096).nullish() }).nullish() });

const datadogSignalsSchema = z.object({
  meta: pageMeta.nullish(),
  data: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        attributes: z.object({
          timestamp: z.iso.datetime({ offset: true }),
          severity: z.string().optional(),
          status: z.string().optional(),
          workflow: z
            .object({ rule: z.object({ id: z.string().optional() }).optional() })
            .optional(),
        }),
      })
    )
    .max(PAGE_SIZE)
    .optional(),
});

const datadogAuditSchema = z.object({
  meta: pageMeta.nullish(),
  data: z
    .array(
      z.object({
        id: z.string().min(1).max(200),
        attributes: z.object({
          timestamp: z.iso.datetime({ offset: true }),
          attributes: z
            .object({
              evt: z
                .object({ name: z.string().optional(), outcome: z.string().optional() })
                .optional(),
              usr: z.object({ id: z.string().optional() }).optional(),
              asset: z
                .object({ type: z.string().optional(), id: z.string().optional() })
                .optional(),
            })
            .optional(),
        }),
      })
    )
    .max(PAGE_SIZE)
    .optional(),
});

function datadogHeaders(feed: RemoteFeed): Record<string, string> {
  const appKey = feed.options?.appKey;
  if (!appKey) throw new ReadError('invalid_setting');
  return {
    'DD-API-KEY': feed.credential,
    'DD-APPLICATION-KEY': appKey,
    'content-type': 'application/json',
  };
}

const AUDIT_LOG = 'audit/events/search';

type SignalRow = NonNullable<z.infer<typeof datadogSignalsSchema>['data']>[number];
type AuditRow = NonNullable<z.infer<typeof datadogAuditSchema>['data']>[number];

function classifyDatadogAudit(name: string): EventAction {
  const lower = name.toLowerCase();
  if (lower.includes('api_key') || lower.includes('application_key') || lower.includes('token')) {
    return 'key_created';
  }
  if (lower.includes('role') || lower.includes('permission')) return 'role_change';
  return 'provider_change';
}

/** An answer that ends a read early without making the pages before it wrong. */
function isTemporary(error: unknown): error is ReadError {
  return (
    error instanceof ReadError &&
    (error.kind === 'rate_limited' || error.kind === 'unreachable' || (error.status ?? 0) >= 500)
  );
}

const isMalformed = (error: unknown): error is ReadError =>
  error instanceof ReadError && error.kind === 'malformed';

interface Row {
  readonly attributes: { readonly timestamp: string };
}
type PageSchema<T> = z.ZodType<{
  data?: T[] | undefined;
  meta?: z.infer<typeof pageMeta> | null | undefined;
}>;
interface ListRead<T> {
  readonly rows: T[];
  /** How far this list was read. */
  readonly through: Date;
  readonly stopped?: ReadError;
  /** Set when the read had to move past rows that it could not read. */
  readonly gaps: EventInput[];
}

export async function collectDatadog(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? `https://api.${feed.resource}`;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = datadogHeaders(feed);
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    maxRequests: MAX_REQUESTS,
    timeoutMs: TIMEOUT_MS,
    ...(signal ? { signal } : {}),
  });

  const readPages = async <T extends Row>(
    path: string,
    query: string | undefined,
    schema: PageSchema<T>,
    [from, to]: readonly [Date, Date],
    sort: 'timestamp' | '-timestamp',
    maxPages: number
  ) => {
    const rows: T[] = [];
    let after: string | null | undefined;
    let limit = PAGE_SIZE;
    for (let page = 0; page < maxPages;) {
      const body = JSON.stringify({
        filter: {
          from: from.toISOString(),
          to: to.toISOString(),
          ...(query ? { query } : {}),
        },
        sort,
        page: { limit, ...(after ? { cursor: after } : {}) },
      });
      try {
        const res = await client.requestJson(
          `${origin}/api/v2/${path}`,
          { method: 'POST', headers, body },
          schema
        );
        rows.push(...(res.data ?? []));
        after = res.meta?.page?.after;
      } catch (error) {
        if (error instanceof ReadError && error.kind === 'too_large' && limit > 1) {
          limit = Math.ceil(limit / 4);
          continue;
        }
        // A row that never passes the schema must not stop the signals, so the audit list keeps the
        // pages before it.
        if (!isTemporary(error) && !(path === AUDIT_LOG && isMalformed(error))) throw error;
        return { rows, complete: false, stopped: error };
      }
      page += 1;
      if (!after) return { rows, complete: true };
    }
    return { rows, complete: false };
  };

  /** New rows first, then the ten minutes before the checkpoint for rows that arrived late. */
  const readList = async <T extends Row>(
    path: string,
    query: string | undefined,
    schema: PageSchema<T>
  ): Promise<ListRead<T>> => {
    const start = cursor ?? range.from;
    const fresh = await readPages<T>(
      path,
      query,
      schema,
      [start, range.until],
      'timestamp',
      MAX_NEW_PAGES
    );
    let through = range.until;
    const gaps: EventInput[] = [];
    if (!fresh.complete) {
      const times = fresh.rows.map((row) => Date.parse(row.attributes.timestamp));
      const [firstMs, lastMs] = [Math.min(...times), Math.max(...times)];
      // Stop 1 ms before the last row, so the next poll reads all of that millisecond.
      through = new Date(Math.min(lastMs - 1, range.until.getTime()));
      if (!(through >= new Date(firstMs) && through > start)) {
        if (fresh.stopped || times.length === 0)
          throw fresh.stopped ?? new ReadError('window_full');
        // That millisecond alone is more than the pages hold. Keep what was read, go on after it.
        gaps.push(logGap(feed, path, lastMs, lastMs));
        through = new Date(lastMs + 1);
      }
    }
    if (fresh.stopped || cursor === null)
      return {
        rows: fresh.rows,
        through,
        gaps,
        ...(fresh.stopped ? { stopped: fresh.stopped } : {}),
      };
    const replay = await readPages<T>(
      path,
      query,
      schema,
      [range.from, cursor],
      '-timestamp',
      MAX_REPLAY_PAGES
    );
    if (replay.stopped) {
      // Keep the checkpoint, so the next poll reads the late rows, but not for long. Go on when more
      // new rows are waiting, or a busy feed would fall behind, and when asking again cannot help.
      if (
        fresh.complete &&
        isTemporary(replay.stopped) &&
        now.getTime() - cursor.getTime() < HOLD_MS
      )
        through = cursor;
      else gaps.push(logGap(feed, path, range.from.getTime(), cursor.getTime()));
    }
    return {
      rows: [...fresh.rows, ...replay.rows],
      through,
      gaps,
      ...(replay.stopped ? { stopped: replay.stopped } : {}),
    };
  };

  const events: EventInput[] = [];

  // 1. Security Monitoring Signals
  const signals = await readList<SignalRow>(
    'security_monitoring/signals/search',
    'status:(high OR critical OR medium)',
    datadogSignalsSchema
  );
  for (const row of signals.rows) {
    const severity = (row.attributes.severity ?? row.attributes.status ?? 'medium')
      .toLowerCase()
      .slice(0, 20);
    const ruleId = row.attributes.workflow?.rule?.id;
    events.push({
      source: feed.source,
      event_id: digest(`datadog:signal:${row.id}`),
      at: row.attributes.timestamp,
      action: 'risk_score_crossed',
      outcome: 'failure',
      actor: { kind: 'system' },
      target: {
        kind: 'security_signal',
        id: digest(ruleId ?? row.id),
      },
      detail: { severity, signal_source: 'datadog_siem' },
    });
  }

  const gaps = [...signals.gaps];
  let { through } = signals;
  // Wait as long as the list that asks for the longest time.
  let retryMs = signals.stopped?.retryMs ?? 0;
  let logUnread = false;

  // 2. Audit Logs
  try {
    const audits = await readList<AuditRow>(AUDIT_LOG, undefined, datadogAuditSchema);
    // Both lists share the checkpoint, so it stops where the shorter read did.
    if (audits.through < through) through = audits.through;
    retryMs = Math.max(retryMs, audits.stopped?.retryMs ?? 0);
    gaps.push(...audits.gaps);
    for (const row of audits.rows) {
      const inner = row.attributes.attributes;
      const evtName = inner?.evt?.name ?? 'audit';
      const outcome = inner?.evt?.outcome?.toLowerCase() === 'failure' ? 'failure' : 'success';
      const userId = inner?.usr?.id;
      const assetId = inner?.asset?.id;
      events.push({
        source: feed.source,
        event_id: digest(`datadog:audit:${row.id}`),
        at: row.attributes.timestamp,
        action: classifyDatadogAudit(evtName),
        outcome,
        actor: userId
          ? { kind: 'user', id: digest(`${feed.source}:${userId}`) }
          : { kind: 'system' },
        target: {
          kind: (inner?.asset?.type ?? 'datadog_asset').toLowerCase().slice(0, 48),
          ...(assetId ? { id: digest(assetId) } : {}),
        },
        detail: { event_name: evtName.slice(0, 80) },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && ['window_full', 'too_large'].includes(error.kind))
      throw error;
    // An account without access to audit logs still gets its signals.
    if (isTemporary(error)) {
      if (cursor === null) throw error;
      logUnread = true;
      if (error.kind === 'rate_limited' || now.getTime() - cursor.getTime() < HOLD_MS) {
        // Read the same time range again once the list answers. Signals are not stored twice.
        through = cursor;
      } else {
        // Signals cannot wait for good. Go on in short steps, because this may be a single error
        // while the feed catches up, and record what was not read.
        through = new Date(Math.min(through.getTime(), cursor.getTime() + HOLD_MS));
        gaps.push(logGap(feed, AUDIT_LOG, cursor.getTime(), through.getTime()));
      }
      retryMs = Math.max(retryMs, error.retryMs);
    } else if (isMalformed(error)) {
      logUnread = true;
      const from = cursor ?? range.from;
      gaps.push(logGap(feed, AUDIT_LOG, from.getTime(), through.getTime()));
    }
  }

  events.push(...gaps);
  return {
    events,
    through,
    ...(retryMs > 0 ? { retryAfterMs: retryMs } : {}),
    ...(logUnread ? { logUnread } : {}),
  };
}

export async function checkDatadogHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? `https://api.${feed.resource}`;
    const headers = datadogHeaders(feed);
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/v1/validate`,
      { method: 'GET', headers },
      z.object({ valid: z.literal(true) })
    );
    return { ok: true, provider: 'datadog' };
  } catch (error) {
    return {
      ok: false,
      provider: 'datadog',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
