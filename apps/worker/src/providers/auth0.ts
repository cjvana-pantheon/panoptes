// Read-only Auth0 Management API collector (https://<tenant>.auth0.com/api/v2/*).
// Reads tenant logs (/api/v2/logs), Guardian MFA factors, and connection security settings.
import { setTimeout } from 'node:timers/promises';
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const AUTH0_PAGE_SIZE = 100;
const AUTH0_MAX_LOG_PAGES = 10;
const AUTH0_TIMEOUT_MS = 20_000;
// Between the starts of two log pages. 20 pages then need at least 9.5 of the 20 seconds.
const AUTH0_PAGE_INTERVAL_MS = 500;
const MAX_USER_AGENT_CHARS = 1_000;

const auth0LogsSchema = z
  .array(
    z.object({
      log_id: z.string().min(1).max(160),
      date: z.iso.datetime({ offset: true }),
      type: z.string().min(1).max(32),
      user_id: z.string().optional(),
      // Optional context. A value of another type is dropped instead of failing the whole read.
      user_name: z.string().optional().catch(undefined),
      ip: z.string().optional(),
      user_agent: z.string().optional().catch(undefined),
      client_id: z.string().optional(),
    })
  )
  .max(AUTH0_PAGE_SIZE);

function sanitizeUserAgent(raw: string | undefined): string | undefined {
  if (raw === undefined) return undefined;
  const clean = raw.replaceAll('\0', '').toWellFormed().trim();
  if (clean === '') return undefined;
  if (clean.length <= MAX_USER_AGENT_CHARS) return clean;
  let bounded = clean.slice(0, MAX_USER_AGENT_CHARS);
  const last = bounded.charCodeAt(bounded.length - 1);
  if (last >= 0xd800 && last <= 0xdbff) bounded = bounded.slice(0, -1);
  const trimmed = bounded.trim();
  return trimmed === '' ? undefined : trimmed;
}

const auth0FactorsSchema = z
  .array(
    z.object({
      name: z.string().min(1).max(64),
      enabled: z.boolean(),
    })
  )
  .max(50);

const auth0ConnectionsSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      name: z.string().min(1).max(160),
      strategy: z.string().min(1).max(64),
      options: z
        .object({
          brute_force_protection: z.boolean().optional(),
          disable_signup: z.boolean().optional(),
        })
        .optional(),
    })
  )
  .max(50);

const ACCOUNT_TARGETED_ACTIONS = new Set<EventAction>([
  'password_reset_requested',
  'sign_in',
  'sign_in_failed',
  'account_created',
  'password_changed',
  'session_revoked',
  'idp_mfa_bypassed',
  'mfa_changed',
]);

function classifyAuth0LogType(type: string): {
  action: EventAction;
  outcome: 'success' | 'failure' | 'denied';
} {
  switch (type) {
    case 's':
    case 'seacft':
    case 'sapi':
      return { action: 'sign_in', outcome: 'success' };
    case 'f':
    case 'fp':
    case 'fu':
    case 'fcoa':
    case 'fcoap':
      return { action: 'sign_in_failed', outcome: 'failure' };
    case 'pwd_leak':
    case 'limit_wc':
    case 'limit_mu':
      return { action: 'sign_in_failed', outcome: 'denied' };
    case 'limit_sul':
      return { action: 'rate_limit_counted', outcome: 'denied' };
    case 'ss':
      return { action: 'account_created', outcome: 'success' };
    case 'fs':
      return { action: 'account_created', outcome: 'failure' };
    case 'scp':
      return { action: 'password_changed', outcome: 'success' };
    case 'fcp':
      return { action: 'password_changed', outcome: 'failure' };
    case 'scpr':
      return { action: 'password_reset_requested', outcome: 'success' };
    case 'fcpr':
      return { action: 'password_reset_requested', outcome: 'failure' };
    case 'srrt':
      return { action: 'session_revoked', outcome: 'success' };
    case 'frrt':
      return { action: 'session_revoked', outcome: 'failure' };
    case 'gd_unenroll':
    case 'gd_recovery_failed':
      return { action: 'idp_mfa_bypassed', outcome: 'failure' };
    case 'gd_enrollment_complete':
      return { action: 'mfa_changed', outcome: 'success' };
    case 'sdu':
      return { action: 'delete', outcome: 'success' };
    case 'fapi':
      return { action: 'admin_action', outcome: 'failure' };
    default:
      return { action: 'provider_change', outcome: type.startsWith('f') ? 'failure' : 'success' };
  }
}

interface PageClock {
  now(): number;
  sleep(ms: number): Promise<unknown>;
}
const systemClock: PageClock = { now: () => performance.now(), sleep: (ms) => setTimeout(ms) };

export async function collectAuth0(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal,
  clock: PageClock = systemClock
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? `https://${feed.resource}`;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = { Authorization: 'Bearer ' + feed.credential };
  // Allow one overlap-free retry when a dense burst fills all 10 pages inside the replay window.
  const maxRequests = cursor !== null ? AUTH0_MAX_LOG_PAGES * 2 + 2 : AUTH0_MAX_LOG_PAGES + 2;
  const client = createProviderHttpClient({
    allowedOrigins: [origin],
    now,
    fetcher,
    maxRequests,
    timeoutMs: AUTH0_TIMEOUT_MS,
    ...(signal ? { signal } : {}),
  });

  let nextPageAt = clock.now();
  const waitForPage = async () => {
    const wait = nextPageAt - clock.now();
    if (wait > 0) await clock.sleep(wait);
    nextPageAt = clock.now() + AUTH0_PAGE_INTERVAL_MS;
  };

  type Auth0LogRow = z.infer<typeof auth0LogsSchema>[number];
  const readWindow = async (
    from: Date
  ): Promise<{ rows: Auth0LogRow[]; through: Date; complete: boolean; stopped?: ReadError }> => {
    const query = `date:[${from.toISOString()} TO ${range.until.toISOString()}]`;
    const rows: Auth0LogRow[] = [];
    const seenLogIds = new Set<string>();
    let complete = true;
    let stopped: ReadError | undefined;
    for (let page = 0; page < AUTH0_MAX_LOG_PAGES; page += 1) {
      const params = new URLSearchParams({
        q: query,
        per_page: String(AUTH0_PAGE_SIZE),
        sort: 'date:1',
        ...(page > 0 ? { page: String(page) } : {}),
      });
      await waitForPage();
      let logs: Auth0LogRow[];
      try {
        logs = await client.requestJson(
          `${origin}/api/v2/logs?${params.toString()}`,
          { method: 'GET', headers },
          auth0LogsSchema
        );
      } catch (error) {
        // Every earlier page was full, so keep those rows and resume after them on the next poll.
        if (
          page === 0 ||
          !(error instanceof ReadError) ||
          (error.kind !== 'rate_limited' && error.kind !== 'unreachable')
        )
          throw error;
        stopped = error;
        complete = false;
        break;
      }
      for (const row of logs) {
        if (seenLogIds.has(row.log_id)) continue;
        seenLogIds.add(row.log_id);
        rows.push(row);
      }
      if (logs.length < AUTH0_PAGE_SIZE) break;
      if (page === AUTH0_MAX_LOG_PAGES - 1) complete = false;
    }
    if (complete) return { rows, through: range.until, complete: true };
    let firstMs = Number.POSITIVE_INFINITY;
    let lastMs = Number.NEGATIVE_INFINITY;
    for (const row of rows) {
      const ts = Date.parse(row.date);
      if (ts < firstMs) firstMs = ts;
      if (ts > lastMs) lastMs = ts;
    }
    // Advance only to lastMs - 1 ms so an incomplete slice of the boundary millisecond is re-read next pass.
    if (!Number.isFinite(firstMs) || lastMs <= firstMs) {
      return { rows: [], through: from, complete: false, ...(stopped ? { stopped } : {}) };
    }
    const safeThroughMs = lastMs - 1;
    const boundedRows = rows.filter((row) => Date.parse(row.date) <= safeThroughMs);
    return {
      rows: boundedRows,
      through: new Date(safeThroughMs),
      complete: false,
      ...(stopped ? { stopped } : {}),
    };
  };

  let batch = await readWindow(range.from);
  if (
    !batch.complete &&
    !batch.stopped &&
    cursor !== null &&
    batch.through.getTime() <= cursor.getTime()
  ) {
    batch = await readWindow(cursor);
  }
  if (
    !batch.complete &&
    (batch.rows.length === 0 || (cursor !== null && batch.through.getTime() <= cursor.getTime()))
  ) {
    throw batch.stopped ?? new ReadError('window_full');
  }

  const events: EventInput[] = [];
  for (const row of batch.rows) {
    const classified = classifyAuth0LogType(row.type);
    const userAgent = sanitizeUserAgent(row.user_agent);
    const userName = row.user_name?.trim().toLowerCase() ?? '';
    const userKey = row.user_id?.trim() || userName;
    const target =
      ACCOUNT_TARGETED_ACTIONS.has(classified.action) && userKey
        ? { kind: 'user', id: digest(`${feed.source}:${userKey}`) }
        : row.client_id
          ? { kind: 'api_key', id: digest(`${feed.source}:${row.client_id}`) }
          : userKey
            ? { kind: 'user', id: digest(`${feed.source}:${userKey}`) }
            : undefined;
    events.push({
      source: feed.source,
      event_id: digest(`auth0:log:${row.log_id}`),
      at: row.date,
      action: classified.action,
      outcome: classified.outcome,
      actor: row.user_id
        ? { kind: 'user', id: digest(`${feed.source}:${row.user_id}`) }
        : { kind: 'anonymous' },
      ...(target ? { target } : {}),
      ...(row.ip && isAddress(row.ip) ? { ip: row.ip } : {}),
      ...(userAgent !== undefined ? { user_agent: userAgent } : {}),
      detail: {
        log_type: row.type,
        ...(row.client_id
          ? { client_id: digest(`${feed.source}:${row.client_id}`).slice(0, 16) }
          : {}),
      },
    });
  }

  // Skip daily posture probes during partial burst catch-up to preserve request budget.
  if (!batch.complete) {
    return { events, through: batch.through };
  }

  // 2. Guardian MFA factors check
  try {
    const factors = await client.requestJson(
      `${origin}/api/v2/guardian/factors`,
      { method: 'GET', headers },
      auth0FactorsSchema
    );
    const enabledCount = factors.filter((f) => f.enabled).length;
    if (factors.length > 0 && enabledCount === 0) {
      events.push({
        source: feed.source,
        event_id: digest(
          `auth0:mfa-disabled:${feed.resource}:${range.until.toISOString().slice(0, 10)}`
        ),
        at: range.until.toISOString(),
        action: 'idp_mfa_bypassed',
        outcome: 'failure',
        actor: { kind: 'system' },
        target: { kind: 'iam_principal', id: digest(feed.resource) },
        detail: { check: 'auth0_guardian_mfa_enabled', enabled_factors: 0 },
      });
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  // 3. Connection settings (detect disabled brute-force protection on db connections)
  try {
    const connections = await client.requestJson(
      `${origin}/api/v2/connections?per_page=25`,
      { method: 'GET', headers },
      auth0ConnectionsSchema
    );
    for (const conn of connections) {
      if (conn.strategy === 'auth0' && conn.options?.brute_force_protection === false) {
        events.push({
          source: feed.source,
          event_id: digest(`auth0:conn-bfp:${conn.id}:${range.until.toISOString().slice(0, 10)}`),
          at: range.until.toISOString(),
          action: 'iam_policy_changed',
          outcome: 'failure',
          actor: { kind: 'system' },
          target: { kind: 'connection', id: digest(conn.id) },
          detail: { strategy: conn.strategy, brute_force_protection: false },
        });
      }
    }
  } catch (error) {
    if (error instanceof ReadError && error.kind === 'rate_limited') throw error;
  }

  return { events, through: range.until };
}

export async function checkAuth0Health(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const origin = feed.origin ?? `https://${feed.resource}`;
    const client = createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${origin}/api/v2/logs?per_page=1`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + feed.credential } },
      auth0LogsSchema
    );
    return { ok: true, provider: 'auth0' };
  } catch (error) {
    return {
      ok: false,
      provider: 'auth0',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
