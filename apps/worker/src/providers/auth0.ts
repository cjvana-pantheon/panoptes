// Read-only Auth0 Management API collector (https://<tenant>.auth0.com/api/v2/*).
// Reads tenant logs (/api/v2/logs), Guardian MFA factors, and connection security settings.
import { setTimeout } from 'node:timers/promises';
import { isAddress } from '@panoptes/capabilities';
import type { EventAction, EventInput, ProviderError } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const AUTH0_PAGE_SIZE = 100;
const AUTH0_MAX_LOG_PAGES = 10;
const AUTH0_TIMEOUT_MS = 20_000;
// Between the starts of two requests. All 22 then need at least 10.5 of the 20 seconds.
const AUTH0_REQUEST_INTERVAL_MS = 500;
// How old the checkpoint may get while it waits for a replay that was cut short.
const AUTH0_REPLAY_HOLD_MS = 30 * 60_000;
// The logs can use up what a slow or limited tenant allows, so the settings come first in one of 13
// five-minute slots. Polls 5, 15 or 60 minutes apart all reach that slot within a day.
const AUTH0_SETTINGS_SLOT_MS = 5 * 60_000;
const AUTH0_SETTINGS_SLOTS = 13;
// They then get part of the 20 seconds, so that the logs are still read when they do not answer.
const AUTH0_SETTINGS_TIMEOUT_MS = 8_000;
// Answers that end a read early without making the pages before them wrong.
const TEMPORARY: ReadonlySet<ProviderError> = new Set([
  'rate_limited',
  'unreachable',
  'http_error',
]);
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

type Auth0LogRow = z.infer<typeof auth0LogsSchema>[number];
interface LogRead {
  readonly rows: Auth0LogRow[];
  readonly complete: boolean;
  readonly stopped?: ReadError;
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
  const connect = (maxRequests: number, timeoutMs: number) =>
    createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher,
      maxRequests,
      timeoutMs,
      ...(signal ? { signal } : {}),
    });
  // New entries, the replay and two settings checks.
  const client = connect(AUTH0_MAX_LOG_PAGES * 2 + 2, AUTH0_TIMEOUT_MS);

  let nextRequestAt = clock.now();
  const request = async <S extends z.ZodType>(path: string, schema: S, via = client) => {
    const wait = nextRequestAt - clock.now();
    if (wait > 0) await clock.sleep(wait);
    nextRequestAt = clock.now() + AUTH0_REQUEST_INTERVAL_MS;
    return via.requestJson(`${origin}/api/v2/${path}`, { method: 'GET', headers }, schema);
  };

  const seenLogIds = new Set<string>();
  // Every page before the last one is full. `stopped` says why the tenant's answer ended early.
  const readLogs = async (from: Date, to: Date, sort: 'date:1' | 'date:-1'): Promise<LogRead> => {
    const rows: Auth0LogRow[] = [];
    for (let page = 0; page < AUTH0_MAX_LOG_PAGES; page += 1) {
      const params = new URLSearchParams({
        q: `date:[${from.toISOString()} TO ${to.toISOString()}]`,
        per_page: String(AUTH0_PAGE_SIZE),
        sort,
        ...(page > 0 ? { page: String(page) } : {}),
      });
      let logs: Auth0LogRow[];
      try {
        logs = await request(`logs?${params.toString()}`, auth0LogsSchema);
      } catch (error) {
        if (!(error instanceof ReadError) || !TEMPORARY.has(error.kind)) throw error;
        return { rows, complete: false, stopped: error };
      }
      for (const row of logs) {
        if (seenLogIds.has(row.log_id)) continue;
        seenLogIds.add(row.log_id);
        rows.push(row);
      }
      if (logs.length < AUTH0_PAGE_SIZE) return { rows, complete: true };
    }
    return { rows, complete: false };
  };

  const settings: EventInput[] = [];
  // Ends a poll that read no log entries. Settings that were read before a refusal are kept.
  const withoutLogs = (error: ReadError): ProviderCollectionResult => {
    if (cursor === null || settings.length === 0 || error.kind !== 'rate_limited') throw error;
    return { events: settings, through: cursor, retryAfterMs: error.retryMs };
  };
  // Not once the checkpoint is older than all the slots together, or a tenant that allows very
  // little and is always polled in this slot would never get its logs read.
  const settingsFirst =
    cursor !== null &&
    now.getTime() - cursor.getTime() < AUTH0_SETTINGS_SLOT_MS * AUTH0_SETTINGS_SLOTS &&
    Math.floor(now.getTime() / AUTH0_SETTINGS_SLOT_MS) % AUTH0_SETTINGS_SLOTS === 0;
  if (settingsFirst) {
    const refused = await checkSettings(connect(2, AUTH0_SETTINGS_TIMEOUT_MS));
    if (refused) return withoutLogs(refused);
  }

  // New entries before the replay. A slow or limited tenant would otherwise only get the replay.
  const fresh = await readLogs(cursor ?? range.from, range.until, 'date:1');
  let { rows, stopped } = fresh;
  let through = range.until;
  if (!fresh.complete) {
    const times = rows.map((row) => Date.parse(row.date));
    const firstMs = Math.min(...times);
    // Stop 1 ms before the last entry, so the next poll reads all of that millisecond.
    const throughMs = Math.min(Math.max(...times) - 1, range.until.getTime());
    if (times.length === 0 || throughMs < firstMs || throughMs <= (cursor?.getTime() ?? 0))
      return withoutLogs(stopped ?? new ReadError('window_full'));
    rows = rows.filter((row) => Date.parse(row.date) <= throughMs);
    through = new Date(throughMs);
  }

  // Leave a tenant alone once it refuses a request, and keep what was read before that.
  if (!stopped && cursor !== null) {
    // Entries that arrived late: read the ten minutes before the checkpoint again, newest first.
    const replay = await readLogs(range.from, cursor, 'date:-1');
    rows = [...rows, ...replay.rows];
    stopped = replay.stopped;
    // The next poll replays the ten minutes before its own checkpoint, so keep this one when they
    // were not read. Do not when there are more new entries than a poll can hold, or for long.
    if (stopped && fresh.complete && now.getTime() - cursor.getTime() < AUTH0_REPLAY_HOLD_MS)
      through = cursor;
  }
  if (!stopped && !settingsFirst) stopped = await checkSettings();
  return {
    events: [...rows.map(toEvent), ...settings],
    through,
    ...(stopped && stopped.retryMs > 0 ? { retryAfterMs: stopped.retryMs } : {}),
  };

  /** Adds what the tenant settings show to `settings`. Returns the 429 that cut it short. */
  async function checkSettings(via = client): Promise<ReadError | undefined> {
    // Guardian MFA factors
    try {
      const factors = await request('guardian/factors', auth0FactorsSchema, via);
      const enabledCount = factors.filter((f) => f.enabled).length;
      if (factors.length > 0 && enabledCount === 0) {
        settings.push({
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
      if (error instanceof ReadError && error.kind === 'rate_limited') return error;
    }

    // Database connections without brute-force protection
    try {
      const connections = await request('connections?per_page=25', auth0ConnectionsSchema, via);
      for (const conn of connections) {
        if (conn.strategy === 'auth0' && conn.options?.brute_force_protection === false) {
          settings.push({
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
      if (error instanceof ReadError && error.kind === 'rate_limited') return error;
    }
    return undefined;
  }

  function toEvent(row: Auth0LogRow): EventInput {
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
    return {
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
    };
  }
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
