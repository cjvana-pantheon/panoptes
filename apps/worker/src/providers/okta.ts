// Read-only Okta collector (https://<tenant>.okta.com/api/v1/*).
// Reads System Log events (/api/v1/logs), admin role assignments, and MFA policy checks.
import { isAddress } from '@panoptes/capabilities';
import type { EventInput, ProviderError } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { logGap } from './log-gap.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const PAGE_SIZE = 200;
// 3,000 entries at most. A poll is stored in one statement, which holds about 3,400 rows.
const MAX_NEW_PAGES = 10;
const MAX_REPLAY_PAGES = 5;
// Asking again with a smaller page, down to one entry, when an answer is too large.
const SMALLER_PAGES = 4;
const LOG_TIMEOUT_MS = 20_000;
// How old the checkpoint may get while it waits for a replay that was cut short.
const REPLAY_HOLD_MS = 30 * 60_000;
// Answers that end a read early without making the pages before them wrong.
const TEMPORARY: ReadonlySet<ProviderError> = new Set([
  'rate_limited',
  'unreachable',
  'http_error',
]);

const oktaLogSchema = z
  .array(
    z.object({
      uuid: z.string().min(1).max(128),
      published: z.iso.datetime({ offset: true }),
      eventType: z.string().min(1).max(160),
      outcome: z
        .object({ result: z.string().optional(), reason: z.string().optional() })
        .optional(),
      actor: z.object({ id: z.string().optional(), type: z.string().optional() }).optional(),
      client: z.object({ ipAddress: z.string().optional() }).optional(),
      target: z
        .array(z.object({ id: z.string().optional(), type: z.string().optional() }))
        .optional(),
    })
  )
  .max(PAGE_SIZE);
type OktaLogRow = z.infer<typeof oktaLogSchema>[number];
interface LogRead {
  readonly rows: OktaLogRow[];
  readonly complete: boolean;
  readonly stopped?: ReadError;
}

const oktaPoliciesSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      name: z.string().optional(),
      status: z.string().optional(),
      type: z.string().optional(),
    })
  )
  .max(50);

const oktaUsersSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      status: z.string().optional(),
    })
  )
  .max(50);

const oktaRolesSchema = z
  .array(
    z.object({
      id: z.string().min(1).max(128),
      type: z.string().min(1).max(128),
      status: z.string().optional(),
    })
  )
  .max(50);

function oktaAuthHeader(credential: string): string {
  return credential.startsWith('Bearer ') ? credential : `SSWS ${credential}`;
}

type Filed = Pick<EventInput, 'action' | 'outcome'>;

// Types: https://developer.okta.com/docs/reference/api/event-types/
const POLICY = /(^|[._])policy([._]|$)/;
const POLICY_CHANGE =
  /[._](activate|add|create|deactivate|delete|invalidate|overwrite|remove|rotate|update)([._]|$)/;
const DENIED_ACCESS = /^(application\.policy\.sign_on\.deny_access|policy\.auth_reevaluate\.fail)$/;
const VERIFICATION =
  /^(user\.authentication\.|user\.mfa\.okta_verify|system\.\w+\.(send_factor_verify_|send_mfa_challenge_|challenge_factor_))/;
// OAuth steps that Okta writes for each app a user opens and each token an app fetches.
const TOKEN_USE =
  /^app\.oauth2\.(as\.)?(authorize|interact|evaluate\.claim|token\.(grant|oauth_sts))(\.|$)/;
const SECRET_RELEASED = /^app\.oauth2\.token\.grant\.(service_account|vaulted_secret)$/;
const REFUSED_TOKEN =
  /^(app\.oauth2\.(as\.)?(token\.detect_reuse|authorize\.scope_denied)|system\.(api_token|oauth2\.token)\.request_outside_allowed_range)$/;
const TOKEN_REVOKED = /^(app\.oauth2\.(as\.)?token\.revoke(\.|$)|system\.api_token\.revoke$)/;
const MFA_REMOVED = /^(user\.mfa\.attempt_bypass|(user|system)\.mfa\.factor\.deactivate)$/;
const MFA = /^(user|system)\.mfa\.|^device\.desktop_mfa\.|^system\.email\.mfa_/;
const ROLE = /\.privilege\.(grant|revoke)$|[._]role\./;

/** What one log entry records, or null for a routine step that is not worth a row. */
function classifyOktaEvent(eventType: string, result: string | undefined): Filed | null {
  const type = eventType.toLowerCase();
  const outcome = result === 'FAILURE' ? 'failure' : result === 'DENY' ? 'denied' : 'success';
  if (type === 'user.session.start')
    return { action: result === 'SUCCESS' ? 'sign_in' : 'sign_in_failed', outcome };
  if (type === 'user.session.end' || type === 'user.authentication.slo')
    return { action: 'sign_out', outcome };
  if (type.startsWith('user.authentication.universal_logout'))
    return { action: 'session_revoked', outcome };
  // The user opened an app with the session they already had.
  if (type === 'user.authentication.sso' || type === 'app.oauth2.signon')
    return { action: 'session_refreshed', outcome };
  if (VERIFICATION.test(type))
    return {
      action: 'verification_requested',
      outcome: type.startsWith('user.mfa.okta_verify.deny_push') ? 'denied' : outcome,
    };
  if (REFUSED_TOKEN.test(type)) return { action: 'key_used', outcome: 'denied' };
  if (TOKEN_USE.test(type))
    return outcome === 'success' && !SECRET_RELEASED.test(type)
      ? null
      : { action: 'key_used', outcome };
  if (TOKEN_REVOKED.test(type)) return { action: 'key_revoked', outcome };
  if (type === 'system.api_token.create') return { action: 'key_created', outcome };
  if (MFA_REMOVED.test(type)) return { action: 'idp_mfa_bypassed', outcome };
  if (MFA.test(type)) return { action: 'mfa_changed', outcome };
  if (ROLE.test(type)) return { action: 'role_change', outcome };
  if (POLICY.test(type)) {
    if (POLICY_CHANGE.test(type)) return { action: 'iam_policy_changed', outcome };
    // Okta evaluates policies on every request. Only a refusal is worth a row. It is not a failed
    // sign-in: the person usually has a session, and a few of them would look like a password spray.
    return outcome === 'denied' || DENIED_ACCESS.test(type)
      ? { action: 'session_refreshed', outcome: 'denied' }
      : null;
  }
  return { action: 'provider_change', outcome };
}

export async function collectOkta(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const origin = feed.origin ?? `https://${feed.resource}`;
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const headers = { Authorization: oktaAuthHeader(feed.credential) };
  const connect = (limits: { maxRequests: number; timeoutMs?: number }, via = fetcher) =>
    createProviderHttpClient({
      allowedOrigins: [origin],
      now,
      fetcher: via,
      ...limits,
      ...(signal ? { signal } : {}),
    });
  let linksNextPage = false;
  // The log has its own limits, so that a busy tenant still gets the settings checks below.
  const logClient = connect(
    {
      maxRequests: MAX_NEW_PAGES + MAX_REPLAY_PAGES + 2 * SMALLER_PAGES,
      timeoutMs: LOG_TIMEOUT_MS,
    },
    async (input, init) => {
      const response = await fetcher(input, init);
      linksNextPage = /\brel="?next\b/i.test(response.headers.get('link') ?? '');
      return response;
    }
  );

  const seen = new Set<string>();
  // Okta pages with a link, which Panoptes does not follow. Ask again from the last entry instead.
  const readLog = async (
    from: Date,
    to: Date,
    sortOrder: 'ASCENDING' | 'DESCENDING',
    maxPages: number
  ): Promise<LogRead> => {
    const rows: OktaLogRow[] = [];
    let [since, until] = [from.toISOString(), to.toISOString()];
    let limit = PAGE_SIZE;
    for (let page = 0; page < maxPages;) {
      const params = new URLSearchParams({ since, until, limit: String(limit), sortOrder });
      let logs: OktaLogRow[];
      try {
        logs = await logClient.requestJson(
          `${origin}/api/v1/logs?${params.toString()}`,
          { method: 'GET', headers },
          oktaLogSchema
        );
      } catch (error) {
        if (error instanceof ReadError && error.kind === 'too_large' && limit > 1) {
          limit = Math.ceil(limit / 4);
          continue;
        }
        if (!(error instanceof ReadError) || !TEMPORARY.has(error.kind)) throw error;
        return { rows, complete: false, stopped: error };
      }
      page += 1;
      const unseen = logs.filter((row) => !seen.has(row.uuid) && seen.add(row.uuid));
      rows.push(...unseen);
      const last = unseen.at(-1);
      if (!last || (logs.length < limit && !linksNextPage))
        return { rows, complete: logs.length < limit };
      // Overlap by 1 ms: Okta does not say whether these bounds include entries at that time.
      const lastMs = Date.parse(last.published);
      if (sortOrder === 'ASCENDING') since = new Date(lastMs - 1).toISOString();
      else until = new Date(lastMs + 1).toISOString();
    }
    return { rows, complete: false };
  };

  // 1. System Log (/api/v1/logs). New entries come before the replay, or a busy ten minutes before
  // the checkpoint would use up every page and the checkpoint would never move.
  const fresh = await readLog(cursor ?? range.from, range.until, 'ASCENDING', MAX_NEW_PAGES);
  let { rows, stopped } = fresh;
  let through = range.until;
  const gaps: EventInput[] = [];
  if (!fresh.complete) {
    const times = rows.map((row) => Date.parse(row.published));
    const [firstMs, lastMs] = [Math.min(...times), Math.max(...times)];
    // Stop 1 ms before the last entry, so the next poll reads all of that millisecond.
    let throughMs = Math.min(lastMs - 1, range.until.getTime());
    if (throughMs < firstMs || throughMs <= (cursor?.getTime() ?? 0)) {
      if (stopped || rows.length === 0) throw stopped ?? new ReadError('window_full');
      // That millisecond alone is more than the pages hold. Keep what was read and go on after it.
      gaps.push(logGap(feed, 'system_log', lastMs, lastMs));
      throughMs = lastMs + 1;
    }
    rows = rows.filter((row) => Date.parse(row.published) <= throughMs);
    through = new Date(throughMs);
  }
  if (!stopped && cursor !== null) {
    // Entries that arrived late: read the ten minutes before the checkpoint again, newest first.
    const replay = await readLog(range.from, cursor, 'DESCENDING', MAX_REPLAY_PAGES);
    rows = [...rows, ...replay.rows];
    stopped = replay.stopped;
    // Keep the checkpoint when an error cut that short, so the next poll reads it, but not for long.
    if (stopped && fresh.complete && now.getTime() - cursor.getTime() < REPLAY_HOLD_MS)
      through = cursor;
  }
  const events = [...rows.flatMap(toEvent), ...gaps];
  if (!stopped) stopped = await checkSettings();
  return {
    events,
    through,
    ...(stopped && stopped.retryMs > 0 ? { retryAfterMs: stopped.retryMs } : {}),
  };

  function toEvent(row: OktaLogRow): EventInput[] {
    const filed = classifyOktaEvent(row.eventType, row.outcome?.result?.toUpperCase());
    if (!filed) return [];
    const actorId = row.actor?.id;
    const target = row.target?.[0];
    const ip = row.client?.ipAddress;
    return [
      {
        source: feed.source,
        event_id: digest(`okta:log:${row.uuid}`),
        at: row.published,
        ...filed,
        actor: actorId
          ? { kind: 'user', id: digest(`${feed.source}:${actorId}`) }
          : { kind: 'system' },
        ...(target?.id
          ? {
              target: {
                kind: (target.type ?? 'identity').toLowerCase().slice(0, 48),
                id: digest(`${feed.source}:${target.id}`),
              },
            }
          : {}),
        ...(ip && isAddress(ip) ? { ip } : {}),
        detail: { event_type: row.eventType.slice(0, 100) },
      },
    ];
  }

  /** Adds what the tenant settings show to `events`. Returns the 429 that cut it short. */
  async function checkSettings(): Promise<ReadError | undefined> {
    const client = connect({ maxRequests: 5 });
    // 2. MFA Enrollment Policy check (detect inactive MFA policies)
    try {
      const policies = await client.requestJson(
        `${origin}/api/v1/policies?type=MFA_ENROLL`,
        { method: 'GET', headers },
        oktaPoliciesSchema
      );
      const activeMfaPolicies = policies.filter((p) => p.status?.toUpperCase() === 'ACTIVE');
      if (policies.length > 0 && activeMfaPolicies.length === 0) {
        events.push({
          source: feed.source,
          event_id: digest(
            `okta:mfa-policy-inactive:${feed.resource}:${range.until.toISOString().slice(0, 10)}`
          ),
          at: range.until.toISOString(),
          action: 'idp_mfa_bypassed',
          outcome: 'failure',
          actor: { kind: 'system' },
          target: { kind: 'iam_principal', id: digest(feed.resource) },
          detail: { check: 'okta_mfa_enroll_active', active_policies: 0 },
        });
      }
    } catch (error) {
      if (error instanceof ReadError && error.kind === 'rate_limited') return error;
    }

    // 3. Super-admin role assignments check (sample top users' assigned admin roles)
    try {
      const admins = await client.requestJson(
        `${origin}/api/v1/users?limit=10&filter=${encodeURIComponent('status eq "ACTIVE"')}`,
        { method: 'GET', headers },
        oktaUsersSchema
      );
      for (const user of admins.slice(0, 3)) {
        const roles = await client.requestJson(
          `${origin}/api/v1/users/${encodeURIComponent(user.id)}/roles`,
          { method: 'GET', headers },
          oktaRolesSchema
        );
        for (const role of roles) {
          if (role.type === 'SUPER_ADMIN' && role.status === 'ACTIVE') {
            events.push({
              source: feed.source,
              event_id: digest(
                `okta:super-admin:${user.id}:${role.id}:${range.until.toISOString().slice(0, 10)}`
              ),
              at: range.until.toISOString(),
              action: 'role_change',
              outcome: 'success',
              actor: { kind: 'system' },
              target: { kind: 'user', id: digest(`${feed.source}:${user.id}`) },
              detail: { role_type: 'SUPER_ADMIN', posture: 'observed' },
            });
          }
        }
      }
    } catch (error) {
      if (error instanceof ReadError && error.kind === 'rate_limited') return error;
    }
    return undefined;
  }
}

export async function checkOktaHealth(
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
      `${origin}/api/v1/logs?limit=1`,
      { method: 'GET', headers: { Authorization: oktaAuthHeader(feed.credential) } },
      oktaLogSchema
    );
    return { ok: true, provider: 'okta' };
  } catch (error) {
    return {
      ok: false,
      provider: 'okta',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
