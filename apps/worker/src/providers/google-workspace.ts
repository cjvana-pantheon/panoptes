// Read-only Google Workspace Admin SDK Reports API collector
// (https://admin.googleapis.com/admin/reports/v1/activity/users/all/applications/*).
// Collects login, admin, token (OAuth grants), and Drive external sharing audit logs.
import { isAddress } from '@panoptes/capabilities';
import type { EventInput } from '@panoptes/core';
import { z } from 'zod';
import type { ProviderCollectionResult, ProviderHealthResult } from './cloud-types.js';
import { exchangeGoogleAccessToken } from './gcp.js';
import { logGap } from './log-gap.js';
import { collectionWindow, createProviderHttpClient, ReadError } from './read.js';
import { digest, type RemoteFeed } from './settings.js';

const ADMIN_ORIGIN = 'https://admin.googleapis.com';
const GWORKSPACE_SCOPES = ['https://www.googleapis.com/auth/admin.reports.audit.readonly'] as const;

const MINUTE = 60_000;
const PAGE_SIZE = 500;
const MAX_PAGES = 4;
// Enough to look for a range that can be read, from six hours down to one second.
const MAX_REQUESTS = 600;
const SMALLEST_MS = 1_000;
const TIMEOUT_MS = 20_000;
// A poll is stored in one statement, which holds about 3,400 rows.
const MAX_EVENTS = 3_000;
const OVERLAP_MS = 10 * MINUTE;
// Google can take a couple of hours to publish a token event: https://support.google.com/a/answer/7061566
const TOKEN_OVERLAP_MS = 180 * MINUTE;

type WorkspaceApplication = 'login' | 'admin' | 'token' | 'drive';
interface Stream {
  readonly app: WorkspaceApplication;
  /** Asks Google for this event only. Views, edits and app API calls would fill every page. */
  readonly eventName?: string;
}
const STREAMS: readonly Stream[] = [
  { app: 'login' },
  { app: 'admin' },
  { app: 'token', eventName: 'authorize' },
  { app: 'token', eventName: 'deny' },
  { app: 'token', eventName: 'request' },
  { app: 'token', eventName: 'revoke' },
  { app: 'drive', eventName: 'change_user_access' },
  { app: 'drive', eventName: 'change_document_visibility' },
  { app: 'drive', eventName: 'change_document_access_scope' },
];

const reportsActivitySchema = z.object({
  nextPageToken: z.string().max(2048).optional(),
  items: z
    .array(
      z.object({
        id: z.object({
          time: z.iso.datetime({ offset: true }),
          uniqueQualifier: z.string().min(1).max(160),
          applicationName: z.string().optional(),
        }),
        actor: z
          .object({
            email: z.string().optional(),
            profileId: z.string().optional(),
          })
          .optional(),
        ipAddress: z.string().optional(),
        events: z
          .array(
            z.object({
              type: z.string().optional(),
              name: z.string().min(1).max(120),
              parameters: z
                .array(
                  z.object({
                    name: z.string(),
                    value: z.string().optional(),
                    boolValue: z.boolean().optional(),
                  })
                )
                .optional(),
            })
          )
          .max(50),
      })
    )
    .max(PAGE_SIZE)
    .optional(),
});
type Activity = NonNullable<z.infer<typeof reportsActivitySchema>['items']>[number];
type ActivityEvent = Activity['events'][number];

type Filed = Pick<EventInput, 'action' | 'outcome'>;

// Names: https://developers.google.com/workspace/admin/reports/v1/appendix/activity/login
function classifyLogin(name: string, event: ActivityEvent): Filed {
  if (name === 'login_success') return { action: 'sign_in', outcome: 'success' };
  if (name === 'login_failure' || name.startsWith('suspicious_'))
    return { action: 'sign_in_failed', outcome: 'failure' };
  if (name === 'logout') return { action: 'sign_out', outcome: 'success' };
  if (name === 'user_signed_out_due_to_suspicious_session_cookie')
    return { action: 'sign_out', outcome: 'denied' };
  if (name === 'login_challenge' || name === 'login_verification') {
    const status = event.parameters?.find((p) => p.name === 'login_challenge_status')?.value;
    return {
      action: 'verification_requested',
      outcome: /fail/i.test(status ?? '') ? 'failure' : 'success',
    };
  }
  // Google disabled the account, for example because it was hijacked.
  if (name.startsWith('account_disabled_')) return { action: 'account_changed', outcome: 'denied' };
  if (name === 'password_edit') return { action: 'password_changed', outcome: 'success' };
  if (name === '2sv_disable' || name === 'gov_attack_warning')
    return { action: 'idp_mfa_bypassed', outcome: 'failure' };
  if (name.startsWith('2sv_') || name.startsWith('passkey_'))
    return { action: 'mfa_changed', outcome: 'success' };
  if (name === 'risky_sensitive_action_blocked')
    return { action: 'account_changed', outcome: 'denied' };
  if (/^(recovery_|titanium_|email_forwarding_|risky_sensitive_action_|blocked_sender$)/.test(name))
    return { action: 'account_changed', outcome: 'success' };
  return { action: 'provider_change', outcome: 'success' };
}

function classifyWorkspaceEvent(app: WorkspaceApplication, event: ActivityEvent): Filed {
  const name = event.name.toLowerCase();
  if (app === 'login') return classifyLogin(name, event);
  if (app === 'admin') {
    if (name.includes('role') || name.includes('privilege')) {
      return { action: 'role_change', outcome: 'success' };
    }
    return { action: 'admin_action', outcome: 'success' };
  }
  if (app === 'token') {
    if (name === 'authorize') return { action: 'key_created', outcome: 'success' };
    if (name === 'deny') return { action: 'key_created', outcome: 'denied' };
    if (name === 'revoke') return { action: 'key_revoked', outcome: 'success' };
    return { action: 'provider_change', outcome: 'success' };
  }
  // Drive sharing events
  if (name === 'change_user_access' || name === 'change_document_visibility') {
    return { action: 'share_created', outcome: 'success' };
  }
  return { action: 'provider_change', outcome: 'success' };
}

interface StreamRead {
  readonly stream: Stream;
  readonly events: EventInput[];
  /** Set when Google had more than a poll can read: the oldest record on the pages it gave. */
  readonly full?: { readonly oldest: number };
}

export async function collectGoogleWorkspace(
  feed: RemoteFeed,
  now: Date,
  cursor: Date | null,
  createdAt: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderCollectionResult> {
  const range = collectionWindow(now, cursor, createdAt);
  if (range.empty) return { events: [], through: range.until };

  const token = await exchangeGoogleAccessToken({
    feed,
    scopes: GWORKSPACE_SCOPES,
    now,
    fetcher,
    ...(feed.options?.subject ? { subject: feed.options.subject } : {}),
    ...(signal ? { signal } : {}),
  });
  const headers = { Authorization: 'Bearer ' + token };
  const client = createProviderHttpClient({
    allowedOrigins: [ADMIN_ORIGIN],
    now,
    fetcher,
    maxRequests: MAX_REQUESTS,
    timeoutMs: TIMEOUT_MS,
    ...(signal ? { signal } : {}),
  });

  const start = (cursor ?? range.from).getTime();
  let until = range.until.getTime();
  // Streams that also read the time before the checkpoint again, for events that arrived late.
  const replaying = new Set(cursor === null ? [] : STREAMS);

  // One checkpoint covers every stream, so it only moves over a range that all of them read in
  // full. When one has too much, read a shorter range from the checkpoint instead.
  const began = performance.now();
  let reads = await Promise.all(STREAMS.map(readStream));
  let shorter = false;
  let before = 0;
  for (;;) {
    const spent = performance.now() - began;
    const [turn, left] = [spent - before, TIMEOUT_MS - spent];
    before = spent;
    const events = reads.flatMap((read) => read.events);
    const full = reads.filter((read) => read.full);
    if (full.length === 0 && events.length <= MAX_EVENTS)
      return { events, through: new Date(until) };

    const fresh = events.filter((event) => Date.parse(event.at) >= start);
    const range = until - start;
    const dropped = full.filter((read) => replaying.delete(read.stream)).length > 0;
    if (dropped && (range <= SMALLEST_MS || full.every((read) => read.full!.oldest < start))) {
      // The overlap was too much. Read the same range again without it.
    } else if (full.length === 0 && fresh.length <= MAX_EVENTS) {
      // The three hours of app grants go first. Alone they can be more than a poll can store.
      const grants = [...replaying].filter((stream) => stream.app === 'token');
      for (const stream of grants.length > 0 ? grants : [...replaying]) replaying.delete(stream);
    } else if (range <= SMALLEST_MS) {
      // Waiting here would stop the feed for good, and anybody can make failed sign-ins. Keep what
      // was read, go on after this second and record the gap.
      const logs = new Set<string>(full.map((read) => read.stream.app));
      // The rows that do not fit can be from any log.
      if (fresh.length > MAX_EVENTS) logs.add('all');
      return {
        events: [
          ...fresh.slice(0, MAX_EVENTS),
          ...[...logs].map((log) => logGap(feed, log, start, until)),
        ],
        through: new Date(until),
      };
    } else {
      let next: number;
      if (full.length === 0) {
        // Every record is here, so stop just before the first one that does not fit.
        const times = fresh.map((event) => Date.parse(event.at)).sort((a, b) => a - b);
        next = times[MAX_EVENTS]! - 1 - start;
      } else {
        // Google gives the newest first, so the pages cover the time from their oldest record to
        // `until`. That is not documented: a wrong guess here only costs another turn.
        const oldest = full.map((read) => read.full!.oldest);
        const covered = (until - Math.max(...oldest)) * 0.8;
        // A turn that runs out of time stores nothing, so keep enough for one that reads a second.
        // When the first turn leaves too little for that, read a quarter of what it covered every
        // other minute, which should fit on one or two pages. A burst can fail there, but without it
        // a slow domain would never catch up.
        const gamble = !shorter && left > turn / 2 && now.getUTCMinutes() % 2 === 0;
        if (left < 2 * turn && !gamble) next = SMALLEST_MS;
        else if (spent > TIMEOUT_MS / 2) next = Math.min(covered, range) / 4;
        else if (shorter) next = Math.min(range / 4, Math.max(covered, range / 16));
        else if (covered >= range / 16) next = covered;
        // A short, dense burst says nothing about the rest. Try all that is older than it.
        else next = Math.max(range / 4, Math.min(...oldest) - 1 - start);
      }
      shorter = true;
      until = Math.min(until, start + Math.max(SMALLEST_MS, Math.floor(next)));
    }
    reads = await Promise.all(
      reads.map((read) =>
        read.full ? readStream(read.stream) : Promise.resolve(withinRange(read))
      )
    );
  }

  /** What a stream that was read in full holds of the range as it is now. */
  function withinRange({ stream, events }: StreamRead): StreamRead {
    const from = replaying.has(stream) ? 0 : start;
    return {
      stream,
      events: events.filter((event) => {
        const at = Date.parse(event.at);
        return at >= from && at <= until;
      }),
    };
  }

  async function readStream(stream: Stream): Promise<StreamRead> {
    const overlap = stream.app === 'token' ? TOKEN_OVERLAP_MS : OVERLAP_MS;
    const from = replaying.has(stream) ? start - overlap : start;
    const events: EventInput[] = [];
    let oldest = until;
    let slowest = 0;
    let pageToken: string | undefined;
    for (let page = 0; page < MAX_PAGES; page += 1) {
      const params = new URLSearchParams({
        startTime: new Date(from).toISOString(),
        endTime: new Date(until).toISOString(),
        maxResults: String(PAGE_SIZE),
        ...(stream.eventName ? { eventName: stream.eventName } : {}),
        ...(pageToken ? { pageToken } : {}),
        ...(feed.resource !== 'my_customer' ? { customerId: feed.resource.toUpperCase() } : {}),
      });
      let res: z.infer<typeof reportsActivitySchema>;
      const asked = performance.now();
      // No shorter range is left to try. Stop in time and record a gap, or a burst that Google
      // answers slowly would end every poll with nothing stored.
      if (page > 0 && until - start <= SMALLEST_MS && asked - began + slowest > TIMEOUT_MS)
        return { stream, events, full: { oldest } };
      try {
        res = await client.requestJson(
          `${ADMIN_ORIGIN}/admin/reports/v1/activity/users/all/applications/${stream.app}?${params.toString()}`,
          { method: 'GET', headers },
          reportsActivitySchema
        );
      } catch (error) {
        if (!(error instanceof ReadError) || error.kind !== 'too_large') throw error;
        return { stream, events, full: { oldest } };
      }
      slowest = Math.max(slowest, performance.now() - asked);
      for (const item of res.items ?? []) {
        oldest = Math.min(oldest, Date.parse(item.id.time));
        events.push(...toEvents(stream, item));
      }
      pageToken = res.nextPageToken;
      if (!pageToken) return { stream, events };
    }
    return { stream, events, full: { oldest } };
  }

  function toEvents({ app, eventName }: Stream, item: Activity): EventInput[] {
    const actorRaw = item.actor?.profileId ?? item.actor?.email?.toLowerCase();
    let sameName = 0;
    return item.events.flatMap((ev, idx) => {
      if (eventName !== undefined && ev.name !== eventName) return [];
      // One Drive activity can hold several changes. Each name is asked for on its own, so the
      // place in the list is only stable among events of that name.
      const part = app === 'drive' ? `${ev.name}:${sameName++}` : idx;
      const visibility = ev.parameters?.find((p) => p.name === 'visibility')?.value;
      return [
        {
          source: feed.source,
          event_id: digest(`gws:${app}:${item.id.uniqueQualifier}:${part}`),
          at: item.id.time,
          ...classifyWorkspaceEvent(app, ev),
          actor: actorRaw
            ? { kind: 'user' as const, id: digest(`${feed.source}:${actorRaw}`) }
            : { kind: 'system' as const },
          target: { kind: `workspace_${app}` },
          ...(item.ipAddress && isAddress(item.ipAddress) ? { ip: item.ipAddress } : {}),
          detail: {
            application: app,
            event_name: ev.name.slice(0, 80),
            ...(visibility ? { visibility: visibility.slice(0, 48) } : {}),
          },
        },
      ];
    });
  }
}

export async function checkGoogleWorkspaceHealth(
  feed: RemoteFeed,
  now: Date,
  fetcher: typeof fetch,
  signal?: AbortSignal
): Promise<ProviderHealthResult> {
  try {
    const token = await exchangeGoogleAccessToken({
      feed,
      scopes: GWORKSPACE_SCOPES,
      now,
      fetcher,
      ...(feed.options?.subject ? { subject: feed.options.subject } : {}),
      ...(signal ? { signal } : {}),
    });
    const client = createProviderHttpClient({
      allowedOrigins: [ADMIN_ORIGIN],
      now,
      fetcher,
      ...(signal ? { signal } : {}),
      maxRequests: 1,
    });
    await client.requestJson(
      `${ADMIN_ORIGIN}/admin/reports/v1/activity/users/all/applications/login?maxResults=1`,
      { method: 'GET', headers: { Authorization: 'Bearer ' + token } },
      reportsActivitySchema
    );
    return { ok: true, provider: 'google_workspace' };
  } catch (error) {
    return {
      ok: false,
      provider: 'google_workspace',
      error: error instanceof ReadError ? error.kind : 'unreachable',
    };
  }
}
