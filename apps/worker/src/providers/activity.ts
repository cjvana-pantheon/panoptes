// Windowed feeds replay a short overlap. A page cursor exists only in this read,
// and an incomplete window is never checkpointed. Input to the event store is
// built from an allowlist, never an event body, provider error or message.
import { isAddress } from '@panoptes/capabilities';
import type { EventInput } from '@panoptes/core';
import { z } from 'zod';
import { type Read, ReadError } from './read.js';
import { digest, type EnabledFeed } from './settings.js';

const MINUTE = 60_000;
const PAGE = 100;
const MAX_ROWS = 900;
// Reserve four requests per window, even when a provider returns short pages.
// The first full read measures density. Only a *complete* retry can move the cursor.
const PAGES = 4;

class FullWindow extends ReadError {
  constructor(readonly spanMs: number) {
    super('window_full');
  }
}
class PageBudget {
  private readonly seen = new Set<string>();
  private first: number | undefined;

  next(cursor: string, first: number, last: number) {
    if (!cursor || this.seen.has(cursor)) throw new ReadError('malformed');
    this.first ??= first;
    this.seen.add(cursor);
    if (this.seen.size >= PAGES) throw new FullWindow(Math.abs(last - this.first));
    return cursor;
  }
}
const id = z.string().min(1).max(300);
const date = z.iso.datetime({ offset: true });

interface Window {
  from: Date;
  until: Date;
}

function checkTime(at: Date, range: Window): string {
  if (!Number.isFinite(at.getTime()) || at < range.from || at > range.until)
    throw new ReadError('malformed');
  return at.toISOString();
}

// https://supabase.com/docs/reference/api/v1-get-project-logs
// https://supabase.com/docs/guides/observability/log-field-reference
// The token endpoint also serves refreshes. A generic 4xx on it is not a failed
// sign-in. Only count the explicit invalid-login message; never request its text,
// a username or an email. Many rows carry no actor, so the UI distinguishes
// observations with both a network and an account from incomplete records.
const AUTH_SQL = `select if(empty(log_attributes['request_id']), toString(id), log_attributes['request_id']) as source_id,
  toUnixTimestamp64Milli(timestamp) as at_ms,
  log_attributes['auth_event.actor_id'] as auth_id,
  log_attributes['remote_addr'] as address
from logs
where source = 'auth_logs'
  and log_attributes['path'] in ('/token','/auth/v1/token')
  and (event_message ilike '%invalid login credentials%'
    or log_attributes['msg'] ilike '%invalid login credentials%')
order by timestamp, id limit 901`;
const authResponse = z.object({
  error: z.null().optional(),
  result: z.array(
    z.object({
      source_id: id,
      at_ms: z.coerce.number().int().positive(),
      auth_id: z.string().nullish(),
      address: z.string().nullish(),
    })
  ),
});

async function authLogs(feed: EnabledFeed, range: Window, read: Read): Promise<EventInput[]> {
  const params = new URLSearchParams({
    sql: AUTH_SQL,
    iso_timestamp_start: range.from.toISOString(),
    iso_timestamp_end: range.until.toISOString(),
  });
  const { result } = await read(
    '/v1/projects/' + feed.resource + '/analytics/endpoints/logs',
    params,
    authResponse
  );
  if (result.length > MAX_ROWS) throw new ReadError('window_full');
  return result.map((row) => {
    const account = z.guid().safeParse(row.auth_id);
    const known = account.success && account.data !== '00000000-0000-0000-0000-000000000000';
    return {
      source: feed.source,
      event_id: digest(row.source_id),
      at: checkTime(new Date(row.at_ms), range),
      action: 'sign_in_failed',
      outcome: 'failure',
      actor: { kind: 'anonymous' },
      ...(known ? { target: { kind: 'user', id: account.data } } : {}),
      ...(row.address && isAddress(row.address) ? { ip: row.address } : {}),
    };
  });
}

// https://developers.cloudflare.com/api/accounts/logs/audit/methods/list/
const cloudflareResponse = z.object({
  success: z.literal(true),
  errors: z.array(z.unknown()).max(0).optional(),
  result_info: z.object({ cursor: z.string().max(2048).nullish() }).optional(),
  result: z
    .array(
      z.object({
        id,
        account: z.object({ id }).optional(),
        action: z.object({
          time: date,
          result: z.enum(['success', 'failure', 'error', 'failed']),
          type: z.string(),
        }),
        raw: z.object({ method: z.string().optional() }).optional(),
        actor: z.object({ id: id.optional(), type: z.string().optional() }).optional(),
        resource: z.object({ product: z.string().optional(), id: id.optional() }).optional(),
      })
    )
    .max(PAGE),
});
const TYPES = new Set(['create', 'update', 'delete', 'enable', 'disable', 'add', 'remove', 'edit']);
const PRODUCTS = new Set([
  'dns',
  'members',
  'zones',
  'workers',
  'firewall',
  'r2',
  'access',
  'rulesets',
  'accounts',
]);

async function auditLogs(feed: EnabledFeed, range: Window, read: Read): Promise<EventInput[]> {
  const params = new URLSearchParams({
    since: range.from.toISOString(),
    before: range.until.toISOString(),
    limit: String(PAGE),
    direction: 'asc',
  });
  const events: EventInput[] = [];
  const pages = new PageBudget();
  for (;;) {
    const { result, result_info } = await read(
      '/client/v4/accounts/' + feed.resource + '/logs/audit',
      params,
      cloudflareResponse
    );
    for (const row of result) {
      if (row.account !== undefined && row.account.id !== feed.resource)
        throw new ReadError('malformed');
      const type = row.action.type.toLowerCase();
      if (
        ['get', 'read', 'list'].includes(type) ||
        ['GET', 'HEAD', 'OPTIONS'].includes(row.raw?.method?.toUpperCase() ?? '')
      )
        continue;
      const product = row.resource?.product?.toLowerCase() ?? '';
      const target = row.resource?.id;
      const actor = row.actor?.type === 'user' ? row.actor.id : undefined;
      events.push({
        source: feed.source,
        event_id: digest(row.id),
        at: checkTime(new Date(row.action.time), range),
        action: 'provider_change',
        outcome: row.action.result === 'success' ? 'success' : 'failure',
        actor: actor ? { kind: 'user', id: digest(feed.source + ':' + actor) } : { kind: 'system' },
        target: {
          kind: PRODUCTS.has(product) ? product : 'cloud_resource',
          ...(target ? { id: digest(target) } : {}),
        },
        detail: {
          change: TYPES.has(type) ? type : 'other',
        },
      });
    }
    const cursor = result_info?.cursor;
    if (!cursor || result.length === 0) return events;
    params.set(
      'cursor',
      pages.next(cursor, Date.parse(result[0]!.action.time), Date.parse(result.at(-1)!.action.time))
    );
  }
}

// https://docs.stripe.com/api/events/list
// Keep event kinds and mode only. In particular, data.object may hold payment
// and customer details and is neither read nor logged.
const BILLING = [
  'account.application.authorized',
  'account.application.deauthorized',
  'charge.dispute.created',
  'charge.dispute.closed',
  'charge.refunded',
  'customer.subscription.created',
  'customer.subscription.deleted',
  'invoice.payment_failed',
] as const;
const stripeResponse = z.object({
  object: z.literal('list'),
  has_more: z.boolean(),
  data: z
    .array(
      z.object({
        id: z.string().regex(/^evt_[A-Za-z0-9]{1,150}$/),
        type: z.enum(BILLING),
        created: z.int().positive(),
        livemode: z.boolean(),
      })
    )
    .max(PAGE),
});

async function stripeEvents(feed: EnabledFeed, range: Window, read: Read): Promise<EventInput[]> {
  const params = new URLSearchParams({
    'created[gte]': String(range.from.getTime() / 1000),
    'created[lt]': String(range.until.getTime() / 1000),
    limit: String(PAGE),
  });
  for (const type of BILLING) params.append('types[]', type);
  const events: EventInput[] = [];
  const pages = new PageBudget();
  for (;;) {
    const { data, has_more } = await read('/v1/events', params, stripeResponse);
    for (const row of data) {
      if (row.livemode !== (feed.resource === 'live')) throw new ReadError('malformed');
      events.push({
        source: feed.source,
        event_id: digest(row.id),
        at: checkTime(new Date(row.created * 1000), range),
        action: 'billing_event',
        outcome: row.type === 'invoice.payment_failed' ? 'failure' : 'success',
        actor: { kind: 'system' },
        target: { kind: row.type },
        detail: { live: row.livemode },
      });
    }
    if (!has_more) return events;
    const cursor = data.at(-1)?.id;
    if (!cursor) throw new ReadError('malformed');
    params.set(
      'starting_after',
      pages.next(cursor, data[0]!.created * 1000, data.at(-1)!.created * 1000)
    );
  }
}

/** Up to six hours a pass. Keep two minutes for late arrival, replay ten minutes
 * at the leading edge, and reduce a window that's too large without leaving gaps.
 * A new target begins with the preceding hour, never an unbounded backfill. */
export async function activity(
  feed: EnabledFeed,
  read: Read,
  now: Date,
  cursor: Date | null,
  createdAt: Date
) {
  const end = Math.floor(now.getTime() / MINUTE) * MINUTE - 2 * MINUTE;
  // A retry of the first read must start at the original baseline, even if
  // the very first attempt failed before a checkpoint could be saved.
  const start =
    cursor?.getTime() ?? Math.floor(createdAt.getTime() / MINUTE) * MINUTE - 62 * MINUTE;
  if (end === start && cursor !== null) return { events: [], through: cursor };
  if (end <= start) throw new ReadError('malformed');
  const load =
    feed.provider === 'supabase'
      ? authLogs
      : feed.provider === 'cloudflare'
        ? auditLogs
        : stripeEvents;
  let from = cursor === null ? start : start - 10 * MINUTE;
  let to = Math.min(end, start + 360 * MINUTE);
  for (let attempt = 0; ; attempt++) {
    try {
      const range = { from: new Date(from), until: new Date(to) };
      const events = await load(feed, range, read);
      if (events.length > MAX_ROWS) throw new ReadError('window_full');
      return { events, through: range.until };
    } catch (error) {
      if (
        !(error instanceof ReadError) ||
        !['too_large', 'window_full'].includes(error.kind) ||
        attempt >= (feed.provider === 'supabase' ? 4 : 2) ||
        (to - start <= MINUTE && from === start)
      )
        throw error;
      // Never expend the whole read budget trying to recover a historical overlap.
      from = start;
      const span = (to - start) / MINUTE;
      // Both ascending and descending pages can tell us how much time fit
      // into this read. Leave a fifth for bursts, then re-read the oldest
      // uncollected interval. A final one-minute retry handles a dense edge.
      const estimate = error instanceof FullWindow ? Math.floor((error.spanMs * 0.8) / MINUTE) : 10;
      const minutes =
        feed.provider === 'supabase'
          ? Math.max(1, Math.floor(span / 4))
          : attempt > 0 || span <= 2
            ? 1
            : Math.min(Math.ceil(span / 2), Math.max(2, estimate));
      to = start + minutes * MINUTE;
    }
  }
}
