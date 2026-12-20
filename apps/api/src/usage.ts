import { createHash } from 'node:crypto';
import {
  usageSignal,
  usagePolicy,
  usageState,
  type UsageSignal,
  type UsageState,
} from '@panoptes/analytics';
import { PanoptesError } from '@panoptes/core';
import type { Context, Hono } from 'hono';
import { z } from 'zod';
import type { Access } from './auth.js';
import { jsonObject } from './request.js';

export interface UsageDestination {
  fingerprint: string;
  visitor: (accountId: string) => string;
  deliver: (visitor: string, signal: UsageSignal) => Promise<void>;
}

const opaqueId = /^[a-f0-9]{64}$/;
const eventBody = z.strictObject({
  revision: usageState.shape.revision,
  policy: usagePolicy,
  signal: usageSignal,
});
type Session = Awaited<ReturnType<Access['session']>>;

function state(c: Context, user: Session, destination?: UsageDestination): UsageState {
  const privacy = ['sec-gpc', 'dnt'].some((name) =>
    c.req
      .header(name)
      ?.split(',')
      .some((value) => value.trim() === '1')
  );
  const available = !!destination && !privacy;
  // A stale tab cannot attribute its observations to a later login or a different
  // destination. The session row ID and recipient fingerprint stay server-side.
  const revision = createHash('sha256')
    .update(
      JSON.stringify([
        'usage',
        usagePolicy.value,
        user.account.id,
        user.session_id,
        destination?.fingerprint ?? null,
        available,
      ])
    )
    .digest('hex');
  return { available, revision, policy: usagePolicy.value };
}

async function browser(c: Context, access: Access) {
  // Normal same-origin GET requests can omit Origin. Every write must provide
  // both the origin and JSON content type, as enforced by Access.session.
  const site = c.req.header('sec-fetch-site');
  const origin = c.req.header('origin');
  const request = new URL(c.req.url);
  const allowedOrigin = (candidate: string): boolean => {
    if (candidate === request.origin) return true;
    if (!access.isAllowedBrowserOrigin(candidate)) return false;
    const parsed = URL.parse(candidate);
    return parsed !== null && parsed.host.toLowerCase() === request.host.toLowerCase();
  };
  if (
    (site !== undefined && site !== 'same-origin') ||
    (origin !== undefined && !allowedOrigin(origin))
  )
    throw new PanoptesError('forbidden', 'A same-origin browser request is required.');
  return access.session(c);
}

// A rolling minute of rate-limit timestamps only. No event, session or account
// data is queued. Bound memory and refuse new visitors while all slots are busy.
function budget() {
  const recent = new Map<string, number[]>();
  return (visitor: string, now: number) => {
    const cutoff = now - 60_000;
    for (const [key, times] of recent) {
      if ((times.at(-1) ?? 0) > cutoff) break;
      recent.delete(key);
    }
    const times = (recent.get(visitor) ?? []).filter((at) => at > cutoff);
    if (times.length >= 30 || (!recent.has(visitor) && recent.size >= 4096))
      throw new PanoptesError('rate_limited', 'Usage budget exhausted.');
    recent.delete(visitor);
    recent.set(visitor, [...times, now]);
  };
}

export function usageRoutes(app: Hono, access: Access, configured?: UsageDestination) {
  const destination = configured && opaqueId.test(configured.fingerprint) ? configured : undefined;
  const charge = budget();
  app.get('/api/v1/usage', async (c) => {
    const user = await browser(c, access);
    return c.json(state(c, user, destination));
  });

  app.post('/api/v1/usage/event', async (c) => {
    const user = await browser(c, access);
    const current = state(c, user, destination);
    if (!destination || !current.available)
      throw new PanoptesError('forbidden', 'Usage reporting unavailable.');
    const body = eventBody.safeParse(await jsonObject(c, 1024));
    if (!body.success) throw new PanoptesError('invalid_input', 'Invalid usage signal.');
    if (body.data.revision !== current.revision)
      throw new PanoptesError('conflict', 'Usage settings changed.');

    // Recheck after reading the body. Use the same lock order as access changes.
    // Begin delivery while access is current, without holding locks for network I/O.
    const { db, now } = access.options;
    await db.begin(async (tx) => {
      await tx`set local lock_timeout='2s'`;
      const [account] = await tx`select id from accounts where id=${user.account.id}
        and disabled_at is null for share`;
      const [session] = await tx<{ expires_at: Date }[]>`select expires_at from sessions
        where id=${user.session_id} and account_id=${user.account.id} for share`;
      const time = now();
      if (!account || !session || session.expires_at <= time)
        throw new PanoptesError('unauthenticated', 'Session is no longer active.');
      if (c.req.raw.signal.aborted) return;
      let visitor: string;
      try {
        visitor = destination.visitor(user.account.id);
      } catch {
        // An unavailable pseudonym must never fall back to an account identifier.
        return;
      }
      if (typeof visitor !== 'string' || !opaqueId.test(visitor))
        throw new PanoptesError('forbidden', 'Usage reporting unavailable.');
      charge(visitor, time.getTime());
      try {
        void destination.deliver(visitor, body.data.signal).catch(() => undefined);
      } catch {
        // Delivery is optional. Never log the error, retry or block the response.
      }
    });
    return c.body(null, 204);
  });
}
