// Discovered hostnames: hosts.discovered lists every name a watched repository names under a
// watched domain, with where it was named, its one DNS read and whether it is watched or
// dismissed; hosts.dismiss records an administrator's reason for leaving one off the watch list.
// Adding one to the watch list is domains.add. A discovered name is never scanned: no HTTP or
// TLS request goes to it, only the one DNS read of the hosts.resolve job when the hosts engine is
// switched on.

import { PanoptesError, discoveredHostFromRow, discoveredHostSchema } from '@panoptes/core';
import { z } from 'zod';
import { type HandlerCtx, defineCapability, storedTextSchema } from './define.js';
import { HOSTS_RESOLVE_JOB, domainNameSchema } from './domains.js';
import { enqueueScanJob } from './scan-queue.js';

export { HOSTS_RESOLVE, HOSTS_RESOLVE_JOB } from './domains.js';

/** The posture rule of a discovered name that resolves and is on no list. */
export const HOST_NOT_WATCHED_RULE = 'discovery:host-not-watched';

const HOSTS_MAX = 1_000;

export const hostsDiscovered = defineCapability({
  name: 'hosts.discovered',
  title: 'List discovered hostnames',
  description:
    'Lists the hostnames the watched repositories name under a watched domain (in Netlify ' +
    'configuration, edge function CORS lists, environment examples and documentation), each ' +
    'with where it was named, its one DNS read (resolves, no address, no such name, or not run ' +
    'with a class), whether it is on the watch list and any reason it was dismissed. A ' +
    'discovered name is never scanned.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({
    items: z.array(discoveredHostSchema.extend({ watched: z.boolean() })).max(HOSTS_MAX),
  }),
  async handler(ctx) {
    const rows = await ctx.db`
      select h.*, exists (select 1 from domains d where d.name = h.name) as watched
      from discovered_hosts h
      order by h.dismissed_at is not null, h.name collate "C"
      limit ${HOSTS_MAX}`;
    return {
      items: rows.map((row) => ({
        ...discoveredHostFromRow(row),
        watched: z.object({ watched: z.boolean() }).parse(row).watched,
      })),
    };
  },
});

async function requireActiveAdmin(ctx: HandlerCtx): Promise<void> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
}

export const hostsDismiss = defineCapability({
  name: 'hosts.dismiss',
  title: 'Dismiss a discovered hostname',
  description:
    'Records why a discovered hostname stays off the watch list (1 to 500 characters), or clears ' +
    'the dismissal with reason null, and queues hosts.resolve on the scanner queue, which closes ' +
    'or reopens its finding. Answers not_found for a name that was not discovered.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    name: domainNameSchema,
    reason: storedTextSchema(1, 500)
      .refine((value) => value.trim().length > 0, 'the reason must not be blank')
      .nullable(),
  }),
  output: z.object({ name: z.string(), dismissed: z.boolean() }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const reason = input.reason === null ? null : input.reason.trim();
    const rows = await ctx.db<{ name: string }[]>`
      update discovered_hosts
      set dismissed_reason = ${reason},
          dismissed_at = ${reason === null ? null : ctx.now()}
      where name = ${input.name}
      returning name`;
    if (rows[0] === undefined)
      throw new PanoptesError('not_found', 'no discovered hostname has this name');
    // The resolve job closes or reopens the name's finding at once.
    await enqueueScanJob({ db: ctx.db, actor: ctx.actor, now: ctx.now() }, HOSTS_RESOLVE_JOB);
    return { name: rows[0].name, dismissed: reason !== null };
  },
});

export const hostsCapabilities = [hostsDiscovered, hostsDismiss] as const;
