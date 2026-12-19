// Domains: the names an administrator adds for the website check (surface.check). The scanner
// checks only what an administrator added: one GET of / over https, the certificate and three DNS
// lookups, daily and on demand, when the surface engine is switched on. A name is a host name,
// lower case, of two or more labels, never an address and never a name reserved for local use;
// the scanner refuses to connect when the name resolves to a private, loopback or link-local
// address (every time it checks, since a name can change).

import { PanoptesError, SEVERITIES, domainFromRow, domainSchema } from '@panoptes/core';
import { z } from 'zod';
import { type HandlerCtx, defineCapability } from './define.js';
import { type EnqueuedScan, HOSTS_RESOLVE, SURFACE_CHECK, enqueueScanJob } from './scan-queue.js';

export { HOSTS_RESOLVE, SURFACE_CHECK };

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
/** Names for local use, never checked (RFC 6761 and RFC 8375). */
const LOCAL_SUFFIXES = [
  'localhost',
  'local',
  'internal',
  'home.arpa',
  'test',
  'invalid',
  'example',
];

/** Whether `name` is a domain name the website check takes. */
export function isCheckableDomain(name: string): boolean {
  if (name.length === 0 || name.length > 253) return false;
  const labels = name.split('.');
  if (labels.length < 2 || !labels.every((label) => LABEL.test(label))) return false;
  // The last label is a top-level domain: letters only, so no address is a name here.
  if (!/^[a-z]{2,63}$/.test(labels.at(-1) ?? '')) return false;
  return !LOCAL_SUFFIXES.some((suffix) => name === suffix || name.endsWith(`.${suffix}`));
}

export const domainNameSchema = z
  .string()
  .trim()
  .toLowerCase()
  .refine(isCheckableDomain, 'a host name (letters, digits and hyphens), no address or local name')
  .describe('A domain name such as example.com: no scheme, port, path or address.');

/** The resolve job; one at a time. */
export const HOSTS_RESOLVE_JOB = Object.freeze({
  kind: HOSTS_RESOLVE,
  payload: {},
  dedupe_key: HOSTS_RESOLVE,
  lease_seconds: 300,
});

/** The job that checks `domain`'s website, keyed so a live one is never queued twice. */
export function surfaceCheckJob(domain: string) {
  return {
    kind: SURFACE_CHECK,
    payload: { domain },
    dedupe_key: `${SURFACE_CHECK}:${domain}`,
    lease_seconds: 900,
  };
}

/** Counts by severity; a severity with none is left out. */
const severityCountsSchema = z.partialRecord(z.enum(SEVERITIES), z.int().min(0));

const listedDomainSchema = domainSchema.extend({
  /** Open findings (open or awaiting promotion) on the domain, by severity. */
  open_findings: severityCountsSchema,
});

const DOMAIN_COLUMNS = Object.keys(domainSchema.shape).map((column) => `d.${column}`);

// A change to what the scanner checks is made by a signed-in administrator, never by a token.
const manual = { scope: 'admin', accountOnly: true, mcp: false, write: true } as const;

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

export const domainsAdd = defineCapability({
  name: 'domains.add',
  title: 'Add a domain',
  description:
    'Adds a domain name for the website check (one GET of / over https, its headers, its ' +
    'certificate and its DNS records, daily when the surface engine is on) and queues its first ' +
    'check on the scanner queue. A name only: no scheme, path or address, and no name reserved ' +
    'for local use. Adding one already there queues a check; a name the repositories named also ' +
    'queues hosts.resolve. Returns the domain and whether it was created.',
  ...manual,
  input: z.strictObject({ name: domainNameSchema }),
  output: domainSchema.extend({ created: z.boolean(), check_job: z.guid() }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();
    const rows = await db`
      insert into domains as d (name, added_by_kind, added_by_id, created_at)
      values (${input.name}, ${ctx.actor.kind}, ${ctx.actor.kind === 'system' ? null : ctx.actor.id},
              ${now})
      on conflict (name) do update set name = excluded.name
      returning ${db(DOMAIN_COLUMNS)}, (d.xmax = 0) as created`;
    const created = z.object({ created: z.boolean() }).parse(rows[0]).created;
    const job: EnqueuedScan = await enqueueScanJob(
      { db, actor: ctx.actor, now },
      surfaceCheckJob(input.name)
    );
    // A name the repositories named loses its not-watched finding now, not at the next resolve.
    const discovered = await db`select 1 from discovered_hosts where name = ${input.name}`;
    if (discovered.length > 0) {
      await enqueueScanJob({ db, actor: ctx.actor, now }, HOSTS_RESOLVE_JOB);
    }
    return { ...domainFromRow(rows[0]), created, check_job: job.id };
  },
});

export const domainsList = defineCapability({
  name: 'domains.list',
  title: 'List domains',
  description:
    'Lists the domains the website check reads, by name: each with when it was added, what its ' +
    'last check recorded (when, the final status, the certificate end, or why it was not read) ' +
    'and its open findings by severity.',
  scope: 'read',
  write: false,
  input: z.strictObject({}),
  output: z.object({ items: z.array(listedDomainSchema) }),
  async handler(ctx) {
    const { db } = ctx;
    const rows = await db`
      select ${db(DOMAIN_COLUMNS)},
             coalesce((
               select jsonb_object_agg(severity, n) from (
                 select f.severity, count(*)::int as n
                 from findings f join assets a on a.id = f.asset_id
                 where a.key = 'domain:' || d.name and f.status in ('open', 'awaiting_promotion')
                 group by f.severity
               ) counted
             ), '{}'::jsonb) as open_findings
      from domains d
      order by d.name collate "C"`;
    return {
      items: rows.map((row) => ({
        ...domainFromRow(row),
        open_findings: severityCountsSchema.parse(row.open_findings),
      })),
    };
  },
});

export const domainsRemove = defineCapability({
  name: 'domains.remove',
  title: 'Remove a domain',
  description:
    'Stops checking a domain: removes it and marks its asset retired. Its findings are kept as ' +
    'they are, for the record. Returns the name.',
  ...manual,
  input: z.strictObject({ name: domainNameSchema }),
  output: z.object({ name: domainNameSchema }),
  async handler(ctx, input) {
    await requireActiveAdmin(ctx);
    const { db } = ctx;
    const removed = await db`delete from domains where name = ${input.name} returning name`;
    if (removed[0] === undefined) throw new PanoptesError('not_found', 'no domain has this name');
    await db`
      update assets set retired_at = ${ctx.now()}
      where key = ${`domain:${input.name}`} and retired_at is null`;
    return { name: input.name };
  },
});

export const domainsCapabilities = [domainsAdd, domainsList, domainsRemove] as const;
