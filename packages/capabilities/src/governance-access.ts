import { PanoptesError, untrusted, untrustedTextSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import type { HandlerCtx } from './define.js';

const identityIds = z
  .array(z.guid().toLowerCase())
  .max(250)
  .refine((values) => new Set(values).size === values.length);
export const policyInput = z.strictObject({
  identity_ids: identityIds,
  review_days: z.int().min(1).max(365),
  version: z.int().min(0),
});
export const policyView = policyInput.extend({ selected: z.int() });

async function storedScope(db: TransactionSql) {
  const [existing] =
    await db`select identity_ids,review_days,version from governance_scope where singleton`;
  return policyInput.parse(existing ?? { identity_ids: [], review_days: 90, version: 0 });
}

function visibleScope(ctx: HandlerCtx, scope: z.output<typeof policyInput>) {
  const edit = ctx.actor.kind === 'account' && ctx.actor.scopes.includes('admin');
  return {
    ...scope,
    selected: scope.identity_ids.length,
    identity_ids: edit ? scope.identity_ids : [],
  };
}

export async function readScope(ctx: HandlerCtx) {
  return visibleScope(ctx, await storedScope(ctx.db));
}

export function changed(): never {
  throw new PanoptesError('conflict', 'The review changed. Refresh the inventory and try again.');
}

// All governance writes take the same transaction lock. Compare versions and
// recheck account permissions after waiting for another reviewer to finish.
export async function requireReviewer(ctx: HandlerCtx) {
  if (ctx.actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'A signed-in administrator is required');
  const id = ctx.actor.id;
  await ctx.db`select pg_advisory_xact_lock(hashtextextended('governance-reviews',0))`;
  const [active] =
    await ctx.db`select id from accounts where id=${id} and disabled_at is null and role='admin' for share`;
  if (!active) throw new PanoptesError('forbidden', 'An active administrator is required');
  return id;
}

export async function writeScope(ctx: HandlerCtx, input: z.output<typeof policyInput>) {
  const id = await requireReviewer(ctx);
  const { db } = ctx;
  const current = await storedScope(db);
  if (current.version !== input.version) return changed();
  const valid = await db`select id from identities where id=any(${input.identity_ids}::uuid[])
    and kind in ('user','api_key') for share`;
  if (valid.length !== input.identity_ids.length)
    throw new PanoptesError('invalid_input', 'Choose existing user or API key record IDs');
  await db`insert into governance_scope(identity_ids,review_days,version,changed_by,changed_at)
    values(${input.identity_ids}::uuid[],${input.review_days},1,${id},${ctx.now()})
    on conflict(singleton) do update set identity_ids=excluded.identity_ids,review_days=excluded.review_days,
      version=governance_scope.version+1,changed_by=excluded.changed_by,changed_at=excluded.changed_at`;
  return readScope(ctx);
}

export const grantKinds = ['user', 'api_key'] as const;
export const grantMetadata = z.object({
  identity_id: z.guid(),
  kind: z.enum(grantKinds),
  role: untrustedTextSchema.nullable(),
  plan: untrustedTextSchema.nullable(),
  team_admin: z.boolean().nullable(),
  group_count: z.int(),
  project_count: z.int(),
  audience: untrustedTextSchema.nullable(),
  scopes: z.array(untrustedTextSchema),
  created_at: z.date().nullable(),
  expires_at: z.date().nullable(),
  last_active_at: z.date().nullable(),
});
const instant = z.iso.datetime({ offset: true }).pipe(z.coerce.date()).nullable();
const row = z.object({
  id: z.guid(),
  kind: z.enum(grantKinds),
  role: z.string().max(100).nullable(),
  plan: z.string().max(100).nullable(),
  team_admin: z.boolean().nullable(),
  org_ids: z.array(z.guid()).max(100),
  project_ids: z.array(z.guid()).max(500),
  audience: z.string().max(150).nullable(),
  scopes: z.array(z.string().max(100)).max(100).nullable(),
  account_created_at: z.date().nullable(),
  expires_at: instant,
  last_active_at: instant,
});

export async function accessInventory(ctx: HandlerCtx) {
  const scope = await storedScope(ctx.db);
  // Only explicit local record IDs qualify. Names, external IDs, recipient data
  // and arbitrary attributes are never requested by the review query.
  const values = await ctx.db`
    select id,kind,role,plan,team_admin,org_ids,project_ids,account_created_at,
      case when kind='api_key' and jsonb_typeof(attrs->'audience')='string' then attrs->>'audience' end as audience,
      case when kind='api_key' then attrs->'scopes' end as scopes,
      attrs->>'expires_at' as expires_at,attrs->>'last_active_at' as last_active_at
    from identities where id=any(${scope.identity_ids}::uuid[]) and kind in ('user','api_key')
      and attrs->>'active' is distinct from 'false' and attrs->>'disabled_at' is null
      and attrs->>'deleted_at' is null and attrs->>'revoked_at' is null
    order by id`;
  let invalid = 0;
  const items: {
    metadata: z.output<typeof grantMetadata>;
    groups: string[];
    projects: string[];
  }[] = [];
  const now = ctx.now();
  for (const raw of values) {
    const grant = row.safeParse(raw);
    if (!grant.success) {
      invalid++;
      continue;
    }
    const v = grant.data;
    if (v.expires_at !== null && v.expires_at <= now) continue;
    const groups = [...new Set(v.org_ids)].sort();
    const projects = [...new Set(v.project_ids)].sort();
    const metadata = {
      identity_id: v.id,
      kind: v.kind,
      role: v.role === null ? null : untrusted(v.role),
      plan: v.plan === null ? null : untrusted(v.plan),
      team_admin: v.team_admin,
      group_count: groups.length,
      project_count: projects.length,
      audience: v.audience === null ? null : untrusted(v.audience),
      scopes: [...new Set(v.scopes ?? [])].sort().map(untrusted),
      created_at: v.account_created_at,
      expires_at: v.expires_at,
      last_active_at: v.last_active_at,
    };
    items.push({ metadata, groups, projects });
  }
  return {
    items,
    summary: {
      policy: visibleScope(ctx, scope),
      invalid,
      excluded: scope.identity_ids.length - items.length - invalid,
    },
  };
}
