import {
  PanoptesError,
  IDENTITY_KINDS,
  identityFromRow,
  identitySchema,
  type IdentityInput,
  untrusted,
  untrustedTextSchema,
} from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  cursorTimePart,
  cursorSchema,
  defineCapability,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';
import { isoTimeSchema } from './events.js';
import { baselineSchema, BASELINE_METRIC, BASELINE_WINDOW } from './detect/baselines.js';
import { recomputeRisk, riskContributionSchema, riskOfKeys } from './detect/risk.js';

export const IDENTITY_BATCH_MAX = 500;
const key = z.strictObject({ kind: z.enum(IDENTITY_KINDS), external_id: storedTextSchema(1, 300) });
const identityInput = key.extend({
  display_name: storedTextSchema(1, 300).optional(),
  plan: storedTextSchema(1, 100).optional(),
  role: storedTextSchema(1, 100).nullable().optional(),
  team_admin: z.boolean().optional(),
  account_created_at: isoTimeSchema.optional(),
  org_ids: z.array(z.guid()).max(100).optional(),
  project_ids: z.array(z.guid()).max(500).optional(),
  attrs: jsonObjectSchema.optional(),
});
export type IdentityEntry = z.output<typeof identityInput>;
export function asIdentityInput(value: IdentityInput) {
  return identityInput.parse(value);
}
export function parseIdentityInput(value: IdentityInput) {
  return identityInput.safeParse(value).data;
}
export async function upsertIdentities(db: TransactionSql, records: IdentityEntry[], now: Date) {
  let inserted = 0;
  // A consistent order also prevents lock inversions when metadata batches overlap.
  const sorted = [...records].sort((a, b) =>
    (a.kind + ':' + a.external_id).localeCompare(b.kind + ':' + b.external_id)
  );
  for (const row of sorted) {
    const attrs = JSON.stringify(row.attrs ?? {});
    const added =
      await db`insert into identities(kind,external_id,display_name,plan,role,team_admin,account_created_at,org_ids,project_ids,attrs,created_at,updated_at)
   values (${row.kind},${row.external_id},${row.display_name ?? null},${row.plan ?? null},${row.role ?? null},${row.team_admin ?? null},
     ${row.account_created_at ?? null},${row.org_ids ?? []}::uuid[],${row.project_ids ?? []}::uuid[],${attrs}::text::jsonb,${now},${now})
   on conflict(kind,external_id) do nothing returning id`;
    if (added.length) {
      inserted++;
      continue;
    }
    await db`update identities set display_name=coalesce(${row.display_name ?? null},display_name),
   plan=coalesce(${row.plan ?? null},plan),
   role=case when ${row.role !== undefined} then ${row.role ?? null}::text else role end,
   team_admin=coalesce(${row.team_admin ?? null},team_admin),
   account_created_at=coalesce(${row.account_created_at ?? null}::timestamptz,account_created_at),
   org_ids=coalesce(${row.org_ids ?? null}::uuid[],org_ids),project_ids=coalesce(${row.project_ids ?? null}::uuid[],project_ids),
   attrs=attrs||${attrs}::text::jsonb,updated_at=${now} where kind=${row.kind} and external_id=${row.external_id}`;
  }
  await recomputeRisk(db, now);
  return { received: records.length, inserted, updated: records.length - inserted };
}
export const identitiesUpsert = defineCapability({
  name: 'identities.upsert',
  title: 'Record identity metadata',
  description:
    'Stores application identities and their declared metadata. Omitted fields retain their previous values. Set role to null to clear it. These records do not confer access to the desk.',
  scope: 'run',
  write: true,
  input: z.strictObject({ identities: z.array(identityInput).min(1).max(IDENTITY_BATCH_MAX) }),
  output: z.object({ received: z.int(), inserted: z.int(), updated: z.int() }),
  handler: (ctx, input) => upsertIdentities(ctx.db, input.identities, ctx.now()),
});
export const identitiesGet = defineCapability({
  name: 'identities.get',
  title: 'Read an identity',
  description:
    'Shows metadata, a 90-day activity summary, open case references and the contributions to review priority. A missing profile means no profile has been computed.',
  scope: 'read',
  write: false,
  input: key,
  output: key.extend({
    external_id: untrustedTextSchema,
    context: identitySchema.nullable(),
    baseline: baselineSchema.extend({ computed_at: z.date() }).nullable(),
    risk: z.object({
      score: z.int(),
      computed_at: z.date().nullable(),
      contributions: z.array(riskContributionSchema),
    }),
    cases: z.array(z.object({ id: z.guid(), title: untrustedTextSchema })),
    seen: z.boolean(),
  }),
  async handler({ db }, { kind, external_id: id }) {
    const identifier = kind + ':' + id;
    const [row] = await db`select * from identities where kind=${kind} and external_id=${id}`;
    const [profile] = await db<
      { stats: unknown; computed_at: Date }[]
    >`select stats,computed_at from baselines where
   subject_kind=${kind} and subject_id=${id} and metric=${BASELINE_METRIC} and window_name=${BASELINE_WINDOW}`;
    const score = (await riskOfKeys(db, [identifier])).get(identifier);
    const related = await db<{ id: string; title: string }[]>`select id,title from cases where
   status='open' and ${identifier}=any(identity_keys) order by last_alert_at desc limit 10`;
    const found =
      await db`select 1 from events where actor_id=${id} and actor_kind=any(${kind === 'user' ? ['user', 'admin'] : [kind]}::text[]) limit 1`;
    return {
      kind,
      external_id: untrusted(id),
      seen: found.length > 0,
      context: row ? identityFromRow(row) : null,
      baseline: profile
        ? { ...baselineSchema.parse(profile.stats), computed_at: profile.computed_at }
        : null,
      risk: score ?? { score: 0, contributions: [], computed_at: null },
      cases: related.map((r) => ({ id: r.id, title: untrusted(r.title) })),
    };
  },
});
const order = z.enum(['risk', 'updated']);
const position = cursorSchema(
  z.tuple([order, z.string().regex(/^\d{1,9}$/), cursorTimePart, z.guid()])
);
export const identitiesSearch = defineCapability({
  name: 'identities.search',
  title: 'Find application identities',
  description:
    'Browse recorded identities by type, team administrator flag, organisation or name. Sort by last update or by review priority.',
  scope: 'read',
  write: false,
  input: z.strictObject({
    kind: z.enum(IDENTITY_KINDS).optional(),
    team_admin: z.boolean().optional(),
    org_id: z.guid().optional(),
    q: storedTextSchema(1, 200).optional(),
    sort: order.default('updated'),
    limit: pageLimitSchema,
    cursor: position.optional(),
  }),
  output: pageSchema(identitySchema.extend({ risk_score: z.int() })),
  async handler({ db }, input) {
    const { cursor, sort, q } = input;
    if (cursor && cursor[0] !== sort)
      throw new PanoptesError('invalid_input', 'Page order changed.');
    const orderBy = sort === 'risk' ? db`coalesce(r.score,0)` : db`0::int`;
    const rows = await db`
   select i.*,coalesce(r.score,0)::int as risk_score,to_char(i.updated_at at time zone 'UTC',${CURSOR_TIME_FORMAT}) as stamp
    from identities i left join identity_risk r on r.identity_key=i.kind||':'||i.external_id where true
    ${input.kind ? db`and i.kind=${input.kind}` : db``}
    ${input.team_admin !== undefined ? db`and i.team_admin=${input.team_admin}` : db``}
    ${input.org_id ? db`and ${input.org_id}::uuid=any(i.org_ids)` : db``}
    ${q ? db`and (strpos(lower(i.external_id),lower(${q}))>0 or strpos(lower(i.display_name),lower(${q}))>0)` : db``}
    ${cursor ? db`and (${orderBy},i.updated_at,i.id)<(${Number(cursor[1])},${cursor[2]}::timestamptz,${cursor[3]}::uuid)` : db``}
    order by ${orderBy} desc,i.updated_at desc,i.id desc limit ${input.limit + 1}`;
    const results = rows.map((row) => ({
      ...identityFromRow(row),
      ...z.object({ risk_score: z.int(), stamp: z.string() }).parse(row),
    }));
    return pageFrom(
      results,
      input.limit,
      (r) => r,
      (r) => [sort, String(sort === 'risk' ? r.risk_score : 0), r.stamp, r.id]
    );
  },
});
export const identitiesCapabilities = [identitiesSearch, identitiesGet, identitiesUpsert] as const;
