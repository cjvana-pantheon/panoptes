import { createHash } from 'node:crypto';
import {
  PanoptesError,
  RUNNER_STATES,
  limitsSchema,
  pairingSchema,
  settingsSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability, type HandlerCtx } from './define.js';

const stale = () => new PanoptesError('conflict', 'reload to see the latest settings');
function owner({ actor }: HandlerCtx) {
  if (actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'sign in to manage personal usage');
  return actor.id;
}

export function runner({ actor }: HandlerCtx) {
  if (actor.kind !== 'token' || actor.scopes.length !== 1 || actor.scopes[0] !== 'investigate')
    throw new PanoptesError('forbidden', 'a paired investigator is required');
  return actor;
}

async function lock(ctx: HandlerCtx, account: string) {
  await ctx.db`select pg_advisory_xact_lock(hashtextextended('investigator.'||${account}::text,0))`;
}

const settingsRow = z.object({
  ...settingsSchema.shape,
  revision: z.int(),
  paired_id: z.guid().nullable(),
});

export async function allowance(ctx: HandlerCtx) {
  const actor = runner(ctx);
  const id = actor.ownerAccountId;
  const { db } = ctx;
  const now = ctx.now();
  await lock(ctx, id);
  const [pref] =
    await db`select p.* from investigator_preferences p join api_tokens t on t.id=p.paired_id
  join accounts a on a.id=t.owner_account_id
  where p.account_id=${id} and t.owner_account_id=p.account_id and t.id=${actor.id} and t.revoked_at is null
   and t.expires_at>${now} and a.disabled_at is null for update of p,t`;
  if (!pref) throw new PanoptesError('forbidden', 'this computer is not connected');
  const settings = settingsRow.parse(pref);
  const [info] =
    await db`select count(*)::int as attempts from investigator_runs r join api_tokens t on r.runner_id=t.id
 where t.owner_account_id=${id} and r.started_at>${now}::timestamptz-interval '24 hours'`;
  return {
    ...settings,
    available: settings.enabled && Number(info?.attempts) < settings.attempt_limit,
  };
}

const limits = defineCapability({
  name: 'investigator.limits',
  title: 'View personal usage',
  description:
    'Your rolling 24-hour usage, connection health, preferences and draft limits across paired computers. This operation excludes ChatGPT account details. Codex keeps sign-in state in a separate local profile.',
  scope: 'read',
  accountOnly: true,
  mcp: false,
  write: false,
  input: z.strictObject({}),
  output: limitsSchema,
  async handler(ctx) {
    const id = owner(ctx);
    const { db } = ctx;
    const now = ctx.now();
    const [row] = await db<
      Record<string, unknown>[]
    >`select p.*,t.expires_at,t.revoked_at from investigator_preferences p left join api_tokens t on p.paired_id=t.id and t.owner_account_id=p.account_id where p.account_id=${id}`;
    const [stats] = await db<
      Record<string, unknown>[]
    >`select count(*)::int as attempts,coalesce(sum(coalesce(input_tokens,0)+coalesce(output_tokens,0)),0)::bigint as tokens,
 coalesce(bool_or(r.outcome='running' and i.state='claimed' and i.claimed_by='investigator:'||r.id::text and i.lease_expires_at>=${now}),false) as pending
 from investigator_runs r join api_tokens t on r.runner_id=t.id join analysis_items i on r.item_id=i.id
 where t.owner_account_id=${id} and r.started_at>${now}::timestamptz-interval '24 hours'`;
    const linked = Boolean(
      row?.paired_id &&
      row.revoked_at === null &&
      row.expires_at instanceof Date &&
      row.expires_at > now
    );
    const live =
      linked &&
      row?.checked_at instanceof Date &&
      row.checked_at.getTime() >= now.getTime() - 180000;
    return limitsSchema.parse({
      attempts: Number(stats?.attempts),
      tokens: Number(stats?.tokens),
      pending: stats?.pending,
      enabled: linked && row?.enabled === true,
      attempt_limit: row?.attempt_limit ?? 5,
      reserve_percent: row?.reserve_percent ?? 25,
      revision: row?.revision ?? 0,
      linked,
      runner_state: live ? row?.runner_state : null,
    });
  },
});

const configure = defineCapability({
  name: 'investigator.configure',
  title: 'Change personal usage',
  description:
    'Sign in to pair this computer, change your limits, pause new work, or revoke the grant. Pairing requires enabled=false. Reconnecting replaces the previous computer and new drafts stay paused until you enable them separately. A draft already sent can still finish after pausing.',
  scope: 'triage',
  mcp: false,
  accountOnly: true,
  write: true,
  input: settingsSchema
    .extend({
      revision: z.int().nonnegative().max(2_147_483_647),
      pair: pairingSchema.optional(),
      disconnect: z.boolean().optional(),
    })
    .refine((x) => !(x.disconnect && (x.pair || x.enabled)))
    .refine((x) => !(x.pair && x.enabled), {
      path: ['enabled'],
      message: 'Pair with drafts paused, then enable them separately.',
    }),
  output: z.object({ revision: z.int() }),
  async handler(ctx, input) {
    const { db } = ctx;
    const id = owner(ctx);
    const now = ctx.now();
    await lock(ctx, id);
    const [row] =
      await db`select * from investigator_preferences where account_id=${id} for update`;
    const current = row ? settingsRow.parse(row) : null;
    if ((current?.revision ?? 0) !== input.revision) throw stale();
    let paired = current?.paired_id ?? null;
    if ((input.pair || input.disconnect) && paired) {
      await db`update api_tokens set revoked_at=${now} where id=${paired} and owner_account_id=${id} and scopes=array['investigate'] and revoked_at is null`;
      paired = null;
    }
    if (input.pair) {
      const { fingerprint, prefix, pairing_code } = input.pair;
      const code = createHash('sha256').update(fingerprint).digest('hex').slice(0, 6).toUpperCase();
      if (code !== pairing_code)
        throw new PanoptesError('invalid_input', 'check the confirmation code on your computer');
      const [created] =
        await db`insert into api_tokens (owner_account_id,name,prefix,token_hash,scopes,created_at,expires_at)
 values (${id},'Local Codex investigator',${prefix},${fingerprint},array['investigate'],${now},${now}::timestamptz+interval '30 days')
 on conflict do nothing returning id`;
      if (!created) throw stale();
      paired = z.guid().parse(created.id);
    }
    if (input.enabled) {
      if (!paired) throw new PanoptesError('invalid_input', 'connect your computer first');
      const [live] =
        await db`select id from api_tokens where id=${paired} and owner_account_id=${id} and revoked_at is null and expires_at>${now} and scopes=array['investigate'] for update`;
      if (!live) throw stale();
    }
    const revision = input.revision + 1;
    await db`insert into investigator_preferences(account_id,paired_id,enabled,attempt_limit,reserve_percent,revision)
 values(${id},${paired},${input.enabled},${input.attempt_limit},${input.reserve_percent},${revision})
 on conflict(account_id) do update set paired_id=excluded.paired_id,enabled=excluded.enabled,
 attempt_limit=excluded.attempt_limit,reserve_percent=excluded.reserve_percent,revision=excluded.revision,
 checked_at=case when excluded.paired_id=investigator_preferences.paired_id then investigator_preferences.checked_at end,
 runner_state=case when excluded.paired_id=investigator_preferences.paired_id then investigator_preferences.runner_state end`;
    return { revision };
  },
});

const sync = defineCapability({
  name: 'investigator.sync',
  title: 'Read runner limits',
  description:
    'A paired workstation checks its usage settings and records its availability. Plan percentages stay local.',
  scope: 'investigate',
  mcp: false,
  write: true,
  auditOk: 'never',
  input: z.strictObject({ state: z.enum(RUNNER_STATES) }),
  output: z.object({ revision: z.int(), available: z.boolean(), reserve_percent: z.int() }),
  async handler(ctx, input) {
    const actor = runner(ctx);
    const pref = await allowance(ctx);
    await ctx.db`update investigator_preferences set checked_at=${ctx.now()},runner_state=${input.state} where paired_id=${actor.id}`;
    return {
      revision: pref.revision,
      available: pref.available,
      reserve_percent: pref.reserve_percent,
    };
  },
});
export const investigatorControls = [limits, configure, sync] as const;
