// Hosted configuration baseline and drift capabilities: declare expected
// provider settings (such as Ops CSP headers or Supabase Auth posture) and read
// the latest drift check recorded by the opt-in drift.hosted scanner engine.

import { isIP } from 'node:net';
import {
  PanoptesError,
  HOSTED_PROVIDERS,
  IDENTIFIER_PATTERN,
  hostedBaselineFromRow,
  hostedBaselineSchema,
  hostedDriftCheckFromRow,
  hostedDriftCheckSchema,
} from '@panoptes/core';
import { z } from 'zod';
import {
  type HandlerCtx,
  cursorSchema,
  defineCapability,
  identifierSchema,
  jsonObjectSchema,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

/**
 * Validates an HTTPS baseline target URL: forbids credentials, fragments, IP
 * literals and local/internal suffixes so no unsafe destination is stored.
 */
export function isSafeBaselineUrl(value: string): boolean {
  if (value.length === 0 || value.length > 2000) return false;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return false;
  }
  if (
    url.protocol !== 'https:' ||
    (url.port !== '' && url.port !== '443') ||
    url.username !== '' ||
    url.password !== '' ||
    url.hash !== ''
  ) {
    return false;
  }
  const host = url.hostname.toLowerCase().replace(/\.$/, '');
  const unbracketed = host.startsWith('[') && host.endsWith(']') ? host.slice(1, -1) : host;
  if (
    unbracketed === '' ||
    !unbracketed.includes('.') ||
    isIP(unbracketed) !== 0 ||
    unbracketed.endsWith('.local') ||
    unbracketed.endsWith('.internal') ||
    unbracketed.endsWith('.localhost') ||
    unbracketed.endsWith('.home.arpa')
  ) {
    return false;
  }
  return true;
}

const baselineWithCheckSchema = hostedBaselineSchema.extend({
  latest_check: hostedDriftCheckSchema.nullable(),
});

const baselinesCursorSchema = cursorSchema(
  z.tuple([
    z.enum(HOSTED_PROVIDERS),
    storedTextSchema(1, 300).refine((value) => IDENTIFIER_PATTERN.test(value)),
  ])
);

async function requireActiveAdmin(ctx: HandlerCtx): Promise<string> {
  if (ctx.actor.kind !== 'account' || !ctx.actor.scopes.includes('admin')) {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  const [account] = await ctx.db<{ id: string; role: string }[]>`
    select id, role from accounts where id = ${ctx.actor.id} and disabled_at is null for share`;
  if (!account || account.role !== 'admin') {
    throw new PanoptesError('forbidden', 'An active administrator account is required.');
  }
  return account.id;
}

export const hostedBaselinesList = defineCapability({
  name: 'hosted.baselines_list',
  title: 'List hosted config baselines',
  description:
    'Lists declarative hosted configuration baselines (Supabase Auth, Netlify headers including Ops CSP, Cloudflare Access, Stripe webhooks and GitHub branch protection) together with each baseline latest drift check result. Expected objects and observed drift details are returned as untrusted text.',
  scope: 'read',
  write: false,
  repeatableRead: true,
  input: z.strictObject({
    provider: z.enum(HOSTED_PROVIDERS).optional(),
    enabled: z.boolean().optional(),
    limit: pageLimitSchema,
    cursor: baselinesCursorSchema.optional(),
  }),
  output: pageSchema(baselineWithCheckSchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select b.*,
             c.id as check_id,
             c.status as check_status,
             c.diffs as check_diffs,
             c.observed as check_observed,
             c.error as check_error,
             c.checked_at as check_checked_at
      from hosted_baselines b
      left join lateral (
        select id, status, diffs, observed, error, checked_at
        from hosted_drift_checks
        where baseline_id = b.id
        order by checked_at desc, id desc
        limit 1
      ) c on true
      where true
        ${input.provider === undefined ? db`` : db`and b.provider = ${input.provider}`}
        ${input.enabled === undefined ? db`` : db`and b.enabled = ${input.enabled}`}
        ${
          input.cursor === undefined
            ? db``
            : db`and (b.provider, b.target_key) > (${input.cursor[0]}, ${input.cursor[1]})`
        }
      order by b.provider, b.target_key
      limit ${input.limit + 1}`;
    return pageFrom(
      rows,
      input.limit,
      (row) => {
        const rec: Record<string, unknown> = row;
        const baseline = hostedBaselineFromRow(rec);
        const latestCheck =
          rec.check_id === null || rec.check_id === undefined
            ? null
            : hostedDriftCheckFromRow({
                id: rec.check_id,
                baseline_id: baseline.id,
                provider: baseline.provider,
                target_key: baseline.target_key,
                status: rec.check_status,
                diffs: rec.check_diffs,
                observed: rec.check_observed,
                error: rec.check_error,
                checked_at: rec.check_checked_at,
              });
        return baselineWithCheckSchema.parse({ ...baseline, latest_check: latestCheck });
      },
      (row) => {
        const baseline = hostedBaselineFromRow(row);
        return [baseline.provider, baseline.target_key];
      }
    );
  },
});

export const hostedBaselineSet = defineCapability({
  name: 'hosted.baseline_set',
  title: 'Set a hosted config baseline',
  description:
    'Creates or updates a declarative hosted configuration baseline for a provider target. Target URLs must use HTTPS with a public hostname and no credentials. Nothing contacts external providers during this call; the opt-in drift.hosted scanner evaluates enabled baselines when enabled and allowlisted.',
  scope: 'admin',
  accountOnly: true,
  mcp: false,
  write: true,
  input: z.strictObject({
    provider: z.enum(HOSTED_PROVIDERS),
    target_key: identifierSchema,
    target_url: storedTextSchema(1, 2000)
      .refine(isSafeBaselineUrl, 'Use an HTTPS URL on a public hostname without credentials.')
      .nullable()
      .optional(),
    expected: jsonObjectSchema,
    enabled: z.boolean().default(true),
    asset_key: identifierSchema.nullable().optional(),
  }),
  output: z.object({
    baseline: hostedBaselineSchema,
    created: z.boolean(),
  }),
  async handler(ctx, input) {
    const adminId = await requireActiveAdmin(ctx);
    const { db } = ctx;
    const now = ctx.now();
    const [saved] = await db`
      insert into hosted_baselines
        (provider, target_key, target_url, expected, enabled, asset_key, updated_by, created_at, updated_at)
      values
        (${input.provider}, ${input.target_key}, ${input.target_url ?? null}, ${db.json(input.expected)},
         ${input.enabled}, ${input.asset_key ?? null}, ${adminId}, ${now}, ${now})
      on conflict (provider, target_key) do update set
        target_url = ${input.target_url === undefined ? db`hosted_baselines.target_url` : db`${input.target_url}`},
        expected = excluded.expected,
        enabled = excluded.enabled,
        asset_key = ${input.asset_key === undefined ? db`hosted_baselines.asset_key` : db`${input.asset_key}`},
        updated_by = excluded.updated_by,
        updated_at = excluded.updated_at
      returning *, (xmax = 0) as created`;
    if (!saved) throw new PanoptesError('internal', 'Failed to store hosted baseline.');
    return {
      baseline: hostedBaselineFromRow(saved),
      created: z.object({ created: z.boolean() }).parse(saved).created,
    };
  },
});

export const hostedCapabilities = [hostedBaselinesList, hostedBaselineSet] as const;
