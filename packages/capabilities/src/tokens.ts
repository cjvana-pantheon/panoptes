// API tokens: minting, authentication, and the tokens.create, tokens.list and tokens.revoke
// capabilities.

import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import {
  PanoptesError,
  SCOPES,
  apiTokenSchema,
  ciAccess,
  collectorName,
  serviceScopes,
} from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import {
  CURSOR_TIME_FORMAT,
  type Actor,
  type HandlerCtx,
  cursorSchema,
  cursorTimePart,
  cursorUuidPart,
  defineCapability,
  pageFrom,
  pageLimitSchema,
  pageSchema,
  storedTextSchema,
} from './define.js';

const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
// The largest multiple of the alphabet's length that fits in a byte: bytes from here up are drawn
// again, so every character is equally likely.
const ACCEPT_BELOW = 256 - (256 % ALPHABET.length);

/**
 * `length` characters drawn uniformly from A-Z a-z 0-9, from a cryptographically secure source by
 * rejection sampling, so no character is favoured by modulo bias. `source` is replaceable for tests.
 */
export function randomAlphanumeric(
  length: number,
  source: (size: number) => Uint8Array = (size) => randomBytes(size)
): string {
  let text = '';
  while (text.length < length) {
    const bytes = source(length - text.length);
    if (bytes.length === 0) {
      throw new Error('the random source returned no bytes');
    }
    for (const byte of bytes) {
      if (byte < ACCEPT_BELOW && text.length < length) {
        text += ALPHABET.charAt(byte % ALPHABET.length);
      }
    }
  }
  return text;
}

/** The sha256 of `text`'s UTF-8 bytes, as lowercase hex. Tokens and sign-in links are kept as this. */
export function sha256Hex(text: string): string {
  return createHash('sha256').update(text, 'utf8').digest('hex');
}

/** The format of an API token: `panoptes_`, an 8-character prefix, `_`, then 32 characters. */
export const TOKEN_FORMAT = /^panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}$/;

/**
 * A new API token. `prefix` is its 8-character middle part, which may be shown and stored; `hash`
 * is the sha256 hex of the whole token, the only form of it the platform keeps.
 */
export function mintToken(): { token: string; prefix: string; hash: string } {
  const prefix = randomAlphanumeric(8);
  const token = `panoptes_${prefix}_${randomAlphanumeric(32)}`;
  return { token, prefix, hash: sha256Hex(token) };
}

// One message for every refusal, so a caller cannot tell an unknown token from a revoked one. The
// same error refuses an actor whose token or account stopped being valid after it authenticated
// during account changes, so the message names no particular credential.
const REFUSAL_MESSAGE = 'the credentials are not valid';

function refusal(): PanoptesError {
  return new PanoptesError('unauthenticated', REFUSAL_MESSAGE);
}

const LAST_USED_INTERVAL_MS = 60_000;

const authenticationRowSchema = z.object({
  id: z.guid(),
  token_hash: z.string(),
  scopes: z.array(z.enum(SCOPES)),
  ci: ciAccess.nullable(),
  collector: collectorName.nullable(),
  expires_at: z.date(),
  revoked_at: z.date().nullable(),
  last_used_at: z.date().nullable(),
  owner_account_id: z.guid(),
  prefix: z.string(),
  owner_disabled_at: z.date().nullable(),
});

/**
 * The actor for a presented API token, or `unauthenticated`. Refuses, with one error and message:
 * any string not in the token format (without a database query), an unknown token, a revoked one,
 * an expired one (`now` at or after `expires_at`), and one whose owner account is disabled. Records
 * `last_used_at` at most once a minute per token. The actor carries the token's id, scopes, owner
 * account id and prefix, all from the one row read here.
 */
export async function authenticateToken(db: Sql, presented: string, now: Date): Promise<Actor> {
  if (typeof presented !== 'string' || !TOKEN_FORMAT.test(presented)) {
    throw refusal();
  }
  const hash = sha256Hex(presented);
  const rows = await db`
    select t.id, t.token_hash, t.scopes, t.ci, t.collector, t.expires_at, t.revoked_at, t.last_used_at,
           t.owner_account_id, t.prefix, a.disabled_at as owner_disabled_at
    from api_tokens t
    join accounts a on a.id = t.owner_account_id
    where t.token_hash = ${hash}`;
  if (rows[0] === undefined) {
    throw refusal();
  }
  const row = authenticationRowSchema.parse(rows[0]);
  const stored = Buffer.from(row.token_hash, 'utf8');
  const expected = Buffer.from(hash, 'utf8');
  if (stored.length !== expected.length || !timingSafeEqual(stored, expected)) {
    throw refusal();
  }
  if (
    row.revoked_at !== null ||
    now.getTime() >= row.expires_at.getTime() ||
    row.owner_disabled_at !== null
  ) {
    throw refusal();
  }

  if (
    row.last_used_at === null ||
    now.getTime() - row.last_used_at.getTime() >= LAST_USED_INTERVAL_MS
  ) {
    // The condition is repeated in SQL so that concurrent requests record it once.
    const cutoff = new Date(now.getTime() - LAST_USED_INTERVAL_MS);
    await db`
      update api_tokens set last_used_at = ${now}
      where id = ${row.id} and (last_used_at is null or last_used_at <= ${cutoff})`;
  }
  return {
    kind: 'token',
    id: row.id,
    scopes: [...row.scopes],
    ownerAccountId: row.owner_account_id,
    prefix: row.prefix,
    ...(row.ci ? { ci: row.ci } : {}),
    ...(row.collector ? { collector: row.collector } : {}),
  };
}

const DAY_MS = 86_400_000;

// A token as tokens.list shows it: never its hash.
const tokenSummarySchema = apiTokenSchema
  .omit({ token_hash: true })
  .extend({ owner_name: z.string() });

// A token as tokens.create stores it, before the plaintext is added to the response.
const createdTokenSchema = tokenSummarySchema.pick({
  id: true,
  name: true,
  owner_account_id: true,
  prefix: true,
  scopes: true,
  ci: true,
  collector: true,
  created_at: true,
  expires_at: true,
});

async function administrator({ db, actor }: HandlerCtx) {
  if (actor.kind !== 'account')
    throw new PanoptesError('forbidden', 'Sign in as an administrator.');
  const [account] =
    await db`select id from accounts where id=${actor.id} and role='admin' and disabled_at is null for share`;
  if (!account) throw new PanoptesError('forbidden', 'Administrator access changed.');
  return actor.id;
}

const scopeListSchema = z
  .array(z.enum(serviceScopes))
  .min(1)
  .refine((scopes) => new Set(scopes).size === scopes.length, 'a scope is listed more than once');

export const tokensCreate = defineCapability({
  name: 'tokens.create',
  title: 'Create an API token',
  description:
    'Create a short-lived token for selected operations. Limit it to a report or release source, a single OpenTelemetry service, or custom permissions. The value appears only once.',
  accountOnly: true,
  scope: 'admin',
  write: true,
  // The response holds the plaintext token, which must not reach an MCP transcript.
  mcp: false,
  input: z.strictObject({
    name: storedTextSchema(1, 100),
    scopes: scopeListSchema,
    expires_in_days: z.int().min(1).max(365),
    ci: ciAccess.optional(),
    collector: collectorName.optional(),
  }),
  output: createdTokenSchema.extend({ token: z.string().regex(TOKEN_FORMAT) }),
  async handler(ctx, input) {
    if (input.ci && input.collector)
      throw new PanoptesError('invalid_input', 'Choose one token purpose.');
    if ((input.ci || input.collector) && (input.scopes.length !== 1 || input.scopes[0] !== 'run'))
      throw new PanoptesError(
        'invalid_input',
        'An import or check credential requires exactly the run scope.'
      );
    const ownerId = await administrator(ctx);
    const minted = mintToken();
    const createdAt = ctx.now();
    const expiresAt = new Date(createdAt.getTime() + input.expires_in_days * DAY_MS);
    const rows = await ctx.db`
      insert into api_tokens (name, owner_account_id, prefix, token_hash, scopes, ci, collector, created_at,
                              expires_at)
      values (${input.name}, ${ownerId}, ${minted.prefix}, ${minted.hash}, ${input.scopes},${input.ci ? ctx.db.json(input.ci) : null}, ${input.collector ?? null},
              ${createdAt}, ${expiresAt})
      returning id, name, owner_account_id, prefix, scopes, ci, collector, created_at, expires_at`;
    const created = createdTokenSchema.parse(rows[0]);
    ctx.track('token_created', {
      created_token_id: created.id,
      scopes: [...created.scopes],
      expires_in_days: daysBetween(created.created_at, created.expires_at),
      created_by_token: ctx.actor.kind === 'token',
    });
    return { ...created, token: minted.token };
  },
});

/** Whole and fractional days from `from` to `to`, to two decimal places. */
function daysBetween(from: Date, to: Date): number {
  return Math.round(((to.getTime() - from.getTime()) / DAY_MS) * 100) / 100;
}

// Tokens are listed newest first by (created_at, id); the cursor holds both.
const tokensCursorSchema = cursorSchema(z.tuple([cursorTimePart, cursorUuidPart]));

const tokenListRowSchema = tokenSummarySchema.extend({ created_at_cursor: z.string() });

export const tokensList = defineCapability({
  name: 'tokens.list',
  accountOnly: true,
  title: 'List API tokens',
  description:
    'Lists API tokens, newest first, with name, owner ID and display name, prefix, scopes, and when each was created, ' +
    'expires, was revoked and was last used. Never returns a token or its hash. Admin only.',
  scope: 'admin',
  write: false,
  input: z.strictObject({
    limit: pageLimitSchema,
    cursor: tokensCursorSchema.optional(),
  }),
  output: pageSchema(tokenSummarySchema),
  async handler(ctx, input) {
    const { db } = ctx;
    const rows = await db`
      select t.id, t.name, t.owner_account_id, a.display_name as owner_name, t.prefix, t.scopes,
             t.ci, t.collector, t.created_at, t.expires_at, t.revoked_at, t.last_used_at,
             to_char(t.created_at at time zone 'UTC', ${CURSOR_TIME_FORMAT}) as created_at_cursor
      from api_tokens t join accounts a on a.id = t.owner_account_id
      ${
        input.cursor === undefined
          ? db``
          : db`where (t.created_at, t.id) < (${input.cursor[0]}::timestamptz, ${input.cursor[1]}::uuid)`
      }
      order by t.created_at desc, t.id desc
      limit ${input.limit + 1}`;
    const parsed = rows.map((row) => tokenListRowSchema.parse(row));
    return pageFrom(
      parsed,
      input.limit,
      (row) => tokenSummarySchema.parse(row),
      (row) => [row.created_at_cursor, row.id]
    );
  },
});

export const tokensRevoke = defineCapability({
  name: 'tokens.revoke',
  accountOnly: true,
  title: 'Revoke an API token',
  description:
    'Revokes an API token by id, so it no longer authenticates. Revoking a revoked token changes ' +
    'nothing and returns the time it was first revoked. Admin only.',
  scope: 'admin',
  write: true,
  input: z.strictObject({ id: z.guid() }),
  output: z.object({ id: z.guid(), revoked_at: z.date() }),
  async handler(ctx, input) {
    const now = ctx.now();
    await administrator(ctx);
    // Only a token not yet revoked is changed, so a row back means this call revoked it. Two calls at
    // once: the second waits on the first's row lock, then finds it revoked and reads it below.
    const revoked = await ctx.db<{ id: string; revoked_at: Date; created_at: Date }[]>`
      update api_tokens set revoked_at = ${now}
      where id = ${input.id} and revoked_at is null
      returning id, revoked_at, created_at`;
    const row = revoked[0];
    if (row !== undefined) {
      ctx.track('token_revoked', {
        revoked_token_id: row.id,
        age_days: daysBetween(row.created_at, now),
      });
      return { id: row.id, revoked_at: row.revoked_at };
    }
    // A revoked token is never revoked again or restored, so an unchanged row is a revoked one.
    const earlier = await ctx.db<{ id: string; revoked_at: Date }[]>`
      select id, revoked_at from api_tokens where id = ${input.id} and revoked_at is not null`;
    const existing = earlier[0];
    if (existing === undefined) {
      throw new PanoptesError('not_found', 'no API token has this id');
    }
    return { id: existing.id, revoked_at: existing.revoked_at };
  },
});
