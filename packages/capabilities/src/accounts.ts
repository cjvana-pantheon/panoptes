// Accounts: the scopes a role grants, and the accounts.create, accounts.create_signin_link,
// and accounts.reset_credentials capabilities.

import {
  ACCOUNT_ROLES,
  type AccountRole,
  PanoptesError,
  type Scope,
  accountSchema,
} from '@panoptes/core';
import { z } from 'zod';
import { defineCapability, storedTextSchema } from './define.js';
import { randomAlphanumeric, sha256Hex } from './tokens.js';
import { type HandlerCtx } from './define.js';

// Coordinate every new sign-in link with role changes, suspensions and other
// link issuers. Keep the lock order identical to people.update.
async function lockAdmin(ctx: HandlerCtx, target?: string) {
  const actor = ctx.actor;
  if (actor.kind === 'token')
    throw new PanoptesError('forbidden', 'a signed-in administrator is required');
  if (actor.kind === 'system' && !target) return;
  const id = actor.kind === 'account' ? actor.id : null;
  const rows = await ctx.db<
    { id: string; role: string; disabled_at: Date | null }[]
  >`select id,role,disabled_at from accounts
 where id in (${id},${target ?? null}) order by id for update`;
  if (id && !rows.some((row) => row.id === id && row.role === 'admin' && row.disabled_at === null))
    throw new PanoptesError('forbidden', 'administrator access changed');
  if (!target) return;
  const row = rows.find((r) => r.id === target);
  if (!row) throw new PanoptesError('not_found', 'no account has this id');
  if (row.disabled_at || (actor.kind === 'system' && row.role !== 'admin'))
    throw new PanoptesError('conflict', 'account access changed');
}

/**
 * The scopes an account session holds, from the account's role: an admin holds `admin` (which
 * implies every other scope), a member `read`, `triage` and `run`. The REST face uses this for
 * every session, so the decision is made here once.
 */
export function scopesForRole(role: AccountRole): Scope[] {
  switch (role) {
    case 'admin':
      return ['admin'];
    case 'member':
      return ['read', 'triage', 'run'];
  }
}

export const accountsCreate = defineCapability({
  name: 'accounts.create',
  mcp: false,
  title: 'Create an account',
  description:
    'Creates a named account for a person on your team, with an email address, a display ' +
    'name and a role (admin or member). The email is stored in lower case and must not already be ' +
    'in use. Admin only.',
  scope: 'admin',
  accountOnly: true,
  write: true,
  input: z.strictObject({
    email: z.email().max(254),
    display_name: storedTextSchema(1, 200),
    role: z.enum(ACCOUNT_ROLES),
  }),
  output: accountSchema,
  async handler(ctx, input) {
    await lockAdmin(ctx);
    if (!input.display_name.trim())
      throw new PanoptesError('invalid_input', 'give the person a name');
    // email is citext with a unique index, so any letter case of an address in use conflicts.
    const rows = await ctx.db`
      insert into accounts (email, display_name, role, created_at)
      values (${input.email.toLowerCase()}, ${input.display_name}, ${input.role}, ${ctx.now()})
      on conflict (email) do nothing
      returning id, email::text as email, display_name, role, created_at, disabled_at`;
    if (rows[0] === undefined) {
      throw new PanoptesError('conflict', 'an account with this email already exists');
    }
    const account = accountSchema.parse(rows[0]);
    ctx.track('account_created', { account_id: account.id, role: account.role });
    return account;
  },
});

/** The format of a one-time sign-in token: `pansl_` then 32 characters. */
export const SIGNIN_TOKEN_FORMAT = /^pansl_[A-Za-z0-9]{32}$/;

const SIGNIN_LINK_LIFETIME_MS = 15 * 60_000;

export const accountsCreateSigninLink = defineCapability({
  name: 'accounts.create_signin_link',
  title: 'Create a sign-in link',
  description:
    'Creates a one-time sign-in token for an active account, valid for 15 minutes, and returns it. ' +
    'The token appears in this response only; the platform keeps just its hash. Admin only.',
  scope: 'admin',
  accountOnly: true,
  write: true,
  // The response holds the plaintext sign-in token, which must not reach an MCP transcript.
  mcp: false,
  input: z.strictObject({ account_id: z.guid() }),
  output: z.object({
    account_id: z.guid(),
    signin_token: z.string().regex(SIGNIN_TOKEN_FORMAT),
    expires_at: z.date(),
  }),
  async handler(ctx, input) {
    await lockAdmin(ctx, input.account_id);
    await ctx.db`update signin_links set used_at=${ctx.now()} where account_id=${input.account_id} and used_at is null`;
    const signinToken = `pansl_${randomAlphanumeric(32)}`;
    const expiresAt = new Date(ctx.now().getTime() + SIGNIN_LINK_LIFETIME_MS);
    await ctx.db`
      insert into signin_links (account_id, token_hash, expires_at)
      values (${input.account_id}, ${sha256Hex(signinToken)}, ${expiresAt})`;
    // Only an admin (the capability's scope) or the platform itself reaches this point.
    ctx.track('signin_link_issued', {
      for_account_id: input.account_id,
      issued_by: ctx.actor.kind === 'system' ? 'system' : 'admin',
    });
    return { account_id: input.account_id, signin_token: signinToken, expires_at: expiresAt };
  },
});

export const accountsResetCredentials = defineCapability({
  name: 'accounts.reset_credentials',
  title: 'Reset local credentials',
  description:
    'Clears a user account local password and/or registered WebAuthn passkeys, removes pending ' +
    'WebAuthn challenges, and revokes active sessions. Admin only.',
  scope: 'admin',
  accountOnly: true,
  write: true,
  mcp: false,
  input: z
    .strictObject({
      account_id: z.guid(),
      clear_password: z.boolean().default(false),
      clear_passkeys: z.boolean().default(false),
    })
    .refine((value) => value.clear_password || value.clear_passkeys, {
      message: 'choose clear_password, clear_passkeys, or both',
    }),
  output: z.object({
    account_id: z.guid(),
    password_cleared: z.boolean(),
    passkeys_cleared: z.int().min(0),
    sessions_revoked: z.int().min(0),
  }),
  async handler(ctx, input) {
    if (ctx.actor.kind !== 'account') {
      throw new PanoptesError('forbidden', 'a signed-in administrator is required');
    }
    const actorId = ctx.actor.id;
    // Lock acting admin and target in sorted id order, matching lockAdmin and people.update.
    const locked = await ctx.db<{ id: string; role: string; disabled_at: Date | null }[]>`
      select id, role, disabled_at from accounts
      where id in (${actorId}, ${input.account_id})
      order by id for update`;
    const admin = locked.find((row) => row.id === actorId);
    if (!admin || admin.role !== 'admin' || admin.disabled_at !== null) {
      throw new PanoptesError('forbidden', 'administrator access changed');
    }
    const target = locked.find((row) => row.id === input.account_id);
    if (!target) {
      throw new PanoptesError('not_found', 'no account has this id');
    }
    let passwordCleared = false;
    if (input.clear_password) {
      const removed = await ctx.db<{ account_id: string }[]>`
        delete from account_passwords where account_id = ${target.id} returning account_id`;
      passwordCleared = removed.length > 0;
    }
    let passkeysCleared = 0;
    if (input.clear_passkeys) {
      const removed = await ctx.db<{ id: string }[]>`
        delete from account_passkeys where account_id = ${target.id} returning id`;
      passkeysCleared = removed.length;
    }
    await ctx.db`delete from webauthn_challenges where account_id = ${target.id}`;
    const revokedSessions = await ctx.db<{ id: string }[]>`
      delete from sessions where account_id = ${target.id} returning id`;
    return {
      account_id: target.id,
      password_cleared: passwordCleared,
      passkeys_cleared: passkeysCleared,
      sessions_revoked: revokedSessions.length,
    };
  },
});
