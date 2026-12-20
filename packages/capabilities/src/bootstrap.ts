// The admin bootstrap: how the first admin gets in. `pnpm admin:create` (and the bundled
// `/opt/desk/api/bin/admin-create.js` inside the container image) runs this in-process.
//
// It builds the system actor, so it is not exported from the package root: it is imported as
// `@panoptes/capabilities/bootstrap` (the package's "./bootstrap" export), only by the admin script.

import { PanoptesError, accountSchema } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { z } from 'zod';
import { accountsCreate, accountsCreateSigninLink } from './accounts.js';
import { writeAudit } from './audit.js';
import { type Actor, type Ctx, storedTextSchema } from './define.js';
import { invokeWith } from './invoke.js';
import { hashPassword, validatePasswordPolicy } from './passwords.js';

export { validatePasswordPolicy };

/** A sign-in link issued to an admin account by the platform itself. */
export interface AdminSigninLink {
  account_id: string;
  /** Whether the account was created by this call, rather than found. */
  created: boolean;
  /** The plaintext sign-in token. It must only ever be written to a mode-600 file. */
  signin_token: string;
  expires_at: Date;
}

/** Result of setting a local password on an active admin account by the platform itself. */
export interface AdminPasswordResult {
  account_id: string;
  /** Whether the account was created by this call, rather than found. */
  created: boolean;
  updated_at: Date;
}

/** Result of provisioning an admin account with a local password, a sign-in link, or both. */
export interface AdminAccountResult {
  account_id: string;
  created: boolean;
  password_set: boolean;
  updated_at?: Date;
  signin_token?: string;
  expires_at?: Date;
}

// The capabilities this runs. It goes through invokeWith, so the input checks and the audit rows
// are the same as for any other caller.
const BOOTSTRAP = [accountsCreate, accountsCreateSigninLink];

const existingSchema = accountSchema.pick({ id: true, role: true, disabled_at: true });
const identityInputSchema = z.strictObject({
  email: z.email().max(254),
  display_name: storedTextSchema(1, 200),
});

async function ensureActiveAdmin(
  db: Sql,
  ctx: Ctx,
  input: { email: string; display_name: string }
): Promise<{ accountId: string; created: boolean }> {
  const parsed = identityInputSchema.safeParse(input);
  if (!parsed.success || !parsed.data.display_name.trim()) {
    throw new PanoptesError('invalid_input', 'provide a valid admin email and display name');
  }
  let accountId: string | undefined = await activeAdminId(db, parsed.data.email);
  let created = false;
  if (accountId === undefined) {
    try {
      const account = accountsCreate.output.parse(
        await invokeWith(BOOTSTRAP, ctx, 'accounts.create', { ...parsed.data, role: 'admin' })
      );
      accountId = account.id;
      created = true;
    } catch (error) {
      // Another caller made the account between the lookup and the insert: use it, if it may be.
      if (!(error instanceof PanoptesError) || error.code !== 'conflict') throw error;
      accountId = await activeAdminId(db, parsed.data.email);
      if (accountId === undefined) throw error;
    }
  }
  return { accountId, created };
}

async function storeSystemPassword(
  db: Sql,
  now: () => Date,
  accountId: string,
  passwordHash: string
): Promise<Date> {
  return db.begin(async (tx) => {
    await tx`set local lock_timeout='5s'`;
    const rows = await tx`
      select id, role, disabled_at from accounts where id = ${accountId} for update`;
    const row = rows[0] ? existingSchema.parse(rows[0]) : undefined;
    if (!row || row.role !== 'admin' || row.disabled_at !== null) {
      throw new PanoptesError('conflict', 'account access changed');
    }
    const updatedAt = now();
    await tx`
      insert into account_passwords (account_id, password_hash, updated_at)
      values (${accountId}, ${passwordHash}, ${updatedAt})
      on conflict (account_id) do update
        set password_hash = excluded.password_hash,
            updated_at = excluded.updated_at`;
    await writeAudit(tx, {
      actor: { kind: 'system' },
      capability: 'account.password_set',
      args: { account_id: accountId, source: 'bootstrap' },
      outcome: 'ok',
      errorCode: null,
    });
    return updatedAt;
  });
}

/**
 * Issues a one-time sign-in link for the admin account with `email`, as the `system` actor: the
 * account is created (role admin) when no account has that email, and reused when an active admin
 * account has it, in any letter case. An email that belongs to a member or to a disabled account is
 * refused as a `conflict`: the account is not promoted or re-enabled, and no link is issued. Input
 * the account schema refuses is `invalid_input`. Every write is audited with the system actor.
 *
 * The system actor is built here, in-process; this must only ever be called by code that runs
 * without a request (the admin script).
 */
export async function issueAdminSigninLink(
  db: Sql,
  now: () => Date,
  input: { email: string; display_name: string }
): Promise<AdminSigninLink> {
  const actor: Actor = { kind: 'system' };
  const ctx: Ctx = { db, actor, now };
  const { accountId, created } = await ensureActiveAdmin(db, ctx, input);
  const link = accountsCreateSigninLink.output.parse(
    await invokeWith(BOOTSTRAP, ctx, 'accounts.create_signin_link', { account_id: accountId })
  );
  return {
    account_id: link.account_id,
    created,
    signin_token: link.signin_token,
    expires_at: link.expires_at,
  };
}

/**
 * Creates or reuses an active admin account (never promoting a member or re-enabling a disabled
 * account) and sets its local scrypt password, auditing as the `system` actor.
 */
export async function setAdminPassword(
  db: Sql,
  now: () => Date,
  input: { email: string; display_name: string; password: string }
): Promise<AdminPasswordResult> {
  validatePasswordPolicy(input.password);
  const passwordHash = await hashPassword(input.password);
  const actor: Actor = { kind: 'system' };
  const ctx: Ctx = { db, actor, now };
  const { accountId, created } = await ensureActiveAdmin(db, ctx, {
    email: input.email,
    display_name: input.display_name,
  });
  const updatedAt = await storeSystemPassword(db, now, accountId, passwordHash);
  return { account_id: accountId, created, updated_at: updatedAt };
}

/**
 * Creates or reuses an active admin account and optionally sets a local password and/or issues
 * a one-time sign-in link, auditing every write as the `system` actor.
 */
export async function issueAdminAccount(
  db: Sql,
  now: () => Date,
  input: {
    email: string;
    display_name: string;
    password?: string;
    issueSigninLink?: boolean;
  }
): Promise<AdminAccountResult> {
  const wantsPassword = input.password !== undefined;
  const wantsLink = input.issueSigninLink === true;
  if (!wantsPassword && !wantsLink) {
    throw new PanoptesError('invalid_input', 'provide a password, request a sign-in link, or both');
  }
  const passwordHash = wantsPassword ? await hashPassword(input.password!) : undefined;
  const actor: Actor = { kind: 'system' };
  const ctx: Ctx = { db, actor, now };
  const { accountId, created } = await ensureActiveAdmin(db, ctx, {
    email: input.email,
    display_name: input.display_name,
  });

  let updatedAt: Date | undefined;
  if (passwordHash !== undefined) {
    updatedAt = await storeSystemPassword(db, now, accountId, passwordHash);
  }

  let signinToken: string | undefined;
  let expiresAt: Date | undefined;
  if (wantsLink) {
    const link = accountsCreateSigninLink.output.parse(
      await invokeWith(BOOTSTRAP, ctx, 'accounts.create_signin_link', { account_id: accountId })
    );
    signinToken = link.signin_token;
    expiresAt = link.expires_at;
  }

  return {
    account_id: accountId,
    created,
    password_set: passwordHash !== undefined,
    ...(updatedAt !== undefined && { updated_at: updatedAt }),
    ...(signinToken !== undefined && { signin_token: signinToken }),
    ...(expiresAt !== undefined && { expires_at: expiresAt }),
  };
}

/**
 * The id of the account with `email` when it is an active admin, undefined when no account has
 * it, and a `conflict` when one does but may not be used.
 */
async function activeAdminId(db: Sql, email: string): Promise<string | undefined> {
  // email is citext, so this compares without regard to letter case.
  const rows = await db`select id, role, disabled_at from accounts where email = ${email}::citext`;
  if (rows[0] === undefined) return undefined;
  const existing = existingSchema.parse(rows[0]);
  if (existing.role !== 'admin') {
    throw new PanoptesError(
      'conflict',
      'an account with this email exists and is not an admin; it is not promoted'
    );
  }
  if (existing.disabled_at !== null) {
    throw new PanoptesError('conflict', 'the account with this email is disabled');
  }
  return existing.id;
}
