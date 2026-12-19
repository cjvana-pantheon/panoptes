// The admin bootstrap: how the first admin gets in. `pnpm admin:create` runs this in-process.
//
// It builds the system actor, so it is not exported from the package root: it is imported as
// `@panoptes/capabilities/bootstrap` (the package's "./bootstrap" export), only by the admin script.

import { PanoptesError, accountSchema } from '@panoptes/core';
import type { Sql } from '@panoptes/db';
import { accountsCreate, accountsCreateSigninLink } from './accounts.js';
import type { Actor, Ctx } from './define.js';
import { invokeWith } from './invoke.js';

/** A sign-in link issued to an admin account by the platform itself. */
export interface AdminSigninLink {
  account_id: string;
  /** Whether the account was created by this call, rather than found. */
  created: boolean;
  /** The plaintext sign-in token. It must only ever be written to a mode-600 file. */
  signin_token: string;
  expires_at: Date;
}

// The capabilities this runs. It goes through invokeWith, so the input checks and the audit rows
// are the same as for any other caller.
const BOOTSTRAP = [accountsCreate, accountsCreateSigninLink];

const existingSchema = accountSchema.pick({ id: true, role: true, disabled_at: true });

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

  let accountId: string | undefined = await activeAdminId(db, input.email);
  let created = false;
  if (accountId === undefined) {
    try {
      const account = accountsCreate.output.parse(
        await invokeWith(BOOTSTRAP, ctx, 'accounts.create', { ...input, role: 'admin' })
      );
      accountId = account.id;
      created = true;
    } catch (error) {
      // Another caller made the account between the lookup and the insert: use it, if it may be.
      if (!(error instanceof PanoptesError) || error.code !== 'conflict') throw error;
      accountId = await activeAdminId(db, input.email);
      if (accountId === undefined) throw error;
    }
  }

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
