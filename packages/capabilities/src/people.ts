import { ACCOUNT_ROLES, PanoptesError, accountSchema } from '@panoptes/core';
import type { TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import { defineCapability, storedTextSchema } from './define.js';

/**
 * Ends the long-lived credentials an account holds: API tokens with the desktop grants among them,
 * unused sign-in links, pending passkey challenges and the runner pairing. Lock the account row
 * first, and use the same transaction as the access change. Returns the number of tokens revoked.
 */
export async function revokeAccountCredentials(
  db: TransactionSql,
  accountId: string,
  clock: Date
): Promise<number> {
  await db`delete from webauthn_challenges where account_id=${accountId}`;
  await db`update signin_links set used_at=${clock} where account_id=${accountId} and used_at is null`;
  const revoked =
    await db`update api_tokens set revoked_at=${clock} where owner_account_id=${accountId} and revoked_at is null returning id`;
  await db`update investigator_preferences set enabled=false,paired_id=null,checked_at=null,runner_state=null,revision=revision+1 where account_id=${accountId}`;
  return revoked.length;
}

const peopleList = defineCapability({
  name: 'people.list',
  title: 'Manage team access',
  description:
    'Lists team accounts, their current roles and active sessions for a signed-in administrator.',
  scope: 'admin',
  write: false,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    search: storedTextSchema(0, 254).default(''),
    after: z.guid().optional(),
  }),
  output: z.object({
    items: z.array(accountSchema.extend({ sessions: z.int(), keys: z.int() })),
    more: z.boolean(),
  }),
  async handler({ db, now }, input) {
    const clock = now();
    const rows =
      await db`select a.id,a.display_name,a.email::text as email,a.created_at,a.disabled_at,a.role,
 (select count(*)::int from sessions s where s.account_id=a.id and s.expires_at>${clock}) as sessions,
 (select count(*)::int from api_tokens t where t.owner_account_id=a.id and t.revoked_at is null and t.expires_at>${clock}) as keys
 from accounts a where strpos(lower(a.display_name||' '||a.email::text),lower(${input.search.trim()}))>0
 ${input.after ? db`and a.id>${input.after}` : db``}
 order by a.id limit 26`;
    const item = accountSchema.extend({ sessions: z.int(), keys: z.int() });
    return { items: rows.slice(0, 25).map((r) => item.parse(r)), more: rows.length > 25 };
  },
});
const peopleUpdate = defineCapability({
  name: 'people.update',
  title: 'Change team access',
  description:
    'Updates an account after a fresh role and status check. Changing a role or suspending access revokes sign-in links, sessions and API keys, including desktop grants.',
  scope: 'admin',
  write: true,
  accountOnly: true,
  mcp: false,
  input: z.strictObject({
    id: z.guid(),
    was_role: z.enum(ACCOUNT_ROLES),
    was_active: z.boolean(),
    operation: z.enum(['admin', 'member', 'suspend', 'restore', 'revoke']),
  }),
  output: z.object({ id: z.guid(), active: z.boolean(), role: z.enum(ACCOUNT_ROLES) }),
  async handler({ db, actor, now }, input) {
    if (actor.kind !== 'account' || actor.id === input.id)
      throw new PanoptesError('forbidden', 'another administrator must make this change');
    const rows =
      await db`select id,role,disabled_at from accounts where id in (${actor.id},${input.id}) order by id for update`;
    const accounts = rows.map((r) =>
      accountSchema.pick({ id: true, role: true, disabled_at: true }).parse(r)
    );
    const admin = accounts.find((a) => a.id === actor.id);
    if (!admin || admin.disabled_at || admin.role !== 'admin')
      throw new PanoptesError('forbidden', 'the administrator account changed');
    const target = accounts.find((a) => a.id === input.id);
    if (!target) throw new PanoptesError('not_found', 'account unavailable');
    const active = !target.disabled_at;
    const op = input.operation;
    if (
      target.role !== input.was_role ||
      input.was_active !== active ||
      op === target.role ||
      !active !== (op === 'restore')
    )
      throw new PanoptesError('conflict', 'reload the current account');
    const role = op === 'admin' || op === 'member' ? op : target.role;
    // Read the clock after acquiring the locks so a concurrent sign-in cannot
    // renew from an assertion issued while the change was waiting to commit.
    const clock = now();
    await db`update accounts set role=${role},disabled_at=${op === 'suspend' ? clock : null},
      access_valid_after=greatest(access_valid_after,${clock}) where id=${target.id}`;
    await db`delete from sessions where account_id=${target.id}`;
    await revokeAccountCredentials(db, target.id, clock);
    return { id: target.id, active: op !== 'suspend', role };
  },
});
export const peopleCapabilities = [peopleList, peopleUpdate] as const;
