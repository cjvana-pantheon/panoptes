// A session is local to this desk. Only its hash is persisted, and the role comes from
// the active account on each request. Login, rotation and auditing commit together.
import { createHash, randomBytes } from 'node:crypto';
import {
  SIGNIN_TOKEN_FORMAT,
  auditSessionEvent,
  revokeAccountCredentials,
  scopesForRole,
  verifyPassword,
  writeAudit,
} from '@panoptes/capabilities';
import { ACCOUNT_ROLES, type AccountRole } from '@panoptes/core';
import type { Sql, TransactionSql } from '@panoptes/db';
import { z } from 'zod';
import type { AccessIdentity } from './cloudflare-access.js';
import type { OidcIdentity } from './oidc.js';

export const cookieName = 'panoptes_session';
export const lifetimeSeconds = 12 * 60 * 60;
const digest = (value: string) => createHash('sha256').update(value).digest('hex');
const cookieValue = z.string().regex(/^[a-zA-Z0-9_-]{43}$/);
const profile = z.object({
  id: z.guid(),
  display_name: z.string(),
  email: z.string(),
  role: z.enum(ACCOUNT_ROLES),
});
const active = profile.extend({ session_id: z.guid(), last_seen_at: z.date() });

export async function signIn(
  db: Sql,
  now: () => Date,
  input: string,
  previous: string | undefined,
  peer: string
) {
  if (!SIGNIN_TOKEN_FORMAT.test(input)) return null;
  const hash = digest(input);
  return db.begin(async (tx) => {
    // Link issuance and access changes lock the account first. After a wait, a second
    // statement rechecks the link with a fresh snapshot and the current clock.
    await tx`set local lock_timeout='5s'`;
    const [owner] = await tx`select a.id,a.display_name,a.email::text,a.role
      from signin_links l join accounts a on a.id=l.account_id
      where l.token_hash=${hash} and l.used_at is null and a.disabled_at is null
      for update of a`;
    if (!owner) return null;
    const account = profile.parse(owner);
    const time = now();
    const [claimed] = await tx`update signin_links set used_at=${time}
      where token_hash=${hash} and account_id=${account.id} and used_at is null
        and expires_at>${time} returning id`;
    if (!claimed) return null;
    const expires = new Date(time.getTime() + lifetimeSeconds * 1000);
    const value = await issue(tx, account.id, previous, peer, time, expires);
    return { value, account };
  });
}

// Verifies an email + local password without holding DB locks during scrypt, then rechecks
// account status and password hash under a row lock before issuing the session cookie.
export async function signInWithPassword(
  db: Sql,
  now: () => Date,
  email: string,
  password: string,
  previous: string | undefined,
  peer: string
) {
  const normalizedEmail = email.trim();
  if (!normalizedEmail || normalizedEmail.length > 254) {
    await verifyPassword(password, null);
    return null;
  }
  const [candidate] = await db<
    { id: string; disabled_at: Date | null; password_hash: string | null }[]
  >`
    select a.id, a.disabled_at, p.password_hash
    from accounts a
    left join account_passwords p on p.account_id = a.id
    where a.email = ${normalizedEmail}::citext`;
  const storedHash = candidate && candidate.disabled_at === null ? candidate.password_hash : null;
  const verified = await verifyPassword(password, storedHash);
  if (!verified || !candidate || candidate.disabled_at !== null || storedHash === null) {
    return null;
  }
  return db.begin(async (tx) => {
    await tx`set local lock_timeout='5s'`;
    const [owner] = await tx<
      {
        id: string;
        display_name: string;
        email: string;
        role: AccountRole;
        password_hash: string;
      }[]
    >`
      select a.id, a.display_name, a.email::text as email, a.role, p.password_hash
      from accounts a
      join account_passwords p on p.account_id = a.id
      where a.id = ${candidate.id} and a.disabled_at is null
      for update of a`;
    if (!owner || owner.password_hash !== storedHash) return null;
    const account = profile.parse(owner);
    const time = now();
    const expires = new Date(time.getTime() + lifetimeSeconds * 1000);
    const value = await issue(tx, account.id, previous, peer, time, expires);
    return { value, account };
  });
}

// Issues a session inside an existing transaction after passkey cryptographic verification.
export async function issuePasskeySession(
  tx: TransactionSql,
  now: () => Date,
  accountId: string,
  previous: string | undefined,
  peer: string
) {
  await tx`set local lock_timeout='5s'`;
  const [owner] = await tx`
    select id, display_name, email::text as email, role
    from accounts
    where id = ${accountId} and disabled_at is null
    for update`;
  if (!owner) return null;
  const account = profile.parse(owner);
  const time = now();
  const expires = new Date(time.getTime() + lifetimeSeconds * 1000);
  const value = await issue(tx, account.id, previous, peer, time, expires);
  return { value, account };
}

export async function signInWithPasskey(
  db: Sql,
  now: () => Date,
  accountId: string,
  previous: string | undefined,
  peer: string
) {
  return db.begin((tx) => issuePasskeySession(tx, now, accountId, previous, peer));
}

async function issue(
  tx: TransactionSql,
  accountId: string,
  previous: string | undefined,
  peer: string,
  time: Date,
  expires: Date,
  subjectHash: string | null = null
) {
  if (previous && cookieValue.safeParse(previous).success)
    await tx`delete from sessions where token_hash=${digest(previous)}`;
  const value = randomBytes(32).toString('base64url');
  await tx`insert into sessions(account_id,token_hash,created_at,last_seen_at,expires_at,access_subject_hash)
    values(${accountId},${digest(value)},${time},${time},${expires},${subjectHash})`;
  await auditSessionEvent(tx, 'signin', accountId, peer);
  return value;
}

// Only a verified identity and an already provisioned desk account can start a
// session. The upstream assertion stays in memory for the current request only.
export async function signInWithAccess(
  db: Sql,
  now: () => Date,
  identity: AccessIdentity,
  previous: string | undefined,
  peer: string
) {
  const subjectHash = digest(identity.subject);
  const hasTrustworthyIat = identity.hasIssuedAt !== false;
  return db.begin(async (tx) => {
    await tx`set local lock_timeout='5s'`;
    const [owner] = await tx`select id,display_name,email::text,role from accounts
      where email=${identity.email}::citext and disabled_at is null
        and (access_valid_after is null or (${hasTrustworthyIat} and access_valid_after<${identity.issuedAt}))
      for update`;
    if (!owner) return null;
    const account = profile.parse(owner);
    const [existing] =
      previous && cookieValue.safeParse(previous).success
        ? await tx<{ expires_at: Date }[]>`select expires_at from sessions
            where token_hash=${digest(previous)} and account_id=${account.id}
              and access_subject_hash=${subjectHash} for update`
        : [];
    // Sample time after both locks. Reloads cannot extend a session or produce
    // another sign-in event. A shorter assertion also shortens the stored grant.
    const time = now();
    if (!(identity.issuedAt <= time && identity.expiresAt > time)) return null;
    const reuse = existing && existing.expires_at > time;
    const expires = new Date(
      Math.min(
        identity.expiresAt.getTime(),
        reuse ? existing.expires_at.getTime() : time.getTime() + lifetimeSeconds * 1000
      )
    );
    const maxAge = Math.floor((expires.getTime() - time.getTime()) / 1000);
    if (maxAge < 1) return null;
    if (reuse && previous) {
      if (expires < existing.expires_at)
        await tx`update sessions set expires_at=${expires} where token_hash=${digest(previous)}`;
      return { value: previous, account, maxAge };
    }
    const value = await issue(tx, account.id, previous, peer, time, expires, subjectHash);
    return { value, account, maxAge };
  });
}

// Upsert or resolve an active Panoptes account from a verified OIDC ID token and issue
// a standard local session cookie. Suspended accounts are always refused, and when
// autoProvision is false (existing_accounts trust mode), unknown emails are refused
// without creating an account.
export async function signInWithOidc(
  db: Sql,
  now: () => Date,
  identity: OidcIdentity,
  previous: string | undefined,
  peer: string
) {
  return db.begin(async (tx) => {
    await tx`set local lock_timeout='5s'`;
    // Serialize account creation for the same normalized email without locking unrelated accounts.
    await tx`select pg_advisory_xact_lock(hashtextextended('oidc-account:' || lower(${identity.email}), 17))`;
    if (identity.role === 'member') {
      // Serialize potential admin demotions so concurrent sign-ins cannot demote the last admin.
      await tx`select pg_advisory_xact_lock(hashtextextended('accounts.admin_role', 0))`;
    }
    const [existing] = await tx<
      {
        id: string;
        display_name: string;
        email: string;
        role: AccountRole;
        disabled_at: Date | null;
      }[]
    >`select id,display_name,email::text,role,disabled_at from accounts
      where email=${identity.email}::citext for update`;

    const time = now();
    let account: z.infer<typeof profile>;
    if (existing) {
      if (existing.disabled_at !== null) return null;
      const desiredRole = identity.role ?? existing.role;
      if (desiredRole !== existing.role) {
        let canDemote = true;
        if (existing.role === 'admin' && desiredRole !== 'admin') {
          const [otherAdmin] = await tx<{ id: string }[]>`
            select id from accounts
            where role = 'admin' and disabled_at is null and id <> ${existing.id}
            limit 1`;
          if (!otherAdmin) {
            canDemote = false;
          }
        }
        if (canDemote) {
          const [updated] = await tx`update accounts set role=${desiredRole}
            where id=${existing.id} returning id,display_name,email::text,role`;
          account = profile.parse(updated);
          // The same loss of access as a change in Team access. A sign-in without a groups claim
          // does not prove that a group was removed, so it changes only the role.
          const demoted = existing.role === 'admin';
          const revokes = demoted && identity.hasGroupsClaim === true;
          const revoked = revokes ? await revokeAccountCredentials(tx, existing.id, time) : 0;
          await writeAudit(tx, {
            actor: { kind: 'system' },
            capability: 'people.update',
            args: {
              source: 'oidc',
              account_id: existing.id,
              from_role: existing.role,
              to_role: desiredRole,
              ...(demoted && { tokens_revoked: revoked }),
              ...(demoted && !revokes && { reason: 'no_groups_claim' }),
            },
            outcome: 'ok',
            errorCode: null,
          });
        } else {
          account = profile.parse(existing);
          await writeAudit(tx, {
            actor: { kind: 'system' },
            capability: 'people.update',
            args: {
              source: 'oidc',
              account_id: existing.id,
              from_role: existing.role,
              to_role: desiredRole,
              reason: 'preserved_last_admin',
            },
            outcome: 'denied',
            errorCode: 'conflict',
          });
        }
      } else {
        account = profile.parse(existing);
      }
    } else {
      if (identity.autoProvision === false) return null;
      const initialRole: AccountRole = identity.role ?? 'member';
      const [created] = await tx`insert into accounts(email,display_name,role,created_at)
        values(${identity.email.toLowerCase()},${identity.displayName},${initialRole},${time})
        returning id,display_name,email::text,role`;
      account = profile.parse(created);
      await writeAudit(tx, {
        actor: { kind: 'system' },
        capability: 'accounts.create',
        args: { source: 'oidc', role: initialRole },
        outcome: 'ok',
        errorCode: null,
      });
    }

    const expires = new Date(time.getTime() + lifetimeSeconds * 1000);
    const value = await issue(tx, account.id, previous, peer, time, expires);
    return { value, account };
  });
}

export async function accountFor(db: Sql, time: Date, value: string, identity?: AccessIdentity) {
  if (!cookieValue.safeParse(value).success) return null;
  if (identity && !(identity.issuedAt <= time && identity.expiresAt > time)) return null;
  const hasTrustworthyIat = identity?.hasIssuedAt !== false;
  const binding = identity
    ? db`s.access_subject_hash=${digest(identity.subject)} and a.email=${identity.email}::citext
          and (a.access_valid_after is null or (${hasTrustworthyIat} and a.access_valid_after<${identity.issuedAt}))`
    : db`s.access_subject_hash is null`;
  const [record] =
    await db`select a.id,a.display_name,a.email::text,a.role,s.id as session_id,s.last_seen_at
    from sessions s join accounts a on s.account_id=a.id where s.token_hash=${digest(value)}
    and a.disabled_at is null and s.expires_at>${time} and ${binding}`;
  if (!record) return null;
  const { session_id, last_seen_at, ...account } = active.parse(record);
  const threshold = new Date(time.getTime() - 60_000);
  if (last_seen_at <= threshold)
    await db`update sessions set last_seen_at=${time} where id=${session_id} and last_seen_at<=${threshold}`;
  const actor = { kind: 'account' as const, id: account.id, scopes: scopesForRole(account.role) };
  return { account, actor, session_id };
}

export async function signOut(
  db: Sql,
  session: NonNullable<Awaited<ReturnType<typeof accountFor>>>,
  peer: string
) {
  await db.begin(async (tx) => {
    const removed =
      await tx`delete from sessions where id=${session.session_id} and account_id=${session.account.id} returning id`;
    if (removed.length) await auditSessionEvent(tx, 'signout', session.account.id, peer);
  });
}
