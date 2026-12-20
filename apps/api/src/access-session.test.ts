import { createHash, randomUUID } from 'node:crypto';
import { invoke } from '@panoptes/capabilities';
import { issueAdminSigninLink } from '@panoptes/capabilities/bootstrap';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { expect, it, vi } from 'vitest';
import type { AccessIdentity } from './cloudflare-access.js';
import { accountFor, lifetimeSeconds, signIn, signInWithAccess, signOut } from './session.js';

const at = (seconds: number) => new Date(Date.UTC(2026, 0, 1) + seconds * 1000);
const peer = 'local-fixture';
const operator: AccessIdentity = {
  email: 'operator@example.test',
  subject: 'fixture-operator',
  issuedAt: at(0),
  expiresAt: at(3600),
};
const owner = { ...operator, email: 'owner@example.test', subject: 'fixture-owner' };

async function add(db: Sql, identity: AccessIdentity, role: 'member' | 'admin') {
  const id = randomUUID();
  await db`insert into accounts (id,email,display_name,role)
    values (${id},${identity.email.toUpperCase()},'Test user',${role})`;
  return id;
}

function granted<T>(result: T | null) {
  if (!result) throw new Error('Expected a test session.');
  return result;
}

it('requires an existing, active matching account and never promotes a member', () =>
  withRuntimeTestDb(async (db) => {
    const open = () => signInWithAccess(db, () => at(1), operator, undefined, peer);
    expect(await open()).toBeNull();
    expect(await db`select id from accounts`).toHaveLength(0);
    const id = await add(db, operator, 'member');
    const first = granted(await open());
    expect(first.account).toMatchObject({ id, role: 'member' });
    const user = granted(await accountFor(db, at(2), first.value, operator));
    expect(user.actor).toEqual({ id, kind: 'account', scopes: ['read', 'triage', 'run'] });
    await db`update accounts set disabled_at=${at(3)} where id=${id}`;
    expect(await accountFor(db, at(4), first.value, operator)).toBeNull();
    expect(await open()).toBeNull();
    expect(await db`select id from sessions`).toHaveLength(1);
  }));

it('reuses the same grant without extending its lifetime or recording a second sign-in', () =>
  withRuntimeTestDb(async (db) => {
    const id = await add(db, owner, 'admin');
    const long = { ...owner, expiresAt: at(lifetimeSeconds * 2) };
    const first = granted(await signInWithAccess(db, () => at(1), long, undefined, peer));
    expect(first.maxAge).toBe(lifetimeSeconds);
    const reload = granted(await signInWithAccess(db, () => at(61), long, first.value, peer));
    expect(reload.value === first.value).toBe(true);
    expect(reload.maxAge).toBe(lifetimeSeconds - 60);
    const short = granted(await signInWithAccess(db, () => at(62), owner, first.value, peer));
    expect(short.maxAge).toBe(3600 - 62);
    const rows = await db`select access_subject_hash,expires_at,account_id from sessions`;
    expect([...rows]).toEqual([
      {
        account_id: id,
        expires_at: at(3600),
        access_subject_hash: createHash('sha256').update(owner.subject).digest('hex'),
      },
    ]);
    const log = await db`select actor_id,capability,args from audit_log`;
    expect([...log]).toEqual([
      { actor_id: id, capability: 'auth.signin', args: { address: peer } },
    ]);
    expect(await accountFor(db, at(3600), first.value, long)).toBeNull();
    const fresh = granted(await signInWithAccess(db, () => at(3600), long, first.value, peer));
    expect(fresh.value !== first.value).toBe(true);
    expect(await db`select id from sessions`).toHaveLength(1);
  }));

it('binds the cookie to both claims and rotates it when a different operator signs in', () =>
  withRuntimeTestDb(async (db) => {
    await add(db, owner, 'admin');
    const member = await add(db, operator, 'member');
    const first = granted(await signInWithAccess(db, () => at(0), owner, undefined, peer));
    const read = (identity: AccessIdentity) => accountFor(db, at(1), first.value, identity);
    expect(await read({ ...owner, subject: operator.subject })).toBeNull();
    expect(await read({ ...owner, email: operator.email })).toBeNull();
    expect(await read({ ...owner, expiresAt: at(1) })).toBeNull();
    expect(await read({ ...owner, issuedAt: at(2) })).toBeNull();
    const next = granted(await signInWithAccess(db, () => at(2), operator, first.value, peer));
    expect(next.value !== first.value).toBe(true);
    expect(next.account.id).toBe(member);
    expect(await accountFor(db, at(3), first.value, owner)).toBeNull();
    expect(await accountFor(db, at(3), next.value, owner)).toBeNull();
    const current = granted(await accountFor(db, at(3), next.value, operator));
    await signOut(db, current, peer);
    expect(await accountFor(db, at(3), next.value, operator)).toBeNull();
    expect(await db`select id from audit_log where capability='auth.signin'`).toHaveLength(2);
    expect(await db`select id from audit_log where capability='auth.signout'`).toHaveLength(1);
  }));

it('preserves link sign-in and keeps the two session modes separate', () =>
  withRuntimeTestDb(async (db) => {
    const now = () => at(0);
    const link = () => issueAdminSigninLink(db, now, { email: owner.email, display_name: 'Owner' });
    const local = granted(await signIn(db, now, (await link()).signin_token, undefined, peer));
    expect(await accountFor(db, now(), local.value, owner)).toBeNull();
    expect((await accountFor(db, now(), local.value))?.account.role).toBe('admin');
    const shared = granted(await signInWithAccess(db, now, owner, local.value, peer));
    expect(await accountFor(db, now(), local.value)).toBeNull();
    expect(await accountFor(db, now(), shared.value)).toBeNull();
    const again = granted(await signIn(db, now, (await link()).signin_token, shared.value, peer));
    expect(await accountFor(db, now(), shared.value, owner)).toBeNull();
    expect((await accountFor(db, now(), again.value))?.account.id).toBe(shared.account.id);
  }));

it('requires a fresh assertion after revocation, role change, suspension and restoration', () =>
  withRuntimeTestDb(async (db) => {
    await add(db, owner, 'admin');
    const id = await add(db, operator, 'member');
    const admin = granted(await signInWithAccess(db, () => at(0), owner, undefined, peer));
    const { actor } = granted(await accountFor(db, at(0), admin.value, owner));
    let time = 1;
    let role = 'member';
    let active = true;
    const now = () => at(time);
    const change = async (operation: string) => {
      await invoke({ db, actor, now }, 'people.update', {
        id,
        was_role: role,
        was_active: active,
        operation,
      });
      if (operation === 'admin') role = 'admin';
      active = operation !== 'suspend';
    };
    const open = (issue: number) =>
      signInWithAccess(db, now, { ...operator, issuedAt: at(issue) }, undefined, peer);
    let current = granted(await open(0));
    for (const operation of ['revoke', 'admin', 'suspend', 'restore']) {
      time += 2;
      await change(operation);
      expect(await accountFor(db, now(), current.value, operator)).toBeNull();
      expect(await open(time - 1)).toBeNull();
      expect(await open(time)).toBeNull();
      time++;
      if (!active) {
        expect(await open(time)).toBeNull();
        continue;
      }
      current = granted(await open(time));
      expect(current.account.role).toBe(role);
      expect(await accountFor(db, now(), current.value, operator)).toBeNull();
      expect(
        (await accountFor(db, now(), current.value, { ...operator, issuedAt: now() }))?.actor.id
      ).toBe(id);
    }
    const localLink = await issueAdminSigninLink(db, now, {
      email: operator.email,
      display_name: 'Operator',
    });
    expect((await signIn(db, now, localLink.signin_token, undefined, peer))?.account.id).toBe(id);
  }));

it('refuses an assertion that expires while the account is locked', () =>
  withRuntimeTestDb(async (db, admin) => {
    await add(db, operator, 'member');
    let time = 0;
    const { pending } = await admin.begin(async (tx) => {
      await tx`lock table accounts in access exclusive mode`;
      const pending = signInWithAccess(db, () => at(time), operator, undefined, peer);
      await vi.waitFor(
        async () => {
          const locks = await db`select pid from pg_locks where relation='accounts'::regclass
          and not granted and database=(select oid from pg_database where datname=current_database())`;
          expect(locks.length).toBeGreaterThan(0);
        },
        { timeout: 2500 }
      );
      time = 3600;
      return { pending };
    });
    expect(await pending).toBeNull();
    expect(await db`select id from sessions`).toHaveLength(0);
    expect(await db`select id from audit_log`).toHaveLength(0);
  }));

it('fails closed after access_valid_after revocation when an assertion lacks a trustworthy iat (AWS ALB)', () =>
  withRuntimeTestDb(async (db) => {
    const id = await add(db, operator, 'member');
    const noIatIdentity: AccessIdentity = {
      ...operator,
      issuedAt: at(-86_400),
      hasIssuedAt: false,
    };
    // Before any revocation (access_valid_after is null), a missing-iat ALB assertion works.
    const opened = granted(
      await signInWithAccess(db, () => at(10), noIatIdentity, undefined, peer)
    );
    expect((await accountFor(db, at(11), opened.value, noIatIdentity))?.actor.id).toBe(id);

    // Once access_valid_after is stamped, missing-iat assertions fail closed on BOTH signIn and accountFor,
    // even if issuedAt were artificially newer than access_valid_after.
    await db`update accounts set access_valid_after = ${at(12)} where id = ${id}`;
    expect(await accountFor(db, at(13), opened.value, noIatIdentity)).toBeNull();
    expect(
      await signInWithAccess(
        db,
        () => at(13),
        { ...noIatIdentity, issuedAt: at(13) },
        undefined,
        peer
      )
    ).toBeNull();

    // A fresh assertion WITH trustworthy iat newer than access_valid_after succeeds again.
    const freshWithIat: AccessIdentity = {
      ...operator,
      issuedAt: at(14),
      hasIssuedAt: true,
    };
    const reopened = granted(
      await signInWithAccess(db, () => at(15), freshWithIat, undefined, peer)
    );
    expect((await accountFor(db, at(16), reopened.value, freshWithIat))?.actor.id).toBe(id);
  }));
