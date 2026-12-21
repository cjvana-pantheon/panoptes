import { randomUUID } from 'node:crypto';
import { PanoptesError } from '@panoptes/core';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { issueAdminAccount, setAdminPassword } from './bootstrap.js';
import { invoke } from './index.js';
import { hashPassword, validatePasswordPolicy, verifyPassword } from './passwords.js';

const VALID_PASSWORD = 'northwind-ledger-correct-horse-2026!';

describe('password policy and scrypt hashing', () => {
  it('enforces length, non-blank, non-identical, and NUL-free policy rules', () => {
    expect(() => validatePasswordPolicy(VALID_PASSWORD)).not.toThrow();
    expect(() => validatePasswordPolicy('a'.repeat(11) + 'b')).not.toThrow();
    expect(() => validatePasswordPolicy('a'.repeat(127) + 'b')).not.toThrow();

    for (const invalid of [
      '',
      'short12345!',
      'a'.repeat(129),
      '            ',
      '\t\n  \r\n   \t\t\t',
      'a'.repeat(16),
      '1'.repeat(24),
      'valid-pass' + String.fromCharCode(0) + '12345',
    ]) {
      expect(() => validatePasswordPolicy(invalid)).toThrow(PanoptesError);
    }
  });

  it('hashes with scrypt N=32768, r=8, p=1 and verifies in constant time including null fallback', async () => {
    const hash1 = await hashPassword(VALID_PASSWORD);
    const hash2 = await hashPassword(VALID_PASSWORD);
    expect(hash1).toMatch(/^scrypt\$32768\$8\$1\$[A-Za-z0-9_-]{22}\$[A-Za-z0-9_-]{86}$/);
    expect(hash2).not.toBe(hash1);

    expect(await verifyPassword(VALID_PASSWORD, hash1)).toBe(true);
    expect(await verifyPassword(VALID_PASSWORD + 'x', hash1)).toBe(false);
    expect(await verifyPassword(VALID_PASSWORD, null)).toBe(false);
    expect(await verifyPassword(VALID_PASSWORD, 'not-a-valid-hash')).toBe(false);
    expect(await verifyPassword(VALID_PASSWORD, 'scrypt$1024$8$1$aaaa$bbbb')).toBe(false);
    expect(await verifyPassword(VALID_PASSWORD, 'scrypt$1048576$8$1$aaaa$bbbb')).toBe(false);
  });
});

describe('bootstrap admin password and accounts.reset_credentials', () => {
  it('creates/reuses active admin with scrypt password, refuses member/disabled, and audits cleanly', () =>
    withRuntimeTestDb(async (db) => {
      const now = () => new Date('2026-12-20T12:00:00Z');
      const first = await setAdminPassword(db, now, {
        email: 'Operator@Acme.Example',
        display_name: 'Acme Admin',
        password: VALID_PASSWORD,
      });
      expect(first.created).toBe(true);

      const [pwRow] = await db<{ password_hash: string }[]>`
        select password_hash from account_passwords where account_id = ${first.account_id}`;
      expect(pwRow).toBeDefined();
      expect(await verifyPassword(VALID_PASSWORD, pwRow!.password_hash)).toBe(true);

      // Reuses existing active admin case-insensitively and updates password + issues link.
      const nextPassword = 'acme-rotated-passphrase-2026!';
      const second = await issueAdminAccount(db, now, {
        email: 'operator@acme.example',
        display_name: 'Acme Admin',
        password: nextPassword,
        issueSigninLink: true,
      });
      expect(second.created).toBe(false);
      expect(second.account_id).toBe(first.account_id);
      expect(second.password_set).toBe(true);
      expect(second.signin_token).toMatch(/^pansl_[A-Za-z0-9]{32}$/);

      const [updatedPw] = await db<{ password_hash: string }[]>`
        select password_hash from account_passwords where account_id = ${first.account_id}`;
      expect(await verifyPassword(nextPassword, updatedPw!.password_hash)).toBe(true);
      expect(await verifyPassword(VALID_PASSWORD, updatedPw!.password_hash)).toBe(false);

      // Audit entries exist under system actor and NEVER contain plaintext passwords.
      const audits = await db<{ capability: string; actor_kind: string; args: unknown }[]>`
        select capability, actor_kind, args from audit_log where capability = 'account.password_set'`;
      expect(audits).toHaveLength(2);
      for (const row of audits) {
        expect(row.actor_kind).toBe('system');
        const text = JSON.stringify(row.args);
        expect(text).not.toContain(VALID_PASSWORD);
        expect(text).not.toContain(nextPassword);
      }

      // Refuses to promote a member or re-enable a disabled admin.
      const memberId = randomUUID();
      await db`
        insert into accounts (id, email, display_name, role)
        values (${memberId}, 'member@acme.example', 'Acme Member', 'member')`;
      await expect(
        setAdminPassword(db, now, {
          email: 'member@acme.example',
          display_name: 'Acme Member',
          password: VALID_PASSWORD,
        })
      ).rejects.toMatchObject({ code: 'conflict' });

      await db`update accounts set disabled_at = ${now()} where id = ${first.account_id}`;
      await expect(
        setAdminPassword(db, now, {
          email: 'operator@acme.example',
          display_name: 'Acme Admin',
          password: VALID_PASSWORD,
        })
      ).rejects.toMatchObject({ code: 'conflict' });
    }));

  it('resets local credentials via accounts.reset_credentials and clears challenges on people.update', () =>
    withRuntimeTestDb(async (db) => {
      const now = () => new Date('2026-12-20T12:00:00Z');
      const adminId = randomUUID();
      const targetId = randomUUID();
      await db`
        insert into accounts (id, email, display_name, role) values
          (${adminId}, 'admin@acme.example', 'Admin User', 'admin'),
          (${targetId}, 'target@acme.example', 'Target User', 'member')`;
      const hash = await hashPassword(VALID_PASSWORD);
      await db`insert into account_passwords (account_id, password_hash) values (${targetId}, ${hash})`;
      await db`
        insert into account_passkeys (account_id, credential_id, public_key_spki, algorithm, label)
        values (${targetId}, 'cred_reset_test_1', ${Buffer.alloc(44, 5)}, -8, 'YubiKey')`;
      await db`
        insert into webauthn_challenges (challenge, kind, account_id, expires_at)
        values (${'r'.repeat(43)}, 'register', ${targetId}, ${new Date(now().getTime() + 300_000)})`;
      await db`
        insert into sessions (account_id, token_hash, expires_at)
        values (${targetId}, ${'s'.repeat(64)}, ${new Date(now().getTime() + 3600_000)})`;

      const adminActor = { kind: 'account' as const, id: adminId, scopes: ['admin' as const] };
      const memberActor = {
        kind: 'account' as const,
        id: targetId,
        scopes: ['read' as const, 'triage' as const, 'run' as const],
      };

      // Member and bearer tokens are forbidden; omitting both clear flags is invalid_input.
      await expect(
        invoke({ db, actor: memberActor, now }, 'accounts.reset_credentials', {
          account_id: targetId,
          clear_password: true,
        })
      ).rejects.toMatchObject({ code: 'forbidden' });

      await expect(
        invoke({ db, actor: adminActor, now }, 'accounts.reset_credentials', {
          account_id: targetId,
          clear_password: false,
          clear_passkeys: false,
        })
      ).rejects.toMatchObject({ code: 'invalid_input' });

      const result = await invoke({ db, actor: adminActor, now }, 'accounts.reset_credentials', {
        account_id: targetId,
        clear_password: true,
        clear_passkeys: true,
      });
      expect(result).toEqual({
        account_id: targetId,
        password_cleared: true,
        passkeys_cleared: 1,
        sessions_revoked: 1,
      });

      expect(await db`select 1 from account_passwords where account_id = ${targetId}`).toHaveLength(
        0
      );
      expect(await db`select 1 from account_passkeys where account_id = ${targetId}`).toHaveLength(
        0
      );
      expect(
        await db`select 1 from webauthn_challenges where account_id = ${targetId}`
      ).toHaveLength(0);
      expect(await db`select 1 from sessions where account_id = ${targetId}`).toHaveLength(0);

      // Suspending via people.update also clears any pending webauthn_challenges.
      await db`
        insert into webauthn_challenges (challenge, kind, account_id, expires_at)
        values (${'w'.repeat(43)}, 'register', ${targetId}, ${new Date(now().getTime() + 300_000)})`;
      await invoke({ db, actor: adminActor, now }, 'people.update', {
        id: targetId,
        was_role: 'member',
        was_active: true,
        operation: 'suspend',
      });
      expect(
        await db`select 1 from webauthn_challenges where account_id = ${targetId}`
      ).toHaveLength(0);
    }));
});
