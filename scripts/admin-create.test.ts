import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { Readable } from 'node:stream';
import { verifyPassword } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { adminCreate, parseAdminCreateArgs, readPasswordFile } from './admin-create.js';

const VALID_PW = 'northwind-bootstrap-secret-2026!';

describe('admin-create CLI argument and secret-file validation', () => {
  const baseEnv = { PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:pw@127.0.0.1:55432/db' };

  it('parses --out, --password-stdin, --password-file, and rejects --password argv secrets', () => {
    const parsedOut = parseAdminCreateArgs(
      ['--email', 'admin@example.com', '--name', 'Admin', '--out', 'a.signin'],
      baseEnv
    );
    expect(parsedOut.email).toBe('admin@example.com');
    expect(parsedOut.name).toBe('Admin');
    expect(parsedOut.out).toMatch(/a\.signin$/);

    expect(
      parseAdminCreateArgs(
        ['--email', 'admin@example.com', '--name', 'Admin', '--password-stdin'],
        baseEnv
      )
    ).toMatchObject({
      email: 'admin@example.com',
      name: 'Admin',
      passwordStdin: true,
    });

    const parsedFile = parseAdminCreateArgs(
      ['--email', 'admin@example.com', '--name', 'Admin', '--password-file', 'pw.txt'],
      baseEnv
    );
    expect(parsedFile.email).toBe('admin@example.com');
    expect(parsedFile.name).toBe('Admin');
    expect(parsedFile.passwordFile).toMatch(/pw\.txt$/);

    // Rejects missing output/password mode, conflicting flags, and unsafe --password argv flag.
    expect(() =>
      parseAdminCreateArgs(['--email', 'admin@example.com', '--name', 'Admin'], baseEnv)
    ).toThrow('usage:');
    expect(() =>
      parseAdminCreateArgs(
        [
          '--email',
          'admin@example.com',
          '--name',
          'Admin',
          '--password-stdin',
          '--password-file',
          'pw.txt',
        ],
        baseEnv
      )
    ).toThrow('not both');
    expect(() =>
      parseAdminCreateArgs(
        ['--email', 'admin@example.com', '--name', 'Admin', '--password', VALID_PW],
        baseEnv
      )
    ).toThrow();
    expect(() =>
      parseAdminCreateArgs(
        ['--email', 'admin@example.com', '--name', 'Admin', '--password-stdin'],
        {}
      )
    ).toThrow('PANOPTES_APP_DATABASE_URL');
  });

  it('enforces restricted permissions and symlink boundaries on --password-file', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'panoptes-admin-pw-'));
    try {
      const okFile = join(dir, 'ok.pw');
      await writeFile(okFile, VALID_PW + '\r\n', { mode: 0o600 });
      await chmod(okFile, 0o600);
      expect(readPasswordFile(okFile)).toBe(VALID_PW);

      const roFile = join(dir, 'ro.pw');
      await writeFile(roFile, VALID_PW + '\n', { mode: 0o400 });
      await chmod(roFile, 0o400);
      expect(readPasswordFile(roFile)).toBe(VALID_PW);

      if (process.platform !== 'win32') {
        const groupRead = join(dir, 'k8s.pw');
        await writeFile(groupRead, VALID_PW, { mode: 0o440 });
        await chmod(groupRead, 0o440);
        expect(readPasswordFile(groupRead)).toBe(VALID_PW);

        const worldRead = join(dir, 'world.pw');
        await writeFile(worldRead, VALID_PW, { mode: 0o644 });
        await chmod(worldRead, 0o644);
        expect(() => readPasswordFile(worldRead)).toThrow('world-readable');

        const groupWrite = join(dir, 'gwrite.pw');
        await writeFile(groupWrite, VALID_PW, { mode: 0o660 });
        await chmod(groupWrite, 0o660);
        expect(() => readPasswordFile(groupWrite)).toThrow('world-readable');
      }

      // Arbitrary symlink rejected; Kubernetes projected ..data/<key> symlink allowed.
      const escapeLink = join(dir, 'escape.pw');
      await symlink(okFile, escapeLink);
      expect(() => readPasswordFile(escapeLink)).toThrow('--password-file');

      const k8sDir = join(dir, 'k8s-secret');
      const dataLeaf = join(k8sDir, '..2026_12_20_12_00_00.12345');
      await mkdir(dataLeaf, { recursive: true });
      await writeFile(join(dataLeaf, 'admin-pw'), VALID_PW + '\n', { mode: 0o440 });
      await chmod(join(dataLeaf, 'admin-pw'), 0o440);
      await symlink('..2026_12_20_12_00_00.12345', join(k8sDir, '..data'));
      await symlink('..data/admin-pw', join(k8sDir, 'admin-pw'));
      expect(readPasswordFile(join(k8sDir, 'admin-pw'))).toBe(VALID_PW);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('adminCreate execution against PostgreSQL 17', () => {
  it('supports legacy --out, --password-stdin, --password-file, and combined modes safely', () =>
    withRuntimeTestDb(async (db, _owner, url) => {
      const dir = await mkdtemp(join(tmpdir(), 'panoptes-admin-create-'));
      try {
        // 1. --password-stdin without --out creates admin and hashes password.
        const first = await adminCreate({
          email: 'admin@acme.example',
          name: 'Platform Admin',
          passwordStdin: true,
          stdin: Readable.from([VALID_PW + '\n']),
          databaseUrl: url,
          publicUrl: 'http://127.0.0.1:58080',
        });
        expect(first.created).toBe(true);
        expect(first.password_set).toBe(true);
        expect(first.out).toBeUndefined();

        const [pw1] = await db<{ password_hash: string }[]>`
          select password_hash from account_passwords where account_id = ${first.account_id}`;
        expect(await verifyPassword(VALID_PW, pw1?.password_hash ?? null)).toBe(true);

        // 2. --password-file + --out rotates password on existing admin AND writes mode-600 link.
        const pwFile = join(dir, 'new-admin.pw');
        const rotatedPw = 'northwind-rotated-admin-pass-2026!';
        await writeFile(pwFile, rotatedPw + '\n', { mode: 0o600 });
        await chmod(pwFile, 0o600);
        const linkFile = join(dir, 'admin.signin');
        const second = await adminCreate({
          email: 'ADMIN@ACME.EXAMPLE',
          name: 'Platform Admin',
          passwordFile: pwFile,
          out: linkFile,
          databaseUrl: url,
          publicUrl: 'https://panoptes.example.com',
        });
        expect(second.created).toBe(false);
        expect(second.account_id).toBe(first.account_id);
        expect(second.password_set).toBe(true);
        expect(second.out).toBe(linkFile);

        const [pw2] = await db<{ password_hash: string }[]>`
          select password_hash from account_passwords where account_id = ${first.account_id}`;
        expect(await verifyPassword(rotatedPw, pw2?.password_hash ?? null)).toBe(true);
        const linkText = (await readFile(linkFile, 'utf8')).trim();
        expect(linkText).toMatch(
          /^https:\/\/panoptes\.example\.com\/signin\?token=pansl_[A-Za-z0-9]{32}$/
        );
        if (process.platform !== 'win32') {
          expect((await stat(linkFile)).mode & 0o777).toBe(0o600);
        }

        // Refuses to overwrite existing --out file.
        await expect(
          adminCreate({
            email: 'admin@acme.example',
            name: 'Platform Admin',
            out: linkFile,
            databaseUrl: url,
            publicUrl: 'https://panoptes.example.com',
          })
        ).rejects.toThrow('already exists');

        // Refuses to promote a member and cleans up newly created --out on failure.
        await db`
          insert into accounts (email, display_name, role)
          values ('member@acme.example', 'Member', 'member')`;
        const failedLink = join(dir, 'member.signin');
        await expect(
          adminCreate({
            email: 'member@acme.example',
            name: 'Member',
            passwordStdin: true,
            stdin: Readable.from([VALID_PW]),
            out: failedLink,
            databaseUrl: url,
            publicUrl: 'https://panoptes.example.com',
          })
        ).rejects.toMatchObject({ code: 'conflict' });
        await expect(stat(failedLink)).rejects.toMatchObject({ code: 'ENOENT' });
      } finally {
        await rm(dir, { recursive: true, force: true });
      }
    }));
});
