import { chmod, mkdir, mkdtemp, readFile, rm, stat, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PassThrough, Readable } from 'node:stream';
import { verifyPassword } from '@panoptes/capabilities';
import { withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  adminCreate,
  parseAdminCreateArgs,
  publicUrlHttpWarning,
  readPasswordFile,
  readPasswordFromStream,
} from './admin-create.js';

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

  it('resolves --password-stdin immediately on newline without waiting for EOF and enforces bounds', async () => {
    // Unclosed stream receiving LF resolves immediately without .end().
    const lfStream = new PassThrough();
    const lfPromise = readPasswordFromStream(lfStream);
    lfStream.write(VALID_PW + '\n');
    await expect(lfPromise).resolves.toBe(VALID_PW);
    lfStream.destroy();

    // Unclosed stream receiving chunked CRLF resolves immediately without .end().
    const crlfStream = new PassThrough();
    const crlfPromise = readPasswordFromStream(crlfStream);
    crlfStream.write(VALID_PW.slice(0, 10));
    crlfStream.write(VALID_PW.slice(10) + '\r\n');
    await expect(crlfPromise).resolves.toBe(VALID_PW);
    crlfStream.destroy();

    // EOF without trailing newline still works.
    await expect(readPasswordFromStream(Readable.from([VALID_PW]))).resolves.toBe(VALID_PW);

    // Oversize input without newline rejects immediately.
    const hugeStream = new PassThrough();
    const hugePromise = readPasswordFromStream(hugeStream);
    hugeStream.write('a'.repeat(1025));
    await expect(hugePromise).rejects.toThrow('exceeds maximum length');
    hugeStream.destroy();

    // Invalid UTF-8 rejects cleanly.
    const badUtf8 = new PassThrough();
    const badUtf8Promise = readPasswordFromStream(badUtf8);
    badUtf8.write(Buffer.from([0xff, 0xfe, 0x0a]));
    await expect(badUtf8Promise).rejects.toThrow('not valid UTF-8');
    badUtf8.destroy();
  });

  it('warns on non-loopback plain HTTP PANOPTES_PUBLIC_URL without printing secrets or tokens', () => {
    expect(publicUrlHttpWarning('https://panoptes.example.com')).toBeNull();
    expect(publicUrlHttpWarning('http://127.0.0.1:58080')).toBeNull();
    expect(publicUrlHttpWarning('http://localhost:58080')).toBeNull();
    expect(publicUrlHttpWarning('http://[::1]:58080')).toBeNull();

    const ipWarn = publicUrlHttpWarning('http://198.51.100.10:58080');
    expect(ipWarn).toContain('http://198.51.100.10:58080');
    expect(ipWarn).toContain('Secure session cookies');
    expect(ipWarn).toContain('PANOPTES_PUBLIC_URL=https://...');
    expect(ipWarn).toContain('SSH loopback forwarding');

    // Never leaks path/query/credentials if malformed URL passed.
    const scrubbedWarn = publicUrlHttpWarning(
      'http://user:secret-pass@panoptes.lan:58080/signin?token=pansl_do_not_leak'
    );
    expect(scrubbedWarn).toContain('http://panoptes.lan:58080');
    expect(scrubbedWarn).not.toContain('secret-pass');
    expect(scrubbedWarn).not.toContain('pansl_do_not_leak');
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

        // Refuses to overwrite existing --out file with actionable unique-filename reminder.
        await expect(
          adminCreate({
            email: 'admin@acme.example',
            name: 'Platform Admin',
            out: linkFile,
            databaseUrl: url,
            publicUrl: 'https://panoptes.example.com',
          })
        ).rejects.toThrow(/already exists.*unique filename/);

        // Unclosed --password-stdin stream finishes on newline AND warns on non-loopback HTTP publicUrl without leaking secrets.
        const openStdin = new PassThrough();
        const stderrChunks: string[] = [];
        const remoteHttpPromise = adminCreate({
          email: 'remote-http@acme.example',
          name: 'Remote HTTP Admin',
          passwordStdin: true,
          stdin: openStdin,
          stderr: {
            write(chunk: string | Uint8Array) {
              stderrChunks.push(typeof chunk === 'string' ? chunk : Buffer.from(chunk).toString());
              return true;
            },
          },
          databaseUrl: url,
          publicUrl: 'http://198.51.100.10:58080',
        });
        openStdin.write(VALID_PW + '\n');
        const remoteResult = await remoteHttpPromise;
        openStdin.destroy();
        expect(remoteResult.created).toBe(true);
        expect(remoteResult.password_set).toBe(true);
        const stderrText = stderrChunks.join('');
        expect(stderrText).toContain('http://198.51.100.10:58080');
        expect(stderrText).toContain('Secure session cookies');
        expect(stderrText).not.toContain(VALID_PW);

        // Refuses to follow a pre-existing symlink (or dangling symlink) at --out.
        const decoyTarget = join(dir, 'decoy.txt');
        await writeFile(decoyTarget, 'unchanged', { mode: 0o600 });
        const symOut = join(dir, 'sym.signin');
        await symlink(decoyTarget, symOut);
        await expect(
          adminCreate({
            email: 'admin@acme.example',
            name: 'Platform Admin',
            out: symOut,
            databaseUrl: url,
            publicUrl: 'https://panoptes.example.com',
          })
        ).rejects.toThrow('already exists');
        expect(await readFile(decoyTarget, 'utf8')).toBe('unchanged');

        const danglingOut = join(dir, 'dangling.signin');
        await symlink(join(dir, 'nonexistent.target'), danglingOut);
        await expect(
          adminCreate({
            email: 'admin@acme.example',
            name: 'Platform Admin',
            out: danglingOut,
            databaseUrl: url,
            publicUrl: 'https://panoptes.example.com',
          })
        ).rejects.toThrow('already exists');

        // Read-only parent directory fails cleanly (matching read_only container rootfs outside /tmp).
        if (process.platform !== 'win32' && process.getuid?.() !== 0) {
          const roDir = join(dir, 'readonly');
          await mkdir(roDir, { mode: 0o500 });
          await chmod(roDir, 0o500);
          try {
            await expect(
              adminCreate({
                email: 'admin@acme.example',
                name: 'Platform Admin',
                out: join(roDir, 'blocked.signin'),
                databaseUrl: url,
                publicUrl: 'https://panoptes.example.com',
              })
            ).rejects.toThrow();
          } finally {
            await chmod(roDir, 0o700);
          }
        }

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
