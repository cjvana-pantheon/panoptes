import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { createServer, type Server } from 'node:http';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  checkBackupFreshness,
  checkDiskSpace,
  checkEnvFile,
  checkHealthEndpoint,
  checkRuntime,
  formatDoctorReport,
  parseDoctorArgs,
  redactDoctorText,
  runDoctor,
  type DoctorExecFn,
  type DoctorOptions,
} from './doctor.mjs';

const REPO_ROOT = resolve(import.meta.dirname, '..');
const POSIX = process.platform !== 'win32';

const tempDirs: string[] = [];
const servers: Server[] = [];

function makeTempDir(prefix = 'panoptes-doctor-test-'): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeOptions(dir: string, overrides: Partial<DoctorOptions> = {}): DoctorOptions {
  return {
    ...parseDoctorArgs(['--dir', dir], {}),
    ...overrides,
  };
}

function makeValidEnvText(extra: Record<string, string> = {}): string {
  const entries: Record<string, string> = {
    PANOPTES_PORT: '58080',
    PANOPTES_DB_NAME: 'panoptes',
    PANOPTES_PUBLIC_URL: 'https://desk.northwind.example',
    POSTGRES_PASSWORD: 'pg_synthetic_password_1234567890',
    PANOPTES_APP_DB_PASSWORD: 'app_synthetic_password_1234567890',
    DATABASE_URL: 'postgresql://postgres:pg_synthetic_password_1234567890@127.0.0.1:55432/panoptes',
    PANOPTES_APP_DATABASE_URL:
      'postgresql://panoptes_app:app_synthetic_password_1234567890@127.0.0.1:55432/panoptes',
    ...extra,
  };
  return (
    Object.entries(entries)
      .map(([k, v]) => `${k}=${v}`)
      .join('\n') + '\n'
  );
}

async function startEphemeralServer(
  handler: (req: {
    url: string | undefined;
    headers: Record<string, string | string[] | undefined>;
  }) => {
    status: number;
    body: unknown;
    contentType?: string;
  }
): Promise<{ url: string; port: number; close: () => Promise<void> }> {
  const server = createServer((req, res) => {
    const out = handler({ url: req.url, headers: req.headers });
    const ct = out.contentType ?? 'application/json';
    res.writeHead(out.status, { 'content-type': ct });
    res.end(typeof out.body === 'string' ? out.body : JSON.stringify(out.body));
  });
  servers.push(server);
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once('error', rejectListen);
    server.listen(0, '127.0.0.1', () => resolveListen());
  });
  const addr = server.address();
  if (!addr || typeof addr === 'string') throw new Error('Failed to bind ephemeral port');
  return {
    url: `http://127.0.0.1:${addr.port}/healthz`,
    port: addr.port,
    close: () => new Promise<void>((r) => server.close(() => r())),
  };
}

afterEach(async () => {
  while (servers.length > 0) {
    const srv = servers.pop();
    if (srv) await new Promise<void>((r) => srv.close(() => r()));
  }
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) rmSync(dir, { recursive: true, force: true });
  }
});

describe('doctor CLI parsing and secret redaction', () => {
  it('parses valid CLI flags and rejects invalid arguments', () => {
    const parsed = parseDoctorArgs(
      [
        '--dir',
        '/tmp/panoptes-doc',
        '--json',
        '--strict',
        '--no-health',
        '--disk-min-gb',
        '5',
        '--disk-min-pct',
        '15',
        '--backup-warn-hours',
        '12',
        '--backup-stale-days',
        '3',
        '--health-url',
        'http://127.0.0.1:8080/healthz',
      ],
      {}
    );
    expect(parsed.json).toBe(true);
    expect(parsed.strict).toBe(true);
    expect(parsed.skipHealth).toBe(true);
    expect(parsed.diskMinGb).toBe(5);
    expect(parsed.diskMinPct).toBe(15);
    expect(parsed.backupWarnHours).toBe(12);
    expect(parsed.backupStaleDays).toBe(3);
    expect(parsed.healthUrl).toBe('http://127.0.0.1:8080/healthz');

    expect(() => parseDoctorArgs(['--health-url', 'file:///etc/passwd'], {})).toThrow(
      /http or https/
    );
    expect(() => parseDoctorArgs(['--disk-min-pct', '0'], {})).toThrow(/between 1 and 95/);
    expect(() => parseDoctorArgs(['--bogus'], {})).toThrow(/Unknown argument/);
  });

  it('redacts database URLs, Bearer tokens, API keys, PEM blocks, and secret env assignments', () => {
    const raw = [
      'Failed connecting to postgresql://panoptes_app:superSecretPass99@127.0.0.1:55432/panoptes',
      'Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.supersecret.payload',
      'OpenRouter key sk-or-v1-' + 'a'.repeat(40),
      'Anthropic key sk-ant-api03-syntheticSecretValue123456',
      'GitHub ghp_syntheticSecretToken1234567890',
      'PANOPTES_OIDC_CLIENT_SECRET=my-raw-oidc-secret-value',
      '-----BEGIN PRIVATE KEY-----\nMIIEvAIBADANBg\n-----END PRIVATE KEY-----',
    ].join('\n');

    const cleaned = redactDoctorText(raw);
    expect(cleaned).not.toContain('superSecretPass99');
    expect(cleaned).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(cleaned).not.toContain('sk-or-v1-');
    expect(cleaned).not.toContain('sk-ant-api03');
    expect(cleaned).not.toContain('ghp_synthetic');
    expect(cleaned).not.toContain('my-raw-oidc-secret-value');
    expect(cleaned).not.toContain('MIIEvAIBADANBg');
    expect(cleaned).toContain('[REDACTED]');
    expect(cleaned).toContain('[REDACTED_PEM]');
  });
});

describe('checkRuntime', () => {
  it('passes when Docker + Compose v2 is reachable (and detects Colima)', () => {
    const exec: DoctorExecFn = (file, args) => {
      if (file === 'docker' && args[0] === '--version')
        return { status: 0, stdout: 'Docker version 27.3.0', stderr: '' };
      if (file === 'docker' && args[0] === 'compose')
        return { status: 0, stdout: 'Docker Compose version v2.30.0', stderr: '' };
      if (file === 'docker' && args[0] === 'info')
        return { status: 0, stdout: '27.3.0', stderr: '' };
      if (file === 'colima' && args[0] === 'status')
        return { status: 0, stdout: 'colima is running', stderr: '' };
      return { status: 127, stdout: '', stderr: 'not found' };
    };
    const res = checkRuntime({ exec, platform: 'darwin' });
    expect(res.status).toBe('pass');
    expect(res.summary).toContain('Colima + Docker');
    expect(res.meta.colima).toBe(true);
  });

  it('passes when Podman + podman compose is reachable', () => {
    const exec: DoctorExecFn = (file, args) => {
      if (file === 'podman' && args[0] === '--version')
        return { status: 0, stdout: 'podman version 5.2.0', stderr: '' };
      if (file === 'podman' && args[0] === 'info')
        return { status: 0, stdout: 'host: ok', stderr: '' };
      if (file === 'podman' && args[0] === 'compose')
        return { status: 0, stdout: 'podman compose 1.2', stderr: '' };
      return { status: 127, stdout: '', stderr: '' };
    };
    const res = checkRuntime({ exec, platform: 'linux' });
    expect(res.status).toBe('pass');
    expect(res.summary).toContain('Podman');
  });

  it('warns when Docker daemon is stopped but bare-metal Node 24 + psql exist', () => {
    const exec: DoctorExecFn = (file, args) => {
      if (file === 'docker' && args[0] === '--version')
        return { status: 0, stdout: 'Docker version 27.3.0', stderr: '' };
      if (file === 'docker' && args[0] === 'compose')
        return { status: 0, stdout: 'Docker Compose version v2.30.0', stderr: '' };
      if (file === 'docker' && args[0] === 'info')
        return { status: 1, stdout: '', stderr: 'Cannot connect to the Docker daemon' };
      if (file === 'node' && args[0] === '--version')
        return { status: 0, stdout: 'v24.4.0', stderr: '' };
      if (file === 'psql' && args[0] === '--version')
        return { status: 0, stdout: 'psql (PostgreSQL) 17.2', stderr: '' };
      return { status: 127, stdout: '', stderr: '' };
    };
    const res = checkRuntime({ exec, platform: 'linux' });
    expect(res.status).toBe('warn');
    expect(res.remediation.some((cmd) => cmd.includes('systemctl start docker'))).toBe(true);
  });

  it('passes for bare-metal Node 24 + psql and fails when neither container nor bare-metal is ready', () => {
    const bareMetalExec: DoctorExecFn = (file) => {
      if (file === 'node') return { status: 0, stdout: 'v24.2.0', stderr: '' };
      if (file === 'psql') return { status: 0, stdout: 'psql 17.0', stderr: '' };
      return { status: 127, stdout: '', stderr: '' };
    };
    expect(checkRuntime({ exec: bareMetalExec, platform: 'linux' }).status).toBe('pass');

    const emptyExec: DoctorExecFn = (file) => {
      if (file === 'node') return { status: 0, stdout: 'v20.11.0', stderr: '' };
      return { status: 127, stdout: '', stderr: '' };
    };
    const failed = checkRuntime({ exec: emptyExec, platform: 'darwin' });
    expect(failed.status).toBe('fail');
    expect(failed.remediation.some((cmd) => cmd.includes('brew install'))).toBe(true);
  });
});

describe('checkEnvFile', () => {
  it('fails when .env is missing or is a symlink', async () => {
    const dir = makeTempDir();
    const missing = await checkEnvFile(makeOptions(dir));
    expect(missing.checks[0]?.status).toBe('fail');
    expect(missing.checks[0]?.remediation.length).toBeGreaterThan(0);

    if (POSIX) {
      const target = join(dir, 'real.env');
      writeFileSync(target, makeValidEnvText(), { mode: 0o600 });
      symlinkSync(target, join(dir, '.env'));
      const sym = await checkEnvFile(makeOptions(dir));
      expect(sym.checks[0]?.status).toBe('fail');
      expect(sym.checks[0]?.summary).toContain('symlink');
    }
  });

  it('warns when .env is world-readable (0644) and passes at 0600 without leaking secrets', async () => {
    const dir = makeTempDir();
    const envPath = join(dir, '.env');
    writeFileSync(envPath, makeValidEnvText(), { mode: 0o644 });
    if (POSIX) chmodSync(envPath, 0o644);

    const loose = await checkEnvFile(makeOptions(dir), { platform: 'linux' });
    const permCheck = loose.checks.find((c) => c.id === 'env.permissions');
    if (POSIX) {
      expect(permCheck?.status).toBe('warn');
      expect(permCheck?.summary).toContain('world-accessible');
      expect(permCheck?.remediation[0]).toContain('chmod 0600');
    }

    // Zero secret leakage across all check fields
    const serialized = JSON.stringify(loose.checks);
    expect(serialized).not.toContain('pg_synthetic_password_1234567890');
    expect(serialized).not.toContain('app_synthetic_password_1234567890');

    if (POSIX) {
      chmodSync(envPath, 0o600);
      const tight = await checkEnvFile(makeOptions(dir), { platform: 'linux' });
      expect(tight.checks.find((c) => c.id === 'env.permissions')?.status).toBe('pass');
      expect(tight.checks.find((c) => c.id === 'env.required')?.status).toBe('pass');
      expect(tight.checks.find((c) => c.id === 'env.public_url')?.status).toBe('pass');
    }
  });

  it('fails on non-loopback HTTP PANOPTES_PUBLIC_URL with Secure cookie & proxy guidance and fails on external auth over HTTP', async () => {
    const dir = makeTempDir();
    const envPath = join(dir, '.env');
    writeFileSync(envPath, makeValidEnvText({ PANOPTES_PUBLIC_URL: 'http://desk.corp.example' }), {
      mode: 0o600,
    });
    const httpFail = await checkEnvFile(makeOptions(dir));
    const publicUrlCheck = httpFail.checks.find((c) => c.id === 'env.public_url');
    expect(publicUrlCheck?.status).toBe('fail');
    expect(publicUrlCheck?.detail).toContain('Secure session cookies');
    expect(publicUrlCheck?.detail).toContain('remote plain HTTP');
    expect(publicUrlCheck?.remediation.join('\n')).toContain('Cookie and Set-Cookie');
    expect(publicUrlCheck?.remediation.join('\n')).toContain('127.0.0.1');

    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_PUBLIC_URL: 'http://127.0.0.1:8080',
        PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
        PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1,172.16.0.0/12',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      }),
      { mode: 0o600 }
    );
    const httpWithGateway = await checkEnvFile(makeOptions(dir));
    expect(httpWithGateway.checks.find((c) => c.id === 'env.public_url')?.status).toBe('fail');
  });

  it('validates PANOPTES_ACCESS_MODE consistency, wildcard proxy CIDRs, and container bridge warnings', async () => {
    const dir = makeTempDir();
    const envPath = join(dir, '.env');

    // Wildcard 0.0.0.0/0 must fail
    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_ACCESS_MODE: 'trusted-proxy',
        PANOPTES_TRUSTED_PROXY_PRESET: 'pangolin',
        PANOPTES_TRUSTED_PROXY_IPS: '0.0.0.0/0',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      }),
      { mode: 0o600 }
    );
    const wildcardRes = await checkEnvFile(makeOptions(dir));
    expect(wildcardRes.checks.find((c) => c.id === 'env.access')?.status).toBe('fail');
    expect(wildcardRes.checks.find((c) => c.id === 'env.access')?.detail).toContain('0.0.0.0/0');

    // Conflicting gateways must fail
    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
        PANOPTES_TRUSTED_PROXY_IPS: '172.16.0.0/12',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
      }),
      { mode: 0o600 }
    );
    const conflictRes = await checkEnvFile(makeOptions(dir));
    expect(conflictRes.checks.find((c) => c.id === 'env.access')?.status).toBe('fail');

    // Loopback-only trusted proxy IPs when compose.local.yaml exists -> warn about container bridge
    writeFileSync(join(dir, 'compose.local.yaml'), 'services:\n  api: {}\n', { mode: 0o600 });
    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_ACCESS_MODE: 'trusted-proxy',
        PANOPTES_TRUSTED_PROXY_PRESET: 'authelia',
        PANOPTES_TRUSTED_PROXY_IPS: '127.0.0.1,::1',
        PANOPTES_TRUSTED_PROXY_DOMAINS: 'northwind.example',
      }),
      { mode: 0o600 }
    );
    const bridgeWarn = await checkEnvFile(makeOptions(dir));
    expect(bridgeWarn.checks.find((c) => c.id === 'env.access')?.status).toBe('warn');
    expect(bridgeWarn.checks.find((c) => c.id === 'env.access')?.detail).toContain('bridge');
  });

  it('validates OIDC completeness, rejects plaintext client secret, and emits Authentik email_verified hint', async () => {
    const dir = makeTempDir();
    const secretsDir = join(dir, 'secrets');
    mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    const secretFile = join(secretsDir, 'oidc-client-secret.private');
    writeFileSync(secretFile, 'synthetic-oidc-secret-value-42\n', { mode: 0o400 });
    if (POSIX) chmodSync(secretFile, 0o400);

    const envPath = join(dir, '.env');
    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_ACCESS_MODE: 'oidc',
        PANOPTES_OIDC_ISSUER: 'https://auth.northwind.example/application/o/panoptes/',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-web',
        PANOPTES_OIDC_CLIENT_SECRET_FILE: secretFile,
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
        PANOPTES_OIDC_LABEL: 'Authentik',
      }),
      { mode: 0o600 }
    );

    const okAuthentik = await checkEnvFile(makeOptions(dir));
    const oidcCheck = okAuthentik.checks.find((c) => c.id === 'env.oidc');
    expect(oidcCheck?.status).toBe('pass');
    expect(oidcCheck?.detail).toContain('email_verified');
    expect(oidcCheck?.detail).toContain('Scope Mapping');
    expect(JSON.stringify(okAuthentik.checks)).not.toContain('synthetic-oidc-secret-value-42');

    // Plaintext PANOPTES_OIDC_CLIENT_SECRET must fail without echoing the secret
    writeFileSync(
      envPath,
      makeValidEnvText({
        PANOPTES_OIDC_ISSUER: 'https://id.northwind.example',
        PANOPTES_OIDC_CLIENT_ID: 'panoptes-web',
        PANOPTES_OIDC_CLIENT_SECRET: 'leaked-plaintext-oidc-secret-999',
        PANOPTES_OIDC_ALLOWED_DOMAINS: 'northwind.example',
      }),
      { mode: 0o600 }
    );
    const badOidc = await checkEnvFile(makeOptions(dir));
    expect(badOidc.checks.find((c) => c.id === 'env.oidc')?.status).toBe('fail');
    expect(badOidc.checks.find((c) => c.id === 'env.required')?.status).toBe('fail');
    expect(JSON.stringify(badOidc.checks)).not.toContain('leaked-plaintext-oidc-secret-999');
  });
});

describe('checkHealthEndpoint (against real ephemeral 127.0.0.1:0 HTTP server)', () => {
  it('passes when /healthz returns 200 with ok=true and applied migrations', async () => {
    const dir = makeTempDir();
    const srv = await startEphemeralServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_access.sql', '0067_parity.sql'] },
    }));
    const checks = await checkHealthEndpoint(makeOptions(dir, { healthUrl: srv.url }));
    expect(checks[0]?.status).toBe('pass');
    expect(checks[0]?.summary).toContain('2 migrations applied');
  });

  it('fails when migrations are empty or HTTP 503 is returned', async () => {
    const dir = makeTempDir();
    const emptyMig = await startEphemeralServer(() => ({
      status: 200,
      body: { ok: true, migrations: [] },
    }));
    expect(
      (await checkHealthEndpoint(makeOptions(dir, { healthUrl: emptyMig.url })))[0]?.status
    ).toBe('fail');

    const srv503 = await startEphemeralServer(() => ({
      status: 503,
      body: { ok: false },
    }));
    expect(
      (await checkHealthEndpoint(makeOptions(dir, { healthUrl: srv503.url })))[0]?.status
    ).toBe('fail');
  });

  it('warns on HTTP 403 clientsOnly bridge rejection, client_for on browser port, and unreachable port', async () => {
    const dir = makeTempDir();
    const srv403 = await startEphemeralServer(() => ({
      status: 403,
      body: { error: { code: 'forbidden' } },
    }));
    const res403 = await checkHealthEndpoint(makeOptions(dir, { healthUrl: srv403.url }));
    expect(res403[0]?.status).toBe('warn');
    expect(res403[0]?.summary).toContain('clientsOnly bridge');

    const srvClientOnly = await startEphemeralServer(() => ({
      status: 200,
      body: {
        ok: true,
        migrations: ['0001_access.sql'],
        client_for: 'https://desk.northwind.example',
      },
    }));
    const resClientOnly = await checkHealthEndpoint(
      makeOptions(dir, { healthUrl: srvClientOnly.url })
    );
    expect(resClientOnly[0]?.status).toBe('warn');
    expect(resClientOnly[0]?.summary).toContain('clientsOnly');

    // Close server so port is guaranteed unreachable
    await srvClientOnly.close();
    const resDead = await checkHealthEndpoint(makeOptions(dir, { healthUrl: srvClientOnly.url }));
    expect(resDead[0]?.status).toBe('warn');
    expect(resDead[0]?.summary).toContain('unreachable');
  });

  it('marks check as not_run when --no-health is set', async () => {
    const dir = makeTempDir();
    const checks = await checkHealthEndpoint(makeOptions(dir, { skipHealth: true }));
    expect(checks[0]?.status).toBe('not_run');
  });
});

describe('checkBackupFreshness', () => {
  it('passes for fresh SHA-256 verified backup, warns at >24h and >7d, and fails on corrupt/mismatched archives', async () => {
    const dir = makeTempDir();
    const backupDir = join(dir, 'backups', 'daily');
    mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    const now = new Date('2026-12-20T12:00:00Z');

    // No backups -> warn
    const none = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(none.status).toBe('warn');
    expect(none.summary).toContain('No Panoptes backup archives');

    // Fresh verified backup (2h old) -> pass
    const archivePath = join(backupDir, 'panoptes-daily-2026-12-20T10-00-00Z.desk.gz');
    const gzBytes = gzipSync(
      Buffer.from('desk-data-v1 ' + 'a'.repeat(64) + '\nend-desk-data-v1\n')
    );
    const digest = createHash('sha256').update(gzBytes).digest('hex');
    writeFileSync(archivePath, gzBytes);
    writeFileSync(
      `${archivePath}.sha256`,
      `${digest}  panoptes-daily-2026-12-20T10-00-00Z.desk.gz\n`
    );
    const twoHoursAgo = new Date(now.getTime() - 2 * 3600_000);
    utimesSync(archivePath, twoHoursAgo, twoHoursAgo);

    const fresh = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(fresh.status).toBe('pass');
    expect(fresh.summary).toContain('SHA-256 verified');

    // 36h old (>24h) -> warn
    const thirtySixHoursAgo = new Date(now.getTime() - 36 * 3600_000);
    utimesSync(archivePath, thirtySixHoursAgo, thirtySixHoursAgo);
    const stale24h = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(stale24h.status).toBe('warn');
    expect(stale24h.summary).toContain('24h threshold');

    // 10d old (>7d) -> warn
    const tenDaysAgo = new Date(now.getTime() - 10 * 24 * 3600_000);
    utimesSync(archivePath, tenDaysAgo, tenDaysAgo);
    const stale7d = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(stale7d.status).toBe('warn');
    expect(stale7d.summary).toContain('7d threshold');

    // Checksum mismatch -> fail
    writeFileSync(`${archivePath}.sha256`, `${'0'.repeat(64)}  tampered.desk.gz\n`);
    const tampered = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(tampered.status).toBe('fail');
    expect(tampered.summary).toContain('SHA-256');

    // Corrupt non-gzip archive -> fail
    const badPath = join(backupDir, 'panoptes-daily-2026-12-20T11-59-00Z.desk.gz');
    writeFileSync(badPath, 'not-a-gzip-file');
    utimesSync(badPath, now, now);
    const corrupt = await checkBackupFreshness(makeOptions(dir), { now: () => now });
    expect(corrupt.status).toBe('fail');
    expect(corrupt.summary).toContain('not a valid gzip');
  });
});

describe('checkDiskSpace', () => {
  it('evaluates pass, warn (<10% or <2 GiB), fail (<512 MiB), and df fallback', async () => {
    const dir = makeTempDir();
    const GiB = 1024 ** 3;
    const bsize = 4096;

    const pass = await checkDiskSpace(makeOptions(dir), {
      statfs: () =>
        Promise.resolve({ bsize, blocks: (100 * GiB) / bsize, bavail: (40 * GiB) / bsize }),
    });
    expect(pass.status).toBe('pass');

    const warnLowPct = await checkDiskSpace(makeOptions(dir), {
      statfs: () =>
        Promise.resolve({ bsize, blocks: (100 * GiB) / bsize, bavail: (8 * GiB) / bsize }),
    });
    expect(warnLowPct.status).toBe('warn');
    expect(warnLowPct.remediation.some((c) => c.includes('docker image prune'))).toBe(true);

    const warnLowGb = await checkDiskSpace(makeOptions(dir), {
      statfs: () =>
        Promise.resolve({ bsize, blocks: (5 * GiB) / bsize, bavail: (1.5 * GiB) / bsize }),
    });
    expect(warnLowGb.status).toBe('warn');

    const failCritical = await checkDiskSpace(makeOptions(dir), {
      statfs: () =>
        Promise.resolve({ bsize, blocks: (20 * GiB) / bsize, bavail: (256 * 1024 * 1024) / bsize }),
    });
    expect(failCritical.status).toBe('fail');

    // Fallback to df -Pk when statfs throws
    const dfFallback = await checkDiskSpace(makeOptions(dir), {
      statfs: () => Promise.reject(new Error('ENOSYS')),
      exec: (file) =>
        file === 'df'
          ? {
              status: 0,
              stdout:
                'Filesystem 1024-blocks Used Available Capacity Mounted on\n/dev/sda1 104857600 41943040 62914560 40% /\n',
              stderr: '',
            }
          : { status: 127, stdout: '', stderr: '' },
    });
    expect(dfFallback.status).toBe('pass');
    expect(dfFallback.meta.source).toBe('df');
  });
});

describe('runDoctor end-to-end JSON, formatting, and CLI hygiene', () => {
  it('produces complete JSON and human-readable checklist with zero secret leaks', async () => {
    const dir = makeTempDir();
    const envPath = join(dir, '.env');
    writeFileSync(envPath, makeValidEnvText(), { mode: 0o600 });
    if (POSIX) chmodSync(envPath, 0o600);
    const backupDir = join(dir, 'backups', 'daily');
    mkdirSync(backupDir, { recursive: true, mode: 0o700 });
    const gz = gzipSync(Buffer.from('desk-data-v1 ' + 'a'.repeat(64) + '\nend-desk-data-v1\n'));
    const backupFile = join(backupDir, 'panoptes-daily-2026-12-20T11-00-00Z.desk.gz');
    writeFileSync(backupFile, gz);
    const now = new Date('2026-12-20T12:00:00Z');
    utimesSync(backupFile, now, now);

    const srv = await startEphemeralServer(() => ({
      status: 200,
      body: { ok: true, migrations: ['0001_access.sql', '0067_parity.sql'] },
    }));

    const report = await runDoctor(makeOptions(dir, { healthUrl: srv.url, json: true }), {
      now: () => now,
      platform: 'linux',
      exec: (file, args) => {
        if (file === 'docker' && args[0] === '--version')
          return { status: 0, stdout: 'Docker version 27.3.0', stderr: '' };
        if (file === 'docker' && args[0] === 'compose')
          return { status: 0, stdout: 'Docker Compose version v2.30.0', stderr: '' };
        if (file === 'docker' && args[0] === 'info')
          return { status: 0, stdout: '27.3.0', stderr: '' };
        return { status: 127, stdout: '', stderr: '' };
      },
      statfs: () => Promise.resolve({ bsize: 4096, blocks: 25_000_000, bavail: 15_000_000 }),
    });

    expect(report.ok).toBe(true);
    expect(report.exitCode).toBe(0);
    expect(report.summary.fail).toBe(0);
    expect(report.summary.pass).toBeGreaterThanOrEqual(6);

    const jsonText = JSON.stringify(report);
    const humanText = formatDoctorReport(report);
    expect(humanText).toContain('Panoptes Operator Doctor');
    expect(humanText).toContain('[PASS]');
    expect(humanText).toContain('Summary:');

    for (const secret of [
      'pg_synthetic_password_1234567890',
      'app_synthetic_password_1234567890',
    ]) {
      expect(jsonText).not.toContain(secret);
      expect(humanText).not.toContain(secret);
    }
  });

  it('supports CLI --help and --json execution and stays strictly ASCII with zero leak tokens', () => {
    const help = spawnSync(process.execPath, [join(REPO_ROOT, 'scripts', 'doctor.mjs'), '--help'], {
      encoding: 'utf8',
      timeout: 10_000,
    });
    expect(help.status).toBe(0);
    expect(help.stdout).toContain('Usage: node scripts/doctor.mjs');

    const dir = makeTempDir();
    const cliJson = spawnSync(
      process.execPath,
      [join(REPO_ROOT, 'scripts', 'doctor.mjs'), '--dir', dir, '--no-health', '--json'],
      { encoding: 'utf8', timeout: 10_000 }
    );
    // Missing .env -> exitCode 1, valid JSON output
    expect(cliJson.status).toBe(1);
    const parsed = JSON.parse(cliJson.stdout) as { ok: boolean; checks: unknown[] };
    expect(parsed.ok).toBe(false);
    expect(Array.isArray(parsed.checks)).toBe(true);

    const forbidden = ['even' + 'tools', 'cj-' + 'vana', 'ev' + 'sec', 'cj-' + 'vps'];
    for (const rel of ['scripts/doctor.mjs', 'scripts/doctor.d.mts', 'scripts/doctor.test.ts']) {
      const content = readFileSync(join(REPO_ROOT, rel), 'utf8');
      const hasNonAscii = Array.from(content).some((ch) => (ch.codePointAt(0) ?? 0) > 0x7f);
      expect(hasNonAscii, `${rel} contains non-ASCII`).toBe(false);
      for (const token of forbidden) {
        expect(content.toLowerCase().includes(token), `${rel} contains ${token}`).toBe(false);
      }
    }
  });
});
