import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  acquireLock,
  BACKUP_MAX_AGE_MS,
  DEFAULT_DESK_IMAGE,
  DEFAULT_SCANNER_IMAGE,
  discoverComposeFiles,
  isProtectedConfigFile,
  OVERRIDE_FILENAME,
  parseArgs,
  pruneBackups,
  renderOverrideYaml,
  ROLLBACK_STATE_FILENAME,
  runAutoupdate,
  verifyBackupArchive,
  type AutoupdateDeps,
  type AutoupdateOptions,
  type ExecResult,
} from './autoupdate.mjs';

const OLD_DESK_DIGEST = 'sha256:' + 'a'.repeat(64);
const NEW_DESK_DIGEST = 'sha256:' + 'b'.repeat(64);
const OLD_SCANNER_DIGEST = 'sha256:' + 'c'.repeat(64);
const NEW_SCANNER_DIGEST = 'sha256:' + 'd'.repeat(64);
const VALID_BACKUP_HEADER = 'desk-data-v1 ' + '1'.repeat(64);

const tempDirs: string[] = [];

async function makeTempDir(prefix = 'panoptes-autoupdate-'): Promise<string> {
  const dir = await mkdtemp(join(tmpdir(), prefix));
  tempDirs.push(dir);
  return dir;
}

function makeValidBackupBytes(): Buffer {
  return gzipSync(
    Buffer.from(
      `${VALID_BACKUP_HEADER}\naccounts\t7b226964223a2231227d\nend-desk-data-v1\n`,
      'utf8'
    )
  );
}

interface HostFixture {
  dir: string;
  backupDir: string;
  stateDir: string;
  lockFile: string;
  protectedContents: Map<string, string>;
}

async function createHostFixture(includeScannerOverlay = false): Promise<HostFixture> {
  const dir = await makeTempDir();
  const backupDir = join(dir, 'backups');
  const stateDir = join(dir, 'state');
  const lockFile = join(stateDir, 'panoptes-autoupdate.lock');

  await writeFile(
    join(dir, 'docker-compose.yml'),
    'services:\n  api:\n    image: ghcr.io/eventools-io/panoptes/desk:latest\n',
    'utf8'
  );

  const protectedFiles: Record<string, string> = {
    'compose.local.yaml': 'services:\n  api:\n    environment:\n      CUSTOM_LOCAL: "1"\n',
    'compose.access.yaml':
      'services:\n  api:\n    environment:\n      PANOPTES_ACCESS_ORIGIN: "https://desk.example.test"\n',
    'compose.models.yaml':
      'services:\n  worker:\n    environment:\n      PANOPTES_OPENROUTER_KEY_FILE: /run/secrets/openrouter_key\n',
    '.env': 'COMPOSE_PROJECT_NAME=panoptes\nPANOPTES_PORT=58080\n',
    'scanner.env': 'PANOPTES_SCANNER_CODE_ENABLED=true\n',
    'worker.env': 'PANOPTES_WORKER_HEALTHCHECK=1\n',
    'monitor-config.json': '{"sources":[]}\n',
    'model-key-encryption.private': 'synthetic-32-byte-test-material!\n',
  };
  if (includeScannerOverlay) {
    protectedFiles['compose.scanner.yaml'] =
      'services:\n  scanner:\n    image: ghcr.io/eventools-io/panoptes/scanner:latest\n';
  }

  const protectedContents = new Map<string, string>();
  for (const [name, content] of Object.entries(protectedFiles)) {
    await writeFile(join(dir, name), content, 'utf8');
    protectedContents.set(name, content);
  }

  return { dir, backupDir, stateDir, lockFile, protectedContents };
}

async function assertProtectedFilesUntouched(fixture: HostFixture): Promise<void> {
  for (const [name, expected] of fixture.protectedContents) {
    const actual = await readFile(join(fixture.dir, name), 'utf8');
    expect(actual, `${name} must remain untouched`).toBe(expected);
  }
}

function baseOptions(
  fixture: HostFixture,
  overrides: Partial<AutoupdateOptions> = {}
): AutoupdateOptions {
  return {
    help: false,
    dryRun: false,
    checkOnly: false,
    json: true,
    channel: 'latest',
    composeDir: fixture.dir,
    composeFiles: [],
    backupDir: fixture.backupDir,
    stateDir: fixture.stateDir,
    lockFile: fixture.lockFile,
    healthUrl: 'http://127.0.0.1:58080/healthz',
    healthTimeoutSec: 5,
    deskImage: DEFAULT_DESK_IMAGE,
    scannerImage: DEFAULT_SCANNER_IMAGE,
    requireAttestation: false,
    retainBackups: 5,
    dbName: 'panoptes',
    envComposeFile: '',
    ...overrides,
  };
}

interface SimulatorConfig {
  currentDeskDigest?: string;
  remoteDeskDigest?: string;
  scannerActive?: boolean;
  currentScannerDigest?: string;
  remoteScannerDigest?: string;
  failPull?: boolean;
  failAttestation?: boolean;
  failBackup?: boolean;
  corruptBackup?: boolean;
  failMigrate?: boolean;
  partialAdvanceOnMigrateFail?: boolean;
  advanceSchemaOnMigrate?: boolean;
  healthSequence?: Array<{ status: number; body?: unknown; throwError?: string }>;
  containerHealthAfterSwap?: 'healthy' | 'unhealthy';
  rollbackRecoversHealth?: boolean;
}

function createSimulator(config: SimulatorConfig = {}) {
  const calls: string[] = [];
  const currentDeskDigest = config.currentDeskDigest ?? OLD_DESK_DIGEST;
  const remoteDeskDigest = config.remoteDeskDigest ?? NEW_DESK_DIGEST;
  const scannerActive = config.scannerActive ?? false;
  const currentScannerDigest = config.currentScannerDigest ?? OLD_SCANNER_DIGEST;
  const remoteScannerDigest = config.remoteScannerDigest ?? NEW_SCANNER_DIGEST;

  let migrated = false;
  let swappedOnce = false;
  let rolledBack = false;
  let healthCalls = 0;

  const exec = async (file: string, args: string[]): Promise<ExecResult> => {
    const cmd = [file, ...args].join(' ');
    calls.push(cmd);

    // Backup script invocation
    if (file === process.execPath && args[0]?.endsWith('backup.mjs')) {
      if (config.failBackup) throw new Error('Simulated backup failure');
      const destination = args[1];
      if (!destination) throw new Error('Missing backup destination');
      await writeFile(
        destination,
        config.corruptBackup ? Buffer.from('not-gzip-bytes') : makeValidBackupBytes(),
        { mode: 0o600 }
      );
      return { stdout: `Backup saved to ${destination}\n`, stderr: '' };
    }

    // Restore script invocation
    if (file === process.execPath && args[0]?.endsWith('restore.mjs')) {
      return { stdout: 'Restored staging database\n', stderr: '' };
    }

    // gh attestation verify
    if (file === 'gh' && args[0] === 'attestation' && args[1] === 'verify') {
      if (config.failAttestation) throw new Error('Attestation signature mismatch');
      return { stdout: 'Verification succeeded!\n', stderr: '' };
    }

    if (file !== 'docker') {
      throw new Error(`Unexpected command in simulator: ${cmd}`);
    }

    // docker buildx imagetools inspect <ref>
    if (args[0] === 'buildx' && args[1] === 'imagetools' && args[2] === 'inspect') {
      const ref = args[3] ?? '';
      const digest = ref.includes('/scanner:') ? remoteScannerDigest : remoteDeskDigest;
      return { stdout: `Name: ${ref}\nDigest: ${digest}\n`, stderr: '' };
    }

    // docker pull <ref>
    if (args[0] === 'pull') {
      if (config.failPull) throw new Error('network error pulling image');
      return { stdout: `Pulled ${args[1] ?? ''}\n`, stderr: '' };
    }

    // docker inspect --format {{.Image}} <container>
    if (args[0] === 'inspect' && args[1] === '--format') {
      const target = args[3] ?? '';
      return {
        stdout: target.includes('scanner') ? 'img-scanner-1\n' : 'img-desk-1\n',
        stderr: '',
      };
    }

    // docker image inspect --format {{json .RepoDigests}} <imgId>
    if (args[0] === 'image' && args[1] === 'inspect') {
      const imgId = args[4] ?? '';
      if (imgId === 'img-scanner-1') {
        return {
          stdout: JSON.stringify([`${DEFAULT_SCANNER_IMAGE}@${currentScannerDigest}`]) + '\n',
          stderr: '',
        };
      }
      return {
        stdout: JSON.stringify([`${DEFAULT_DESK_IMAGE}@${currentDeskDigest}`]) + '\n',
        stderr: '',
      };
    }

    // docker compose ... ps
    if (args[0] === 'compose' && args.includes('ps')) {
      const health =
        swappedOnce && !rolledBack && config.containerHealthAfterSwap === 'unhealthy'
          ? 'unhealthy'
          : 'healthy';
      const rows = [
        {
          ID: 'cid-api',
          Service: 'api',
          State: 'running',
          Health: health,
          Image: `${DEFAULT_DESK_IMAGE}:${swappedOnce && !rolledBack ? 'new' : 'old'}`,
        },
        {
          ID: 'cid-worker',
          Service: 'worker',
          State: 'running',
          Health: health,
          Image: `${DEFAULT_DESK_IMAGE}:${swappedOnce && !rolledBack ? 'new' : 'old'}`,
        },
      ];
      if (scannerActive) {
        rows.push({
          ID: 'cid-scanner',
          Service: 'scanner',
          State: 'running',
          Health: health,
          Image: `${DEFAULT_SCANNER_IMAGE}:${swappedOnce && !rolledBack ? 'new' : 'old'}`,
        });
      }
      return { stdout: rows.map((r) => JSON.stringify(r)).join('\n') + '\n', stderr: '' };
    }

    // docker compose ... exec -T db ...
    if (args[0] === 'compose' && args.includes('exec') && args.includes('db')) {
      const sql = args[args.length - 1] ?? '';
      if (sql.includes('schema_migrations')) {
        const head =
          migrated && (config.advanceSchemaOnMigrate || config.partialAdvanceOnMigrateFail)
            ? '68:0068_future_migration.sql'
            : '67:0067_panoptes_enterprise_parity.sql';
        return { stdout: head + '\n', stderr: '' };
      }
      return { stdout: 'ALTER DATABASE\n', stderr: '' };
    }

    // docker compose ... run --rm --no-deps migrate
    if (args[0] === 'compose' && args.includes('run') && args.includes('migrate')) {
      if (config.partialAdvanceOnMigrateFail) {
        migrated = true;
        throw new Error('migration 0069 failed after 0068 committed');
      }
      if (config.failMigrate) throw new Error('migration 0068 failed inside transaction');
      migrated = true;
      return { stdout: 'Migrations complete\n', stderr: '' };
    }

    // docker compose ... stop ...
    if (args[0] === 'compose' && args.includes('stop')) {
      return { stdout: 'Stopped\n', stderr: '' };
    }

    // docker compose ... up -d --no-build --wait ...
    if (args[0] === 'compose' && args.includes('up')) {
      if (!swappedOnce) swappedOnce = true;
      else rolledBack = true;
      return { stdout: 'Started\n', stderr: '' };
    }

    throw new Error(`Unhandled docker command: ${cmd}`);
  };

  let clock = Date.parse('2026-12-19T12:00:00Z');
  const now = () => new Date(clock);
  const sleep = async (ms: number) => {
    clock += Math.max(ms, 1000);
    await Promise.resolve();
  };

  const fetchMock: typeof fetch = () => {
    healthCalls += 1;
    if (rolledBack && (config.rollbackRecoversHealth ?? true)) {
      return Promise.resolve(
        new Response(
          JSON.stringify({ ok: true, migrations: ['0067_panoptes_enterprise_parity.sql'] }),
          { status: 200, headers: { 'content-type': 'application/json' } }
        )
      );
    }

    const scripted =
      config.healthSequence?.[Math.min(healthCalls - 1, config.healthSequence.length - 1)];
    if (scripted) {
      if (scripted.throwError) return Promise.reject(new Error(scripted.throwError));
      return Promise.resolve(
        new Response(JSON.stringify(scripted.body ?? {}), {
          status: scripted.status,
          headers: { 'content-type': 'application/json' },
        })
      );
    }

    return Promise.resolve(
      new Response(
        JSON.stringify({ ok: true, migrations: ['0067_panoptes_enterprise_parity.sql'] }),
        { status: 200, headers: { 'content-type': 'application/json' } }
      )
    );
  };

  const deps: AutoupdateDeps = {
    exec,
    fetch: fetchMock,
    sleep,
    now,
    pollIntervalMs: 1000,
    onEvent: () => {},
  };

  return { deps, calls };
}

afterEach(async () => {
  while (tempDirs.length > 0) {
    const dir = tempDirs.pop();
    if (dir) await rm(dir, { recursive: true, force: true });
  }
});

describe('autoupdate argument parsing and helpers', () => {
  it('parses CLI flags and validates channels, URLs, and protected files', () => {
    const parsed = parseArgs(
      [
        '--dry-run',
        '--channel',
        'main',
        '--compose-files',
        'docker-compose.yml,compose.local.yaml',
        '--backup-dir',
        '/tmp/panoptes-backups',
        '--health-url',
        'http://127.0.0.1:58080/healthz',
        '--health-timeout',
        '45',
        '--require-attestation',
      ],
      {}
    );
    expect(parsed.dryRun).toBe(true);
    expect(parsed.channel).toBe('main');
    expect(parsed.composeFiles).toEqual(['docker-compose.yml', 'compose.local.yaml']);
    expect(parsed.backupDir).toBe(resolve('/tmp/panoptes-backups'));
    expect(parsed.healthUrl).toBe('http://127.0.0.1:58080/healthz');
    expect(parsed.healthTimeoutSec).toBe(45);
    expect(parsed.requireAttestation).toBe(true);

    expect(() => parseArgs(['--channel', 'latest;rm -rf /'], {})).toThrow(/Invalid channel/);
    expect(() => parseArgs(['--health-url', 'file:///etc/passwd'], {})).toThrow(/http or https/);
    expect(() => parseArgs(['--lock-file', '/opt/panoptes/.env'], {})).toThrow(
      /protected host file/
    );
    expect(() => parseArgs(['--unknown-flag'], {})).toThrow(/Unknown argument/);
    expect(isProtectedConfigFile('/opt/panoptes/monitor-config.json')).toBe(true);
    for (const secretName of [
      'trusted_proxy_secret',
      'oidc-client-secret.private',
      'openrouter.key',
      'anthropic.key',
      'openai.key',
      'gemini.key',
      'ollama.key',
      'autoupdate.env',
    ]) {
      expect(isProtectedConfigFile(`/opt/panoptes/secrets/${secretName}`), secretName).toBe(true);
    }
    expect(isProtectedConfigFile('/opt/panoptes/compose.autoupdate.override.yaml')).toBe(false);
  });

  it('reads COMPOSE_FILE from .env and restricts fallback auto-discovery to compose.local.yaml only', async () => {
    const fixture = await createHostFixture(true);
    // Without COMPOSE_FILE in .env, unconfigured compose.{access,models,scanner}.yaml must NOT be loaded.
    const fallbackFiles = await discoverComposeFiles(fixture.dir);
    expect(fallbackFiles).toEqual([
      join(fixture.dir, 'docker-compose.yml'),
      join(fixture.dir, 'compose.local.yaml'),
    ]);

    // When .env defines COMPOSE_FILE, discoverComposeFiles reads and honors it.
    await writeFile(
      join(fixture.dir, '.env'),
      'COMPOSE_PROJECT_NAME=panoptes\nCOMPOSE_FILE=docker-compose.yml:compose.access.yaml:compose.local.yaml\n',
      'utf8'
    );
    const configuredFiles = await discoverComposeFiles(fixture.dir);
    expect(configuredFiles).toEqual([
      join(fixture.dir, 'docker-compose.yml'),
      join(fixture.dir, 'compose.access.yaml'),
      join(fixture.dir, 'compose.local.yaml'),
    ]);
  });

  it('verifies backup gzip integrity, header, trailer, and SHA-256 sidecar', async () => {
    const dir = await makeTempDir();
    const validPath = join(dir, 'pre-update-latest-2026-12-19T12-00-00Z.desk.gz');
    await writeFile(validPath, makeValidBackupBytes(), { mode: 0o600 });

    const verified = await verifyBackupArchive(validPath);
    expect(verified.sha256).toMatch(/^[0-9a-f]{64}$/);
    expect(verified.bytes).toBeGreaterThan(0);
    const sidecar = await readFile(verified.checksumPath, 'utf8');
    expect(sidecar).toBe(`${verified.sha256}  pre-update-latest-2026-12-19T12-00-00Z.desk.gz\n`);

    const badPath = join(dir, 'corrupt.desk.gz');
    await writeFile(badPath, gzipSync(Buffer.from('invalid-header\n', 'utf8')));
    await expect(verifyBackupArchive(badPath)).rejects.toThrow(/desk-data-v1 header/);
  });

  it('prunes backups older than 14 days while always retaining minimum count', async () => {
    const dir = await makeTempDir();
    const nowMs = Date.parse('2026-12-19T12:00:00Z');
    const oldMs = nowMs - BACKUP_MAX_AGE_MS - 3600_000;
    const recentMs = nowMs - 3600_000;

    for (let i = 1; i <= 5; i += 1) {
      const file = join(dir, `pre-update-latest-2026-11-0${i}T00-00-00Z.desk.gz`);
      await writeFile(file, makeValidBackupBytes());
      await writeFile(`${file}.sha256`, 'abc  file\n');
      const mtime = new Date(i >= 4 ? recentMs : oldMs - (5 - i) * 1000);
      await utimes(file, mtime, mtime);
    }

    const removed = await pruneBackups(dir, 3, BACKUP_MAX_AGE_MS, nowMs);
    expect(removed).toHaveLength(2);
    expect(removed[0]).toContain('2026-11-02');
    expect(removed[1]).toContain('2026-11-01');
  });

  it('renders clean override YAML for desk only or desk plus scanner', () => {
    const deskOnly = renderOverrideYaml({
      deskRef: `${DEFAULT_DESK_IMAGE}@${NEW_DESK_DIGEST}`,
      includeScanner: false,
    });
    expect(deskOnly).toContain('migrate:');
    expect(deskOnly).toContain('api:');
    expect(deskOnly).toContain('worker:');
    expect(deskOnly).not.toContain('scanner:');

    const withScanner = renderOverrideYaml({
      deskRef: `${DEFAULT_DESK_IMAGE}@${NEW_DESK_DIGEST}`,
      scannerRef: `${DEFAULT_SCANNER_IMAGE}@${NEW_SCANNER_DIGEST}`,
      includeScanner: true,
    });
    expect(withScanner).toContain(`image: ${DEFAULT_SCANNER_IMAGE}@${NEW_SCANNER_DIGEST}`);
  });
});

describe('exclusive locking', () => {
  it('exits cleanly when an active lock holder PID is running and reclaims stale locks', async () => {
    const dir = await makeTempDir();
    const lockPath = join(dir, 'autoupdate.lock');

    const first = await acquireLock(lockPath, { pid: 424242, isProcessAlive: () => true });
    expect(first.acquired).toBe(true);

    const blocked = await acquireLock(lockPath, { pid: 555555, isProcessAlive: () => true });
    expect(blocked.acquired).toBe(false);
    expect(blocked.holder?.pid).toBe(424242);

    // Simulate stale lock whose PID is dead.
    const reclaimed = await acquireLock(lockPath, {
      pid: 666666,
      isProcessAlive: (pid) => pid !== 424242,
    });
    expect(reclaimed.acquired).toBe(true);
    expect(reclaimed.staleReclaimed).toBe(true);
    await reclaimed.release?.();
    await expect(stat(lockPath)).rejects.toMatchObject({ code: 'ENOENT' });
  });
});

describe('atomic autoupdate state machine', () => {
  it('exits 0 with zero restarts when running digests already match remote GHCR', async () => {
    const fixture = await createHostFixture(true);
    const { deps, calls } = createSimulator({
      currentDeskDigest: OLD_DESK_DIGEST,
      remoteDeskDigest: OLD_DESK_DIGEST,
      scannerActive: true,
      currentScannerDigest: OLD_SCANNER_DIGEST,
      remoteScannerDigest: OLD_SCANNER_DIGEST,
    });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(0);
    expect(result.status).toBe('up_to_date');
    expect(calls.some((c) => c.includes(' pull '))).toBe(false);
    expect(calls.some((c) => c.includes('backup.mjs'))).toBe(false);
    expect(calls.some((c) => c.includes(' migrate'))).toBe(false);
    expect(calls.some((c) => c.includes(' up '))).toBe(false);
    await assertProtectedFilesUntouched(fixture);
  });

  it('supports --dry-run and --check without pulling, backing up, or restarting', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator();

    const checkResult = await runAutoupdate(baseOptions(fixture, { checkOnly: true }), deps);
    expect(checkResult.exitCode).toBe(0);
    expect(checkResult.status).toBe('update_available');

    const dryResult = await runAutoupdate(baseOptions(fixture, { dryRun: true }), deps);
    expect(dryResult.exitCode).toBe(0);
    expect(dryResult.status).toBe('dry_run');
    expect(calls.some((c) => c.includes(' pull '))).toBe(false);
    expect(calls.some((c) => c.includes(' up '))).toBe(false);
  });

  it('completes a happy-path multi-service update, verifies backup, and preserves host configs', async () => {
    const fixture = await createHostFixture(true);
    const { deps, calls } = createSimulator({
      scannerActive: true,
      advanceSchemaOnMigrate: true,
    });

    const result = await runAutoupdate(baseOptions(fixture, { requireAttestation: true }), deps);
    expect(result.exitCode).toBe(0);
    expect(result.status).toBe('updated');
    expect(result.backupSha256).toMatch(/^[0-9a-f]{64}$/);
    expect(result.services).toEqual(['api', 'worker', 'scanner']);

    // Verify strict execution ordering: pull -> attest -> backup -> migrate -> up --no-build --wait
    const pullIdx = calls.findIndex((c) => c.includes('docker pull'));
    const attestIdx = calls.findIndex((c) => c.includes('gh attestation verify'));
    const backupIdx = calls.findIndex((c) => c.includes('backup.mjs'));
    const migrateIdx = calls.findIndex((c) => c.includes('run --rm --no-deps migrate'));
    const upIdx = calls.findIndex((c) => c.includes('up -d --no-build --wait api worker scanner'));
    expect(pullIdx).toBeGreaterThan(-1);
    expect(attestIdx).toBeGreaterThan(pullIdx);
    expect(backupIdx).toBeGreaterThan(attestIdx);
    expect(migrateIdx).toBeGreaterThan(backupIdx);
    expect(upIdx).toBeGreaterThan(migrateIdx);

    const overrideText = await readFile(join(fixture.dir, OVERRIDE_FILENAME), 'utf8');
    expect(overrideText).toContain(`${DEFAULT_DESK_IMAGE}@${NEW_DESK_DIGEST}`);
    expect(overrideText).toContain(`${DEFAULT_SCANNER_IMAGE}@${NEW_SCANNER_DIGEST}`);

    const state = JSON.parse(
      await readFile(join(fixture.stateDir, ROLLBACK_STATE_FILENAME), 'utf8')
    ) as {
      status: string;
      backupSha256: string;
      previousDigests: { desk: string; scanner: string };
    };
    expect(state.status).toBe('healthy');
    expect(state.backupSha256).toBe(result.backupSha256);
    expect(state.previousDigests.desk).toBe(OLD_DESK_DIGEST);
    expect(state.previousDigests.scanner).toBe(OLD_SCANNER_DIGEST);

    await assertProtectedFilesUntouched(fixture);
  });

  it('aborts cleanly on failed pull with zero backup, migration, or restart', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator({ failPull: true });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('pull_failed');
    expect(calls.some((c) => c.includes('backup.mjs'))).toBe(false);
    expect(calls.some((c) => c.includes('migrate'))).toBe(false);
    expect(calls.some((c) => c.includes(' up '))).toBe(false);
    await assertProtectedFilesUntouched(fixture);
  });

  it('refuses unverified image digests when --require-attestation is enabled', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator({ failAttestation: true });

    const result = await runAutoupdate(baseOptions(fixture, { requireAttestation: true }), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('attestation_failed');
    expect(calls.some((c) => c.includes('backup.mjs'))).toBe(false);
    expect(calls.some((c) => c.includes('migrate'))).toBe(false);
    expect(calls.some((c) => c.includes(' up '))).toBe(false);
  });

  it('aborts cleanly on corrupt pre-update backup before running migrations', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator({ corruptBackup: true });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('backup_failed');
    expect(calls.some((c) => c.includes('migrate'))).toBe(false);
    expect(calls.some((c) => c.includes(' up '))).toBe(false);
  });

  it('aborts cleanly on failed migration, restoring override and leaving running stack intact', async () => {
    const fixture = await createHostFixture();
    const priorOverride = renderOverrideYaml({
      deskRef: `${DEFAULT_DESK_IMAGE}@${OLD_DESK_DIGEST}`,
      includeScanner: false,
    });
    await writeFile(join(fixture.dir, OVERRIDE_FILENAME), priorOverride, 'utf8');

    const { deps, calls } = createSimulator({ failMigrate: true });
    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('migration_failed');
    expect(calls.some((c) => c.includes(' up '))).toBe(false);

    const restoredOverride = await readFile(join(fixture.dir, OVERRIDE_FILENAME), 'utf8');
    expect(restoredOverride).toBe(priorOverride);
    await assertProtectedFilesUntouched(fixture);
  });

  it('restores pre-update DB backup when a multi-migration run fails after partially advancing schema and honors .env PANOPTES_DB_NAME and autoupdate.env channel', async () => {
    const fixture = await createHostFixture();
    await writeFile(
      join(fixture.dir, '.env'),
      'COMPOSE_PROJECT_NAME=panoptes\nPANOPTES_PORT=58080\nPANOPTES_DB_NAME=panoptes_custom\n',
      'utf8'
    );
    await writeFile(
      join(fixture.dir, 'autoupdate.env'),
      'PANOPTES_AUTOUPDATE_CHANNEL=nightly\n',
      'utf8'
    );

    const { deps, calls } = createSimulator({ partialAdvanceOnMigrateFail: true });
    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('migration_failed');
    expect(result.channel).toBe('nightly');
    expect(result.dbRestored).toBe(true);
    expect(calls.some((c) => c.includes('imagetools inspect') && c.includes(':nightly'))).toBe(
      true
    );
    expect(calls.some((c) => c.includes('restore.mjs'))).toBe(true);
    expect(calls.some((c) => c.includes('alter database "panoptes_custom" rename to'))).toBe(true);
  });

  it('automatically rolls back pinned digests when post-swap healthcheck fails (schema unchanged)', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator({
      advanceSchemaOnMigrate: false,
      healthSequence: [{ status: 503, body: { ok: false } }],
      rollbackRecoversHealth: true,
    });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('rolled_back');
    expect(result.dbRestored).toBe(false);
    expect(calls.filter((c) => c.includes('up -d --no-build --wait'))).toHaveLength(2);
    expect(calls.some((c) => c.includes('restore.mjs'))).toBe(false);

    const overrideAfterRollback = await readFile(join(fixture.dir, OVERRIDE_FILENAME), 'utf8');
    expect(overrideAfterRollback).toContain(`${DEFAULT_DESK_IMAGE}@${OLD_DESK_DIGEST}`);
    expect(overrideAfterRollback).not.toContain(NEW_DESK_DIGEST);

    const state = JSON.parse(
      await readFile(join(fixture.stateDir, ROLLBACK_STATE_FILENAME), 'utf8')
    ) as { status: string; dbRestored: boolean };
    expect(state.status).toBe('rolled_back');
    expect(state.dbRestored).toBe(false);
    await assertProtectedFilesUntouched(fixture);
  });

  it('automatically restores pre-update DB backup and previous images when healthcheck fails after schema migration', async () => {
    const fixture = await createHostFixture();
    const { deps, calls } = createSimulator({
      advanceSchemaOnMigrate: true,
      healthSequence: [{ status: 500, body: { ok: false } }],
      rollbackRecoversHealth: true,
    });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('rolled_back');
    expect(result.dbRestored).toBe(true);
    expect(calls.some((c) => c.includes(' stop api worker'))).toBe(true);
    expect(calls.some((c) => c.includes('restore.mjs'))).toBe(true);
    const swapCall = calls.find((c) => c.includes('alter database "panoptes" rename to'));
    expect(swapCall).toBeTruthy();
    // Each ALTER DATABASE must run in its own psql -c flag (never inside a multi-statement transaction block).
    expect(swapCall).toContain('-c "$1" -c "$2" -c "$3"');

    const overrideAfterRollback = await readFile(join(fixture.dir, OVERRIDE_FILENAME), 'utf8');
    expect(overrideAfterRollback).toContain(`${DEFAULT_DESK_IMAGE}@${OLD_DESK_DIGEST}`);
    await assertProtectedFilesUntouched(fixture);
  });

  it('rolls back automatically when /healthz returns 200 but container health reports unhealthy', async () => {
    const fixture = await createHostFixture();
    const { deps } = createSimulator({
      containerHealthAfterSwap: 'unhealthy',
      rollbackRecoversHealth: true,
    });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('rolled_back');
    expect(result.reason).toContain('Waiting for healthy services');
  });

  it('reports rollback_failed with backup checksum diagnostics if post-rollback recovery also fails', async () => {
    const fixture = await createHostFixture();
    const { deps } = createSimulator({
      healthSequence: [{ status: 503, body: { ok: false } }],
      rollbackRecoversHealth: false,
    });

    const result = await runAutoupdate(baseOptions(fixture), deps);
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('rollback_failed');
    expect(result.rollbackError).toContain('Post-rollback healthcheck failed');
    expect(result.backupPath).toBeTruthy();
  });

  it('exits 0 with lock_held when another autoupdate run owns the lockfile', async () => {
    const fixture = await createHostFixture();
    await mkdir(fixture.stateDir, { recursive: true });
    await writeFile(
      fixture.lockFile,
      JSON.stringify({ pid: 999999, token: 'other', startedAt: '2026-12-19T12:00:00Z' }),
      'utf8'
    );

    const { deps, calls } = createSimulator();
    const result = await runAutoupdate(baseOptions(fixture), {
      ...deps,
      isProcessAlive: () => true,
    });
    expect(result.exitCode).toBe(0);
    expect(result.status).toBe('lock_held');
    expect(calls).toHaveLength(0);
  });
});

describe('CLI entrypoint behavior', () => {
  it('supports direct and symlinked --help execution', async () => {
    const dir = await makeTempDir('panoptes-autoupdate-link-');
    const link = join(dir, 'linked-scripts');
    await symlink(resolve('scripts'), link, process.platform === 'win32' ? 'junction' : 'dir');

    for (const folder of ['scripts', link]) {
      const result = spawnSync(process.execPath, [join(folder, 'autoupdate.mjs'), '--help'], {
        encoding: 'utf8',
        timeout: 10_000,
      });
      expect(result.status).toBe(0);
      expect(result.stdout).toContain('Usage: node scripts/autoupdate.mjs');
      expect(result.stdout).toContain('--dry-run');
      expect(result.stdout).toContain('--channel');
    }
  });
});
