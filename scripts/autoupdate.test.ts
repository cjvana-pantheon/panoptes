import { spawnSync } from 'node:child_process';
import { mkdir, mkdtemp, readFile, rm, stat, symlink, utimes, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { gzipSync } from 'node:zlib';
import { afterEach, describe, expect, it } from 'vitest';
import {
  acquireLock,
  BACKUP_MAX_AGE_MS,
  checkAutoupdateDiskSpace,
  DEFAULT_DESK_IMAGE,
  DEFAULT_SCANNER_IMAGE,
  discoverComposeFiles,
  isBlockedIpAddress,
  isProtectedConfigFile,
  OVERRIDE_FILENAME,
  parseArgs,
  pruneBackups,
  renderOverrideYaml,
  ROLLBACK_STATE_FILENAME,
  runAutoupdate,
  sanitizeAutoupdateText,
  sendWebhookNotification,
  validateAndResolveWebhookUrl,
  validateWebhookUrlSyntax,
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
  /** What `docker compose ps` says about the scanner container. */
  scannerState?: string;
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
  diskFreeBytes?: number;
  databaseImage?: string;
  databaseCheck?: 'needed' | 'fails';
  diskTotalBytes?: number;
  webhookResponses?: Array<{ status?: number; throwError?: string }>;
  lookupResults?: Array<{ address: string; family: number }>;
  startAt?: string;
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
          State: config.scannerState ?? 'running',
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

    // docker compose ... run --rm --no-deps ... db -c <check>
    if (args[0] === 'compose' && args.includes('run') && args.includes('db')) {
      if (config.databaseCheck === 'fails') throw new Error('Simulated container failure');
      return { stdout: config.databaseCheck ? 'database-upgrade-needed\n' : '', stderr: '' };
    }

    // docker compose ... config --format json
    if (args[0] === 'compose' && args.includes('config')) {
      const image = config.databaseImage;
      return { stdout: JSON.stringify({ services: image ? { db: { image } } : {} }), stderr: '' };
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

  let clock = Date.parse(config.startAt ?? '2026-12-19T12:00:00Z');
  const now = () => new Date(clock);
  const sleep = async (ms: number) => {
    clock += Math.max(ms, 1000);
    await Promise.resolve();
  };

  const webhookRequests: Array<{
    url: string;
    method?: string | undefined;
    redirect?: string | undefined;
    body: string;
  }> = [];
  let webhookCalls = 0;

  const fetchMock: typeof fetch = (input, init) => {
    const urlStr =
      typeof input === 'string' ? input : input instanceof URL ? input.toString() : input.url;
    if (init?.method === 'POST') {
      webhookCalls += 1;
      webhookRequests.push({
        url: urlStr,
        method: init.method,
        redirect: init.redirect,
        body: typeof init.body === 'string' ? init.body : '',
      });
      const scriptedWh =
        config.webhookResponses?.[Math.min(webhookCalls - 1, config.webhookResponses.length - 1)];
      if (scriptedWh?.throwError) return Promise.reject(new Error(scriptedWh.throwError));
      return Promise.resolve(new Response('ok', { status: scriptedWh?.status ?? 200 }));
    }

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

  const bsize = 4096;
  const totalBytes = config.diskTotalBytes ?? 100 * 1024 ** 3;
  const freeBytes = config.diskFreeBytes ?? 40 * 1024 ** 3;

  const deps: AutoupdateDeps = {
    exec,
    fetch: fetchMock,
    statfs: () =>
      Promise.resolve({
        bsize,
        blocks: Math.floor(totalBytes / bsize),
        bavail: Math.floor(freeBytes / bsize),
      }),
    lookup: () =>
      Promise.resolve(config.lookupResults ?? [{ address: '93.184.216.34', family: 4 }]),
    sleep,
    now,
    pollIntervalMs: 1000,
    onEvent: () => {},
  };

  return { deps, calls, webhookRequests };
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
      'llamacpp.key',
      'litellm.key',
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

/** Serves /healthz on one port only, the way a real desk does, and records every probe. */
function listenOnlyOn(simulator: ReturnType<typeof createSimulator>, port: string) {
  const probes: string[] = [];
  const answer = simulator.deps.fetch;
  if (!answer) throw new Error('Simulator has no fetch');
  const deps: AutoupdateDeps = {
    ...simulator.deps,
    fetch: (input, init) => {
      if (init?.method === 'POST') return answer(input, init);
      const url = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url;
      probes.push(url);
      return new URL(url).port === port
        ? answer(input, init)
        : Promise.reject(new Error('connect ECONNREFUSED'));
    },
  };
  return { deps, probes };
}

describe('health check address', () => {
  /** Parses a real command line for a host fixture, so defaults come from parseArgs. */
  const parseFor = (fixture: HostFixture, argv: string[] = [], env: NodeJS.ProcessEnv = {}) =>
    parseArgs(
      [
        '--compose-dir',
        fixture.dir,
        '--backup-dir',
        fixture.backupDir,
        '--state-dir',
        fixture.stateDir,
        '--lock-file',
        fixture.lockFile,
        '--health-timeout',
        '5',
        ...argv,
      ],
      env
    );

  it('probes the PANOPTES_PORT saved in .env and keeps a healthy update', async () => {
    const fixture = await createHostFixture();
    await writeFile(join(fixture.dir, '.env'), 'PANOPTES_PORT=8080\n', 'utf8');
    const sim = createSimulator({ advanceSchemaOnMigrate: true });
    const { deps, probes } = listenOnlyOn(sim, '8080');

    const result = await runAutoupdate(parseFor(fixture), deps);

    expect(result.status).toBe('updated');
    expect(result.exitCode).toBe(0);
    expect(new Set(probes)).toEqual(new Set(['http://127.0.0.1:8080/healthz']));
    expect(sim.calls.some((call) => call.includes('restore.mjs'))).toBe(false);
    const state = JSON.parse(
      await readFile(join(fixture.stateDir, ROLLBACK_STATE_FILENAME), 'utf8')
    ) as { healthUrl?: string };
    expect(state.healthUrl).toBe('http://127.0.0.1:8080/healthz');
  });

  it('shows the resolved health address in --check and --dry-run', async () => {
    const fixture = await createHostFixture();
    await writeFile(join(fixture.dir, '.env'), 'PANOPTES_PORT="8080"\n', 'utf8');
    for (const flag of ['--check', '--dry-run']) {
      const sim = createSimulator();
      const result = await runAutoupdate(parseFor(fixture, [flag]), sim.deps);
      expect(result.healthUrl, flag).toBe('http://127.0.0.1:8080/healthz');
    }
    const current = createSimulator({ remoteDeskDigest: OLD_DESK_DIGEST });
    const result = await runAutoupdate(parseFor(fixture, ['--check']), current.deps);
    expect(result.status).toBe('up_to_date');
    expect(result.healthUrl).toBe('http://127.0.0.1:8080/healthz');
  });

  it('prefers an explicit URL or port over .env, and ignores an unusable saved port', async () => {
    const fixture = await createHostFixture();
    const check = async (argv: string[], env: NodeJS.ProcessEnv = {}) =>
      (await runAutoupdate(parseFor(fixture, ['--check', ...argv], env), createSimulator().deps))
        .healthUrl;

    await writeFile(join(fixture.dir, '.env'), 'PANOPTES_PORT=8080\n', 'utf8');
    expect(await check(['--health-url', 'http://127.0.0.1:9000/healthz'])).toBe(
      'http://127.0.0.1:9000/healthz'
    );
    expect(
      await check([], { PANOPTES_AUTOUPDATE_HEALTH_URL: 'https://desk.example.com/healthz' })
    ).toBe('https://desk.example.com/healthz');
    expect(await check([], { PANOPTES_PORT: '9100' })).toBe('http://127.0.0.1:9100/healthz');
    expect(await check([], { PANOPTES_PORT: '99999' })).toBe('http://127.0.0.1:8080/healthz');

    for (const saved of [
      'PANOPTES_PORT=99999\n',
      'PANOPTES_PORT=0\n',
      'PANOPTES_PORT=x@evil\n',
      '',
    ]) {
      await writeFile(join(fixture.dir, '.env'), saved, 'utf8');
      expect(await check([]), saved).toBe('http://127.0.0.1:58080/healthz');
    }
  });

  it('reads the saved port the way Compose does, and says when it cannot use it', async () => {
    const fixture = await createHostFixture();
    const check = async (saved: string) => {
      await writeFile(join(fixture.dir, '.env'), saved, 'utf8');
      const { healthUrl, events } = await runAutoupdate(
        parseFor(fixture, ['--check']),
        createSimulator().deps
      );
      return { healthUrl, ignored: events.find((entry) => entry.event === 'saved_port_ignored') };
    };
    for (const saved of [
      'PANOPTES_PORT=8080 # browser port\n',
      'export PANOPTES_PORT=8080\n',
      'PANOPTES_PORT = 8080\r\n',
      'PANOPTES_PORT=9000\nPANOPTES_PORT=8080\n',
    ]) {
      expect(await check(saved), saved).toEqual({
        healthUrl: 'http://127.0.0.1:8080/healthz',
        ignored: undefined,
      });
    }
    expect((await check('PANOPTES_PORT=80800\n')).ignored).toMatchObject({
      level: 'warn',
      healthUrl: 'http://127.0.0.1:58080/healthz',
    });
    expect((await check('PANOPTES_PORT=\n')).ignored).toBeUndefined();
  });

  it('keeps credentials and query text in the health address out of logs and files', async () => {
    const fixture = await createHostFixture();
    const sim = createSimulator({ healthSequence: [{ status: 503 }] });
    const healthUrl = 'https://owner:SyntheticPw99@desk.example.com/healthz?key=SyntheticKey42';
    const result = await runAutoupdate(parseFor(fixture, ['--health-url', healthUrl]), sim.deps);
    const state = await readFile(join(fixture.stateDir, ROLLBACK_STATE_FILENAME), 'utf8');

    expect(result.status).toBe('rolled_back');
    expect(result.healthUrl).toBe('https://desk.example.com/healthz');
    for (const text of [JSON.stringify(result), state]) {
      expect(text).toContain('https://desk.example.com/healthz returned HTTP 503');
      expect(text).not.toMatch(/SyntheticPw99|SyntheticKey42/);
    }
  });
});

describe('hold after a failed release', () => {
  const webhookUrl = 'https://hooks.example.com/panoptes';
  const badRelease: SimulatorConfig = {
    advanceSchemaOnMigrate: true,
    healthSequence: [{ status: 503, body: { ok: false } }],
  };
  const stateFile = (fixture: HostFixture) => join(fixture.stateDir, ROLLBACK_STATE_FILENAME);
  const readState = async (fixture: HostFixture) =>
    JSON.parse(await readFile(stateFile(fixture), 'utf8')) as Record<string, unknown>;
  /** One timer run on a host that is still on the old release, at a given time. */
  const runAt = async (
    fixture: HostFixture,
    startAt: string,
    config: SimulatorConfig = badRelease,
    overrides: Partial<AutoupdateOptions> = {}
  ) => {
    const sim = createSimulator({ startAt, ...config });
    const result = await runAutoupdate(
      baseOptions(fixture, { webhookUrl, ...overrides }),
      sim.deps
    );
    return { result, ...sim };
  };
  const changesAnything = (calls: string[]) =>
    calls.filter(
      (call) =>
        call.startsWith('docker pull') ||
        /backup\.mjs|restore\.mjs| stop | up -d | run --rm /.test(call)
    );

  it('does not reinstall a release it just rolled back', async () => {
    const fixture = await createHostFixture();
    const first = await runAt(fixture, '2026-12-19T12:00:00Z');
    expect(first.result.status).toBe('rolled_back');
    expect(first.webhookRequests).toHaveLength(1);
    const stateAfterFailure = await readFile(stateFile(fixture), 'utf8');

    const second = await runAt(fixture, '2026-12-19T12:15:00Z');
    expect(second.result.status).toBe('update_held');
    expect(second.result.exitCode).toBe(0);
    expect(changesAnything(second.calls)).toEqual([]);
    expect(second.webhookRequests).toEqual([]);
    expect(await readFile(stateFile(fixture), 'utf8')).toBe(stateAfterFailure);

    const held = second.result.events.find((entry) => entry.event === 'update_held');
    expect(held?.level).toBe('warn');
    expect(held).toMatchObject({
      failedStatus: 'rolled_back',
      failureCount: 1,
      backupPath: first.result.backupPath,
    });
    expect(String(held?.['reason'])).toContain('503');
    expect(Date.parse(String(held?.['nextRetryAt']))).toBe(
      Date.parse(String(held?.['failedAt'])) + 6 * 60 * 60 * 1000
    );
  });

  it('holds a release whose migration failed, and one whose rollback failed', async () => {
    // A failed rollback can leave the desk down, so the timer must keep reporting a failure.
    const failures: Array<[string, SimulatorConfig, number]> = [
      ['migration_failed', { failMigrate: true }, 0],
      ['rollback_failed', { ...badRelease, rollbackRecoversHealth: false }, 1],
    ];
    for (const [status, config, exitCode] of failures) {
      const fixture = await createHostFixture();
      const first = await runAt(fixture, '2026-12-19T12:00:00Z', config);
      expect(first.result.status).toBe(status);
      const second = await runAt(fixture, '2026-12-19T12:15:00Z', config);
      expect(second.result.status, status).toBe('update_held');
      expect(second.result.exitCode, status).toBe(exitCode);
      const held = second.result.events.find((entry) => entry.event === 'update_held');
      expect(held?.level, status).toBe(exitCode === 0 ? 'warn' : 'error');
      expect(Boolean(second.result.hold?.rollbackError), status).toBe(exitCode === 1);
      expect(second.result.hold?.reason, status).toBeTruthy();
      expect(second.webhookRequests, status).toEqual([]);
      expect(changesAnything(second.calls), status).toEqual([]);
    }
  });

  it('exits non-zero while it holds a failed migration that could not be undone', async () => {
    const fixture = await createHostFixture();
    await runAt(fixture, '2026-12-19T12:00:00Z', { failMigrate: true });
    const state = { ...(await readState(fixture)), rollbackError: 'restore failed' };
    await writeFile(stateFile(fixture), JSON.stringify(state), 'utf8');
    const held = await runAt(fixture, '2026-12-19T12:15:00Z', { failMigrate: true });
    expect(held.result).toMatchObject({
      status: 'update_held',
      exitCode: 1,
      hold: { failedStatus: 'migration_failed', rollbackError: 'restore failed' },
    });
  });

  it('keeps holding the desk release while the scanner is stopped', async () => {
    const fixture = await createHostFixture(true);
    const withScanner: SimulatorConfig = { ...badRelease, scannerActive: true };
    expect((await runAt(fixture, '2026-12-19T12:00:00Z', withScanner)).result.status).toBe(
      'rolled_back'
    );
    for (const scannerState of ['exited', 'restarting']) {
      const run = await runAt(fixture, '2026-12-19T12:15:00Z', { ...withScanner, scannerState });
      expect(run.result.status, scannerState).toBe('update_held');
      expect(changesAnything(run.calls), scannerState).toEqual([]);
    }
    const later = { ...withScanner, scannerState: 'exited' };
    await runAt(fixture, '2026-12-19T18:15:00Z', later);
    expect((await readState(fixture))['failureCount']).toBe(2);
  });

  it('goes ahead when only the scanner has a new release', async () => {
    const fixture = await createHostFixture(true);
    await runAt(fixture, '2026-12-19T12:00:00Z', { ...badRelease, scannerActive: true });
    const next = await runAt(fixture, '2026-12-19T12:15:00Z', {
      scannerActive: true,
      remoteScannerDigest: 'sha256:' + '9'.repeat(64),
    });
    expect(next.result.status).toBe('updated');
  });

  it('redacts secrets in the reason it repeats', async () => {
    const fixture = await createHostFixture();
    const config: SimulatorConfig = {
      ...badRelease,
      healthSequence: [
        {
          status: 500,
          throwError: 'failed postgresql://panoptes_app:SyntheticPw99@127.0.0.1/desk',
        },
      ],
    };
    await runAt(fixture, '2026-12-19T12:00:00Z', config);
    const held = await runAt(fixture, '2026-12-19T12:15:00Z', config);
    expect(held.result.hold?.reason).toContain('[REDACTED]');
    expect(JSON.stringify(held.result)).not.toContain('SyntheticPw99');
  });

  it('retries after six hours, then holds for a day at a time', async () => {
    const fixture = await createHostFixture();
    const statusAt = async (at: string) => (await runAt(fixture, at)).result.status;

    expect(await statusAt('2026-12-19T12:00:00Z')).toBe('rolled_back');
    expect(await statusAt('2026-12-19T17:45:00Z')).toBe('update_held');
    expect(await statusAt('2026-12-19T18:15:00Z')).toBe('rolled_back');
    expect((await readState(fixture))['failureCount']).toBe(2);
    expect(await statusAt('2026-12-20T17:45:00Z')).toBe('update_held');
    expect(await statusAt('2026-12-20T18:45:00Z')).toBe('rolled_back');
    expect((await readState(fixture))['failureCount']).toBe(3);
    expect(await statusAt('2026-12-21T18:15:00Z')).toBe('update_held');
    expect(await statusAt('2026-12-21T19:15:00Z')).toBe('rolled_back');
  });

  it('goes ahead when only the hidden part of the health address was corrected', async () => {
    const address = (key: string) => `http://127.0.0.1:58080/healthz?key=${key}`;
    const fixture = await createHostFixture();
    const wrong = { healthUrl: address('SyntheticOldKey') };
    await runAt(fixture, '2026-12-19T12:00:00Z', badRelease, wrong);
    const same = await runAt(fixture, '2026-12-19T12:15:00Z', badRelease, wrong);
    expect(same.result.status).toBe('update_held');
    expect(await readFile(stateFile(fixture), 'utf8')).not.toContain('SyntheticOldKey');

    const good: SimulatorConfig = { advanceSchemaOnMigrate: true };
    const right = { healthUrl: address('SyntheticNewKey') };
    const next = await runAt(fixture, '2026-12-19T12:30:00Z', good, right);
    expect(next.result.status).toBe('updated');
  });

  it('goes ahead for a new release, for --retry-failed, and for another health address', async () => {
    const good: SimulatorConfig = { advanceSchemaOnMigrate: true };
    const cases: Array<[string, SimulatorConfig, Partial<AutoupdateOptions>]> = [
      ['new digest', { ...good, remoteDeskDigest: 'sha256:' + 'e'.repeat(64) }, {}],
      ['--retry-failed', good, { retryFailed: true }],
      ['another health address', good, { healthUrl: 'http://127.0.0.1:8080/healthz' }],
    ];
    for (const [name, config, overrides] of cases) {
      const fixture = await createHostFixture();
      await runAt(fixture, '2026-12-19T12:00:00Z');
      const next = await runAt(fixture, '2026-12-19T12:15:00Z', config, overrides);
      expect(next.result.status, name).toBe('updated');
    }
    expect(parseArgs(['--retry-failed'], {}).retryFailed).toBe(true);
    expect(parseArgs([], {}).retryFailed).toBe(false);
  });

  it('starts the count again for a new release', async () => {
    const fixture = await createHostFixture();
    await runAt(fixture, '2026-12-19T12:00:00Z');
    await runAt(fixture, '2026-12-19T12:15:00Z', badRelease, { retryFailed: true });
    expect((await readState(fixture))['failureCount']).toBe(2);
    await runAt(fixture, '2026-12-19T12:30:00Z', {
      ...badRelease,
      remoteDeskDigest: 'sha256:' + 'e'.repeat(64),
    });
    expect((await readState(fixture))['failureCount']).toBe(1);
  });

  it('never holds on a state file it cannot trust', async () => {
    const good: SimulatorConfig = { advanceSchemaOnMigrate: true };
    const edits: Array<[string, (state: Record<string, unknown>) => string]> = [
      ['not JSON', () => '{"status":"rolled_back"'],
      ['not an object', () => 'null'],
      ['in progress', (state) => JSON.stringify({ ...state, status: 'in_progress' })],
      ['no retry time', (state) => JSON.stringify({ ...state, nextRetryAt: undefined })],
      ['bad retry time', (state) => JSON.stringify({ ...state, nextRetryAt: 'soon' })],
      [
        'retry time years away',
        (state) => JSON.stringify({ ...state, nextRetryAt: '2036-12-19T12:00:00.000Z' }),
      ],
    ];
    for (const [name, edit] of edits) {
      const fixture = await createHostFixture();
      await runAt(fixture, '2026-12-19T12:00:00Z');
      await writeFile(stateFile(fixture), edit(await readState(fixture)), 'utf8');
      const next = await runAt(fixture, '2026-12-19T12:15:00Z', good);
      expect(next.result.status, name).toBe('updated');
    }
  });

  it('reports the hold in --check and --dry-run without changing anything', async () => {
    const fixture = await createHostFixture();
    await runAt(fixture, '2026-12-19T12:00:00Z');
    for (const [flags, status] of [
      [{ checkOnly: true }, 'update_available'],
      [{ dryRun: true }, 'dry_run'],
    ] as const) {
      const run = await runAt(fixture, '2026-12-19T12:15:00Z', badRelease, flags);
      expect(run.result.status).toBe(status);
      expect(run.result.hold).toMatchObject({ failedStatus: 'rolled_back', failureCount: 1 });
      expect(changesAnything(run.calls)).toEqual([]);
    }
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

describe('pre-flight disk check, structured JSON summary, and SSRF-guarded webhook notifications', () => {
  it.each([
    ['needed', 'database_upgrade_required'],
    ['fails', 'database_check_failed'],
  ] as const)(
    'leaves everything running when the PostgreSQL 19 data check reports "%s"',
    async (databaseCheck, status) => {
      const fixture = await createHostFixture();
      const { deps, calls } = createSimulator({
        databaseImage: 'postgres:19@sha256:' + 'a'.repeat(64),
        databaseCheck,
      });
      const result = await runAutoupdate(baseOptions(fixture), deps);
      expect(result.exitCode).toBe(1);
      expect(result.status).toBe(status);
      expect(result.summary?.status).toBe(status);
      for (const step of [' pull ', 'backup.mjs', ' migrate', ' stop ', ' up ']) {
        expect(calls.some((c) => c.includes(step))).toBe(false);
      }
    }
  );

  it.each(['postgres:17@sha256:' + 'a'.repeat(64), 'postgres:19@sha256:' + 'a'.repeat(64), ''])(
    'updates normally with moved, older or external data (%s)',
    async (databaseImage) => {
      const fixture = await createHostFixture();
      const { deps, calls } = createSimulator({ databaseImage });
      const result = await runAutoupdate(baseOptions(fixture), deps);
      expect(result.status).toBe('updated');
      const probed = calls.some((c) => c.includes('--entrypoint sh db'));
      expect(probed).toBe(databaseImage.startsWith('postgres:19'));
    }
  );

  it('refuses unsafe upgrade before pull or backup when free disk space is critically low', async () => {
    const fixture = await createHostFixture();
    const { deps, calls, webhookRequests } = createSimulator({
      diskTotalBytes: 20 * 1024 ** 3,
      diskFreeBytes: 256 * 1024 * 1024, // 256 MiB < 1024 MiB threshold
    });

    const result = await runAutoupdate(
      baseOptions(fixture, {
        webhookUrl: 'https://hooks.northwind.example/panoptes-updates',
      }),
      deps
    );
    expect(result.exitCode).toBe(1);
    expect(result.status).toBe('insufficient_disk');
    expect(result.disk?.ok).toBe(false);
    expect(result.summary?.status).toBe('insufficient_disk');
    expect(result.summary?.ok).toBe(false);
    expect(calls.some((c) => c.includes(' pull '))).toBe(false);
    expect(calls.some((c) => c.includes('backup.mjs'))).toBe(false);
    expect(calls.some((c) => c.includes('migrate'))).toBe(false);
    expect(result.events.some((e) => e.event === 'disk_space_insufficient')).toBe(true);
    expect(result.events.some((e) => e.event === 'update_summary')).toBe(true);
    expect(webhookRequests).toHaveLength(1);
    expect(webhookRequests[0]?.redirect).toBe('error');

    // Direct helper check for low percentage
    const pctLow = await checkAutoupdateDiskSpace(
      fixture.dir,
      { minBytes: 512 * 1024 * 1024, minPercent: 10 },
      {
        statfs: () =>
          Promise.resolve({
            bsize: 4096,
            blocks: 100_000_000,
            bavail: 4_000_000, // 4% free
          }),
      }
    );
    expect(pctLow.ok).toBe(false);
  });

  it('enforces strict HTTPS and SSRF blocklists for webhook URLs and resolved DNS IPs', async () => {
    for (const badUrl of [
      'http://hooks.northwind.example/notify',
      'file:///etc/passwd',
      'https://user:pass@hooks.northwind.example/notify',
      'https://localhost/hook',
      'https://svc.internal/hook',
      'https://printer.local/hook',
      'https://intranet/hook',
      'https://127.0.0.1/hook',
      'https://10.0.0.1/hook',
      'https://169.254.169.254/latest/meta-data',
      'https://172.16.0.5/hook',
      'https://192.168.1.10/hook',
      'https://100.64.0.1/hook',
      'https://[::1]/hook',
      'https://[fc00::1]/hook',
      'https://[fe80::1]/hook',
    ]) {
      expect(() => validateWebhookUrlSyntax(badUrl), badUrl).toThrow();
    }

    expect(() =>
      parseArgs(['--webhook-url', 'http://hooks.northwind.example/insecure'], {})
    ).toThrow(/https/);
    expect(
      parseArgs(
        ['--webhook-url', 'https://hooks.northwind.example/updates', '--min-disk-mb', '2048'],
        {}
      )
    ).toMatchObject({
      webhookUrl: 'https://hooks.northwind.example/updates',
      minDiskFreeMb: 2048,
    });

    for (const blockedIp of [
      '127.0.0.1',
      '10.1.2.3',
      '169.254.169.254',
      '172.20.0.1',
      '192.168.0.1',
      '100.64.1.1',
      '::1',
      'fc00::1',
      'fe80::1',
      '::ffff:127.0.0.1',
      '::ffff:169.254.169.254',
    ]) {
      expect(isBlockedIpAddress(blockedIp), blockedIp).toBe(true);
    }
    expect(isBlockedIpAddress('93.184.216.34')).toBe(false);

    // DNS rebinding / private resolution must be blocked
    await expect(
      validateAndResolveWebhookUrl('https://rebind.northwind.example/hook', {
        lookup: () => Promise.resolve([{ address: '169.254.169.254', family: 4 }]),
      })
    ).rejects.toThrow(/blocked private\/reserved IP/);
  });

  it('emits sanitized JSON summary and posts webhook on upgrade success and automatic rollback with zero secret leakage', async () => {
    const fixture = await createHostFixture();
    await writeFile(
      join(fixture.dir, 'autoupdate.env'),
      'PANOPTES_AUTOUPDATE_WEBHOOK_URL=https://hooks.northwind.example/secops\n',
      'utf8'
    );

    // 1. Happy path upgrade posts sanitized summary
    const okSim = createSimulator({ advanceSchemaOnMigrate: true });
    const okResult = await runAutoupdate(baseOptions(fixture), okSim.deps);
    expect(okResult.exitCode).toBe(0);
    expect(okResult.status).toBe('updated');
    expect(okResult.summary).toMatchObject({
      schemaVersion: 1,
      event: 'panoptes.autoupdate',
      status: 'updated',
      ok: true,
      migrationsAdvanced: true,
      dbRestored: false,
      backupVerified: true,
    });
    expect(okResult.webhook?.sent).toBe(true);
    expect(okSim.webhookRequests).toHaveLength(1);
    const okPayload = JSON.parse(okSim.webhookRequests[0]?.body ?? '{}') as Record<string, unknown>;
    expect(okPayload.status).toBe('updated');
    expect(okPayload.backupPath).toBeUndefined();

    // 2. Rollback with secret-shaped error message redacts secrets before webhook emission
    const rbSim = createSimulator({
      advanceSchemaOnMigrate: true,
      healthSequence: [
        {
          status: 500,
          throwError:
            'failed postgresql://panoptes_app:UltraSecretDbPw99@127.0.0.1:55432/panoptes Bearer eyJhbGciOiJIUzI1NiJ9.topsecret',
        },
      ],
      rollbackRecoversHealth: true,
    });
    const rbResult = await runAutoupdate(baseOptions(fixture), rbSim.deps);
    expect(rbResult.exitCode).toBe(1);
    expect(rbResult.status).toBe('rolled_back');
    expect(rbResult.summary?.dbRestored).toBe(true);
    expect(rbSim.webhookRequests).toHaveLength(1);
    const rbBody = rbSim.webhookRequests[0]?.body ?? '';
    expect(rbBody).toContain('"status":"rolled_back"');
    expect(rbBody).toContain('"dbRestored":true');
    expect(rbBody).not.toContain('UltraSecretDbPw99');
    expect(rbBody).not.toContain('eyJhbGciOiJIUzI1NiJ9');
    expect(rbBody).toContain('[REDACTED]');

    // 3. Webhook transport failure must not flip an updated run to non-zero exit
    const whFailSim = createSimulator({
      webhookResponses: [{ throwError: 'webhook timeout' }],
    });
    // Step 2 rolled this same release back, so it is on hold unless the operator retries it.
    const whFailRes = await runAutoupdate(
      baseOptions(fixture, { retryFailed: true }),
      whFailSim.deps
    );
    expect(whFailRes.exitCode).toBe(0);
    expect(whFailRes.status).toBe('updated');
    expect(whFailRes.webhook?.sent).toBe(false);
    expect(whFailRes.events.some((e) => e.event === 'webhook_failed')).toBe(true);

    // Direct helper test
    expect(sanitizeAutoupdateText('PANOPTES_OIDC_CLIENT_SECRET=raw-secret-123')).toBe(
      'PANOPTES_OIDC_CLIENT_SECRET=[REDACTED]'
    );
    const skipped = await sendWebhookNotification('', okResult.summary!);
    expect(skipped.skipped).toBe(true);
  });
});
