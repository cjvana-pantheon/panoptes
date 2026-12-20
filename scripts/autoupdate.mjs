// Atomic GHCR auto-updater for self-hosted Panoptes installations.
// Zero external dependencies; uses Node.js 24 built-ins only.
import { execFile } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { createReadStream } from 'node:fs';
import {
  chmod,
  lstat,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  stat,
  unlink,
  writeFile,
} from 'node:fs/promises';
import { hostname } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { createGunzip } from 'node:zlib';
import { isCommand } from './entrypoint.mjs';

export const DEFAULT_DESK_IMAGE = 'ghcr.io/eventools-io/panoptes/desk';
export const DEFAULT_SCANNER_IMAGE = 'ghcr.io/eventools-io/panoptes/scanner';
export const DEFAULT_CHANNEL = 'latest';
export const DEFAULT_HEALTH_TIMEOUT_SEC = 90;
export const DEFAULT_RETAIN_BACKUPS = 5;
export const BACKUP_MAX_AGE_MS = 14 * 24 * 60 * 60 * 1000;
export const OVERRIDE_FILENAME = 'compose.autoupdate.override.yaml';
export const ROLLBACK_STATE_FILENAME = 'rollback-state.json';

// Host-local configuration files that autoupdate must never overwrite or remove.
export const PROTECTED_HOST_FILES = new Set([
  'compose.local.yaml',
  'compose.access.yaml',
  'compose.models.yaml',
  'compose.scanner.yaml',
  '.env',
  'autoupdate.env',
  'scanner.env',
  'worker.env',
  'monitor-config.json',
  'model-key-encryption.private',
  'scanner-github-token.private',
  'trusted_proxy_secret',
  'oidc-client-secret.private',
  'openrouter.key',
  'anthropic.key',
  'openai.key',
  'gemini.key',
  'ollama.key',
]);

export const HOST_OVERLAY_CANDIDATES = ['compose.local.yaml'];

const REPO_ROOT = resolve(import.meta.dirname, '..');
const CHANNEL_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const IMAGE_REPO_RE = /^[a-z0-9][a-z0-9._/-]{1,250}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;

export class AutoupdateError extends Error {
  constructor(code, message, details = {}) {
    super(message);
    this.name = 'AutoupdateError';
    this.code = code;
    this.details = details;
  }
}

export function isProtectedConfigFile(filePath) {
  return PROTECTED_HOST_FILES.has(basename(filePath));
}

export function usageText() {
  return [
    'Usage: node scripts/autoupdate.mjs [options]',
    '',
    'Options:',
    '  --dry-run                  Check remote digests and print planned actions only',
    '  --check                    Check whether a newer GHCR digest is available',
    '  --channel <tag>            GHCR channel tag (default: latest; e.g. latest, main)',
    '  --pin <tag>                Pin to an explicit image tag (e.g. v1.0.0)',
    '  --compose-dir <path>       Directory containing Compose files and .env',
    '  --compose-files <list>     Comma- or colon-separated Compose files',
    '  --backup-dir <path>        Directory for verified pre-update backups',
    '  --state-dir <path>         Directory for rollback-state.json',
    '  --lock-file <path>         Exclusive lockfile path',
    '  --health-url <url>         Health endpoint URL (default: http://127.0.0.1:58080/healthz)',
    '  --health-timeout <sec>     Post-update health timeout in seconds (default: 90)',
    '  --desk-image <repo>        Desk GHCR image repository',
    '  --scanner-image <repo>     Scanner GHCR image repository',
    '  --require-attestation      Require gh attestation verify before updating',
    '  --retain-backups <count>   Minimum pre-update backups to retain (default: 5)',
    '  --json                     Emit structured JSON logs',
    '  --help                     Show this help text',
  ].join('\n');
}

function parsePositiveInt(raw, flagName, min, max) {
  if (!/^[0-9]+$/.test(String(raw))) {
    throw new AutoupdateError(
      'invalid_argument',
      `${flagName} must be an integer between ${min} and ${max}.`
    );
  }
  const value = Number.parseInt(String(raw), 10);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new AutoupdateError('invalid_argument', `${flagName} must be between ${min} and ${max}.`);
  }
  return value;
}

function splitComposeList(raw) {
  if (!raw || !raw.trim()) return [];
  const separator = raw.includes(',') ? ',' : ':';
  return raw
    .split(separator)
    .map((entry) => entry.trim())
    .filter(Boolean);
}

export function parseArgs(argv, env = process.env) {
  const port =
    env.PANOPTES_PORT && /^[0-9]{1,5}$/.test(env.PANOPTES_PORT) ? env.PANOPTES_PORT : '58080';
  const options = {
    help: false,
    dryRun: false,
    checkOnly: false,
    json: false,
    channel: env.PANOPTES_AUTOUPDATE_CHANNEL || DEFAULT_CHANNEL,
    composeDir: resolve(env.PANOPTES_AUTOUPDATE_COMPOSE_DIR || REPO_ROOT),
    composeFiles: env.PANOPTES_AUTOUPDATE_COMPOSE_FILES
      ? splitComposeList(env.PANOPTES_AUTOUPDATE_COMPOSE_FILES)
      : [],
    backupDir: env.PANOPTES_AUTOUPDATE_BACKUP_DIR
      ? resolve(env.PANOPTES_AUTOUPDATE_BACKUP_DIR)
      : '',
    stateDir: env.PANOPTES_AUTOUPDATE_STATE_DIR ? resolve(env.PANOPTES_AUTOUPDATE_STATE_DIR) : '',
    lockFile: env.PANOPTES_AUTOUPDATE_LOCK_FILE ? resolve(env.PANOPTES_AUTOUPDATE_LOCK_FILE) : '',
    healthUrl: env.PANOPTES_AUTOUPDATE_HEALTH_URL || `http://127.0.0.1:${port}/healthz`,
    healthTimeoutSec: env.PANOPTES_AUTOUPDATE_HEALTH_TIMEOUT
      ? parsePositiveInt(
          env.PANOPTES_AUTOUPDATE_HEALTH_TIMEOUT,
          'PANOPTES_AUTOUPDATE_HEALTH_TIMEOUT',
          1,
          600
        )
      : DEFAULT_HEALTH_TIMEOUT_SEC,
    deskImage: env.PANOPTES_AUTOUPDATE_DESK_IMAGE || DEFAULT_DESK_IMAGE,
    scannerImage: env.PANOPTES_AUTOUPDATE_SCANNER_IMAGE || DEFAULT_SCANNER_IMAGE,
    requireAttestation: env.PANOPTES_AUTOUPDATE_REQUIRE_ATTESTATION === 'true',
    retainBackups: env.PANOPTES_AUTOUPDATE_RETAIN_BACKUPS
      ? parsePositiveInt(
          env.PANOPTES_AUTOUPDATE_RETAIN_BACKUPS,
          'PANOPTES_AUTOUPDATE_RETAIN_BACKUPS',
          1,
          100
        )
      : DEFAULT_RETAIN_BACKUPS,
    dbName: env.PANOPTES_DB_NAME || 'panoptes',
    dbNameFromEnv: Boolean(env.PANOPTES_DB_NAME),
    channelFromCli: false,
    envComposeFile: env.COMPOSE_FILE || '',
  };

  let pinnedTag = '';
  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eq = token.indexOf('=');
    const flag = eq >= 0 ? token.slice(0, eq) : token;
    const inlineValue = eq >= 0 ? token.slice(eq + 1) : null;
    const nextValue = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      const value = argv[i];
      if (value === undefined || value.startsWith('--')) {
        throw new AutoupdateError('invalid_argument', `Missing value for ${flag}.`);
      }
      return value;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--dry-run':
        options.dryRun = true;
        break;
      case '--check':
        options.checkOnly = true;
        break;
      case '--json':
        options.json = true;
        break;
      case '--require-attestation':
        options.requireAttestation = true;
        break;
      case '--channel':
        options.channel = nextValue();
        options.channelFromCli = true;
        break;
      case '--pin':
        pinnedTag = nextValue();
        options.channelFromCli = true;
        break;
      case '--compose-dir':
        options.composeDir = resolve(nextValue());
        break;
      case '--compose-files':
        options.composeFiles = splitComposeList(nextValue());
        break;
      case '--backup-dir':
        options.backupDir = resolve(nextValue());
        break;
      case '--state-dir':
        options.stateDir = resolve(nextValue());
        break;
      case '--lock-file':
        options.lockFile = resolve(nextValue());
        break;
      case '--health-url':
        options.healthUrl = nextValue();
        break;
      case '--health-timeout':
        options.healthTimeoutSec = parsePositiveInt(nextValue(), '--health-timeout', 1, 600);
        break;
      case '--desk-image':
        options.deskImage = nextValue();
        break;
      case '--scanner-image':
        options.scannerImage = nextValue();
        break;
      case '--retain-backups':
        options.retainBackups = parsePositiveInt(nextValue(), '--retain-backups', 1, 100);
        break;
      default:
        throw new AutoupdateError('invalid_argument', `Unknown argument: ${flag}.`);
    }
  }

  if (options.help) return options;

  if (pinnedTag) options.channel = pinnedTag;
  if (!CHANNEL_RE.test(options.channel) || options.channel.includes('..')) {
    throw new AutoupdateError('invalid_argument', `Invalid channel or tag: ${options.channel}`);
  }
  if (!IMAGE_REPO_RE.test(options.deskImage) || options.deskImage.includes('..')) {
    throw new AutoupdateError(
      'invalid_argument',
      `Invalid desk image repository: ${options.deskImage}`
    );
  }
  if (!IMAGE_REPO_RE.test(options.scannerImage) || options.scannerImage.includes('..')) {
    throw new AutoupdateError(
      'invalid_argument',
      `Invalid scanner image repository: ${options.scannerImage}`
    );
  }
  if (!DB_NAME_RE.test(options.dbName) || /^(?:pg_|postgres$|template[01]$)/.test(options.dbName)) {
    throw new AutoupdateError('invalid_argument', `Invalid PANOPTES_DB_NAME: ${options.dbName}`);
  }

  let parsedHealth;
  try {
    parsedHealth = new URL(options.healthUrl);
  } catch {
    throw new AutoupdateError('invalid_argument', `Invalid --health-url: ${options.healthUrl}`);
  }
  if (parsedHealth.protocol !== 'http:' && parsedHealth.protocol !== 'https:') {
    throw new AutoupdateError('invalid_argument', '--health-url must use http or https.');
  }

  if (!options.backupDir) options.backupDir = join(options.composeDir, 'backups', 'autoupdate');
  if (!options.stateDir) options.stateDir = options.backupDir;
  if (!options.lockFile) options.lockFile = join(options.stateDir, 'panoptes-autoupdate.lock');

  if (isProtectedConfigFile(options.lockFile)) {
    throw new AutoupdateError(
      'invalid_argument',
      `Lockfile cannot target protected host file ${basename(options.lockFile)}.`
    );
  }

  return options;
}

function defaultIsProcessAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

async function inspectExistingLock(lockPath, isProcessAlive, now) {
  let lockHandle;
  try {
    lockHandle = await open(lockPath, 'r');
    const raw = await lockHandle.readFile('utf8');
    const holder = JSON.parse(raw);
    if (holder && Number.isInteger(holder.pid)) {
      return { holder, stale: !isProcessAlive(holder.pid), missing: false };
    }
    const info = await lockHandle.stat();
    return { holder, stale: now().getTime() - info.mtimeMs > 10_000, missing: false };
  } catch (readError) {
    if (readError?.code === 'ENOENT') {
      return { holder: null, stale: false, missing: true };
    }
    if (lockHandle) {
      try {
        const info = await lockHandle.stat();
        return { holder: null, stale: now().getTime() - info.mtimeMs > 10_000, missing: false };
      } catch {
        // Leave stale as false when lockfile metadata cannot be read.
      }
    }
    return { holder: null, stale: false, missing: false };
  } finally {
    await lockHandle?.close().catch(() => undefined);
  }
}

export async function acquireLock(lockPath, deps = {}) {
  const isProcessAlive = deps.isProcessAlive ?? defaultIsProcessAlive;
  const pid = deps.pid ?? process.pid;
  const now = deps.now ?? (() => new Date());
  const token = randomUUID();

  if (isProtectedConfigFile(lockPath)) {
    throw new AutoupdateError(
      'protected_file',
      `Refusing to use protected file as lock: ${lockPath}`
    );
  }

  await mkdir(dirname(lockPath), { recursive: true, mode: 0o700 });

  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const handle = await open(lockPath, 'wx', 0o600);
      try {
        const payload = JSON.stringify({
          pid,
          token,
          hostname: hostname(),
          startedAt: now().toISOString(),
        });
        await handle.writeFile(payload + '\n', 'utf8');
        await handle.sync();
      } finally {
        await handle.close();
      }
      return {
        acquired: true,
        staleReclaimed: attempt > 0,
        release: async () => {
          try {
            const raw = await readFile(lockPath, 'utf8');
            const parsed = JSON.parse(raw);
            if (parsed && parsed.token === token) {
              await unlink(lockPath);
            }
          } catch (error) {
            if (error?.code !== 'ENOENT') {
              // Best-effort cleanup; avoid masking primary result.
            }
          }
        },
      };
    } catch (error) {
      if (error?.code !== 'EEXIST') throw error;

      const { holder, stale, missing } = await inspectExistingLock(lockPath, isProcessAlive, now);
      if (missing) {
        continue;
      }

      if (!stale || attempt === 1) {
        return { acquired: false, holder };
      }

      try {
        await unlink(lockPath);
      } catch (unlinkError) {
        if (unlinkError?.code !== 'ENOENT') {
          return { acquired: false, holder };
        }
      }
    }
  }

  return { acquired: false, holder: null };
}

async function fileExists(targetPath) {
  try {
    const info = await lstat(targetPath);
    return info.isFile();
  } catch {
    return false;
  }
}

export async function discoverComposeFiles(composeDir, explicitFiles = [], envComposeFile = '') {
  const overridePath = resolve(composeDir, OVERRIDE_FILENAME);
  const dotEnvComposeFile =
    explicitFiles.length === 0 && !envComposeFile
      ? await readDotEnvValue(composeDir, 'COMPOSE_FILE')
      : '';
  const effectiveComposeFile = envComposeFile || dotEnvComposeFile;
  const candidates =
    explicitFiles.length > 0 ? explicitFiles : splitComposeList(effectiveComposeFile);

  if (candidates.length > 0) {
    const resolved = [];
    for (const candidate of candidates) {
      const fullPath = resolve(composeDir, candidate);
      if (fullPath === overridePath) continue;
      if (!(await fileExists(fullPath))) {
        throw new AutoupdateError('missing_compose_file', `Compose file not found: ${fullPath}`);
      }
      if (!resolved.includes(fullPath)) resolved.push(fullPath);
    }
    if (resolved.length === 0) {
      throw new AutoupdateError('missing_compose_file', 'No base Compose file was provided.');
    }
    return resolved;
  }

  const baseCandidates = ['docker-compose.yml', 'compose.yaml'];
  let baseFile = '';
  for (const name of baseCandidates) {
    const candidate = resolve(composeDir, name);
    if (await fileExists(candidate)) {
      baseFile = candidate;
      break;
    }
  }
  if (!baseFile) {
    throw new AutoupdateError(
      'missing_compose_file',
      `Neither docker-compose.yml nor compose.yaml found in ${composeDir}.`
    );
  }

  const files = [baseFile];
  for (const overlay of HOST_OVERLAY_CANDIDATES) {
    const overlayPath = resolve(composeDir, overlay);
    if (await fileExists(overlayPath)) {
      files.push(overlayPath);
    }
  }
  return files;
}

export function renderOverrideYaml({ deskRef, scannerRef, includeScanner }) {
  const lines = [
    '# Managed by scripts/autoupdate.mjs. Host-local overlays and .env files remain untouched.',
    'services:',
    '  migrate:',
    `    image: ${deskRef}`,
    '  api:',
    `    image: ${deskRef}`,
    '  worker:',
    `    image: ${deskRef}`,
  ];
  if (includeScanner && scannerRef) {
    lines.push('  scanner:', `    image: ${scannerRef}`);
  }
  lines.push('');
  return lines.join('\n');
}

async function writeAtomicFile(targetPath, content, mode = 0o600) {
  if (isProtectedConfigFile(targetPath)) {
    throw new AutoupdateError(
      'protected_file',
      `Refusing to overwrite protected host config file: ${targetPath}`
    );
  }
  await mkdir(dirname(targetPath), { recursive: true, mode: 0o700 });
  const tempPath = join(dirname(targetPath), `.${basename(targetPath)}.${randomUUID()}.tmp`);
  await writeFile(tempPath, content, { encoding: 'utf8', mode });
  if (process.platform !== 'win32') {
    await chmod(tempPath, mode);
  }
  await rename(tempPath, targetPath);
}

export async function verifyBackupArchive(archivePath) {
  const info = await stat(archivePath);
  if (!info.isFile() || info.size === 0) {
    throw new AutoupdateError('backup_invalid', `Backup file is missing or empty: ${archivePath}`);
  }

  const hash = createHash('sha256');
  await new Promise((resolvePromise, rejectPromise) => {
    const input = createReadStream(archivePath);
    input.on('data', (chunk) => hash.update(chunk));
    input.on('error', rejectPromise);
    input.on('end', resolvePromise);
  });
  const sha256 = hash.digest('hex');

  let header = '';
  let lastLine = '';
  let remainder = '';
  let sawLine = false;

  await new Promise((resolvePromise, rejectPromise) => {
    const input = createReadStream(archivePath);
    const gunzip = createGunzip();

    const processLine = (line) => {
      if (!sawLine) {
        header = line;
        sawLine = true;
      }
      if (line.length > 0) {
        lastLine = line;
      }
    };

    gunzip.on('data', (chunk) => {
      const text = remainder + chunk.toString('utf8');
      const parts = text.split('\n');
      remainder = parts.pop() ?? '';
      for (const line of parts) processLine(line);
    });
    gunzip.on('end', () => {
      if (remainder.length > 0) processLine(remainder);
      resolvePromise();
    });
    input.on('error', rejectPromise);
    gunzip.on('error', rejectPromise);
    input.pipe(gunzip);
  });

  if (!/^desk-data-v1 [0-9a-f]{64}$/.test(header)) {
    throw new AutoupdateError(
      'backup_invalid',
      'Backup archive is missing a valid desk-data-v1 header.'
    );
  }
  if (lastLine !== 'end-desk-data-v1') {
    throw new AutoupdateError(
      'backup_invalid',
      'Backup archive is missing the end-desk-data-v1 trailer.'
    );
  }

  const checksumPath = `${archivePath}.sha256`;
  await writeAtomicFile(checksumPath, `${sha256}  ${basename(archivePath)}\n`, 0o600);

  return { sha256, bytes: info.size, header, checksumPath };
}

export async function pruneBackups(
  backupDir,
  retainCount = DEFAULT_RETAIN_BACKUPS,
  maxAgeMs = BACKUP_MAX_AGE_MS,
  nowMs = Date.now()
) {
  let entries;
  try {
    entries = await readdir(backupDir, { withFileTypes: true });
  } catch (error) {
    if (error?.code === 'ENOENT') return [];
    throw error;
  }

  const backups = [];
  for (const entry of entries) {
    if (!entry.isFile() || !/^pre-update-.+\.desk\.gz$/.test(entry.name)) continue;
    const fullPath = join(backupDir, entry.name);
    const info = await stat(fullPath);
    backups.push({ name: entry.name, fullPath, mtimeMs: info.mtimeMs });
  }

  backups.sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));

  const removed = [];
  for (let index = retainCount; index < backups.length; index += 1) {
    const item = backups[index];
    if (!item) continue;
    if (nowMs - item.mtimeMs <= maxAgeMs) continue;
    await unlink(item.fullPath);
    try {
      await unlink(`${item.fullPath}.sha256`);
    } catch (error) {
      if (error?.code !== 'ENOENT') throw error;
    }
    removed.push(item.fullPath);
  }
  return removed;
}

function defaultExec(file, args, options = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    execFile(
      file,
      args,
      {
        cwd: options.cwd,
        env: options.env,
        encoding: 'utf8',
        maxBuffer: 16 * 1024 * 1024,
        timeout: options.timeoutMs ?? 120_000,
      },
      (error, stdout, stderr) => {
        if (error) {
          const wrapped = new Error(`${file} ${args.join(' ')} failed: ${stderr || error.message}`);
          wrapped.code = error.code;
          wrapped.stdout = stdout ?? '';
          wrapped.stderr = stderr ?? '';
          rejectPromise(wrapped);
          return;
        }
        resolvePromise({ stdout: stdout ?? '', stderr: stderr ?? '' });
      }
    );
  });
}

function parseComposePsJson(stdout) {
  const trimmed = stdout.trim();
  if (!trimmed) return [];
  if (trimmed.startsWith('[')) {
    const parsed = JSON.parse(trimmed);
    return Array.isArray(parsed) ? parsed : [];
  }
  return trimmed
    .split('\n')
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => JSON.parse(line));
}

function extractDigestFromText(text) {
  const digestMatch = text.match(/Digest:\s*(sha256:[0-9a-f]{64})/i);
  if (digestMatch?.[1]) return digestMatch[1];
  const anyMatch = text.match(/\b(sha256:[0-9a-f]{64})\b/);
  return anyMatch?.[1] ?? '';
}

function extractRepoDigest(repoDigests, expectedRepo) {
  if (!Array.isArray(repoDigests)) return '';
  for (const item of repoDigests) {
    if (typeof item !== 'string') continue;
    const at = item.lastIndexOf('@');
    if (at < 0) continue;
    const repo = item.slice(0, at);
    const digest = item.slice(at + 1);
    if (!DIGEST_RE.test(digest)) continue;
    if (!expectedRepo || repo === expectedRepo) return digest;
  }
  for (const item of repoDigests) {
    if (typeof item !== 'string') continue;
    const at = item.lastIndexOf('@');
    if (at < 0) continue;
    const digest = item.slice(at + 1);
    if (DIGEST_RE.test(digest)) return digest;
  }
  return '';
}

function composeBaseArgs(composeFiles, overridePath) {
  const args = ['compose'];
  for (const file of composeFiles) {
    args.push('-f', file);
  }
  if (overridePath) {
    args.push('-f', overridePath);
  }
  return args;
}

async function resolveRemoteDigest(imageRepo, channel, exec, cwd) {
  const ref = `${imageRepo}:${channel}`;
  try {
    const result = await exec('docker', ['buildx', 'imagetools', 'inspect', ref], { cwd });
    const digest = extractDigestFromText(result.stdout);
    if (DIGEST_RE.test(digest)) return digest;
  } catch {
    // Fall back to docker manifest inspect.
  }

  const fallback = await exec('docker', ['manifest', 'inspect', '--verbose', ref], { cwd });
  const digest = extractDigestFromText(fallback.stdout);
  if (!DIGEST_RE.test(digest)) {
    throw new AutoupdateError(
      'digest_resolution_failed',
      `Could not resolve immutable sha256 digest for ${ref}.`
    );
  }
  return digest;
}

async function inspectCurrentStack(composeFiles, existingOverride, options, exec) {
  const args = [
    ...composeBaseArgs(composeFiles, existingOverride),
    'ps',
    '--all',
    '--format',
    'json',
  ];
  const { stdout } = await exec('docker', args, { cwd: options.composeDir });
  const containers = parseComposePsJson(stdout);

  const byService = new Map();
  for (const container of containers) {
    const service = container.Service || container.service || '';
    if (service) byService.set(service, container);
  }

  const scannerContainer = byService.get('scanner');
  const scannerActive = Boolean(
    scannerContainer &&
    String(scannerContainer.State || scannerContainer.state || '').toLowerCase() === 'running'
  );

  const inspectImageDigest = async (container, expectedRepo) => {
    if (!container) return '';
    const imageRef = container.Image || container.image || '';
    if (imageRef.includes('@sha256:')) {
      const candidate = imageRef.slice(imageRef.lastIndexOf('@') + 1);
      if (DIGEST_RE.test(candidate)) return candidate;
    }
    const containerId = container.ID || container.id || container.Name || container.name;
    if (!containerId) return '';
    try {
      const imageIdResult = await exec(
        'docker',
        ['inspect', '--format', '{{.Image}}', containerId],
        {
          cwd: options.composeDir,
        }
      );
      const imageId = imageIdResult.stdout.trim();
      if (!imageId) return '';
      const digestsResult = await exec(
        'docker',
        ['image', 'inspect', '--format', '{{json .RepoDigests}}', imageId],
        { cwd: options.composeDir }
      );
      const repoDigests = JSON.parse(digestsResult.stdout.trim() || '[]');
      return extractRepoDigest(repoDigests, expectedRepo);
    } catch {
      return '';
    }
  };

  const apiDigest = await inspectImageDigest(byService.get('api'), options.deskImage);
  const workerDigest = await inspectImageDigest(byService.get('worker'), options.deskImage);
  const scannerDigest = scannerActive
    ? await inspectImageDigest(scannerContainer, options.scannerImage)
    : '';

  return {
    services: scannerActive ? ['api', 'worker', 'scanner'] : ['api', 'worker'],
    scannerActive,
    currentDigests: {
      desk: apiDigest || workerDigest || '',
      api: apiDigest,
      worker: workerDigest,
      scanner: scannerDigest,
    },
  };
}

async function querySchemaHead(composeFiles, overridePath, composeDir, exec) {
  const sql =
    "select count(*)::text || ':' || coalesce(max(name), '') from public.schema_migrations;";
  const args = [
    ...composeBaseArgs(composeFiles, overridePath),
    'exec',
    '-T',
    'db',
    'sh',
    '-ec',
    'exec psql -h /var/run/postgresql -XqAt --no-password -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d "$POSTGRES_DB" -c "$1"',
    'panoptes-autoupdate',
    sql,
  ];
  try {
    const { stdout } = await exec('docker', args, { cwd: composeDir });
    return stdout.trim();
  } catch {
    return '';
  }
}

async function waitForHealthy({
  healthUrl,
  healthTimeoutSec,
  pollIntervalMs,
  composeFiles,
  overridePath,
  composeDir,
  expectedServices,
  exec,
  fetchFn,
  sleepFn,
  nowMs,
}) {
  const deadline = nowMs() + healthTimeoutSec * 1000;
  let lastReason = 'Healthcheck did not complete before timeout.';

  while (nowMs() <= deadline) {
    try {
      const response = await fetchFn(healthUrl, {
        signal: globalThis.AbortSignal.timeout(5000),
      });
      if (!response.ok) {
        lastReason = `GET ${healthUrl} returned HTTP ${response.status}.`;
      } else {
        const body = await response.json();
        const healthOk =
          body && body.ok === true && Array.isArray(body.migrations) && body.migrations.length > 0;
        if (!healthOk) {
          lastReason = 'Health endpoint returned ok !== true or empty migrations.';
        } else {
          const psResult = await exec(
            'docker',
            [...composeBaseArgs(composeFiles, overridePath), 'ps', '--format', 'json'],
            { cwd: composeDir }
          );
          const containers = parseComposePsJson(psResult.stdout);
          const statusByService = new Map();
          for (const container of containers) {
            const service = container.Service || container.service || '';
            if (service) statusByService.set(service, container);
          }

          const unhealthy = [];
          for (const service of expectedServices) {
            const info = statusByService.get(service);
            const state = String(info?.State || info?.state || '').toLowerCase();
            const health = String(info?.Health || info?.health || '').toLowerCase();
            if (!info || state !== 'running' || (health && health !== 'healthy')) {
              unhealthy.push(`${service}(${state || 'missing'}${health ? '/' + health : ''})`);
            }
          }

          if (unhealthy.length === 0) {
            return { ok: true, health: body, services: expectedServices };
          }
          lastReason = `Waiting for healthy services: ${unhealthy.join(', ')}.`;
        }
      }
    } catch (error) {
      lastReason = error instanceof Error ? error.message : String(error);
    }

    if (nowMs() >= deadline) break;
    await sleepFn(pollIntervalMs);
  }

  return { ok: false, reason: lastReason };
}

async function readEnvFileValue(filePath, key) {
  try {
    const content = await readFile(filePath, 'utf8');
    for (const rawLine of content.split(/\r?\n/)) {
      const line = rawLine.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq < 1) continue;
      if (line.slice(0, eq).trim() === key) {
        const rawVal = line.slice(eq + 1).trim();
        if (
          rawVal.length >= 2 &&
          ((rawVal.startsWith('"') && rawVal.endsWith('"')) ||
            (rawVal.startsWith("'") && rawVal.endsWith("'")))
        ) {
          return rawVal.slice(1, -1);
        }
        return rawVal;
      }
    }
  } catch {
    // No readable env file; caller falls back to existing environment.
  }
  return '';
}

async function readDotEnvValue(composeDir, key) {
  return readEnvFileValue(join(composeDir, '.env'), key);
}

async function restoreBackupDatabase({
  backupPath,
  dbName,
  composeFiles,
  overridePath,
  composeDir,
  composeProjectName,
  migrationsImage,
  restoreScript,
  exec,
  now,
}) {
  const suffix = now()
    .toISOString()
    .replace(/[^0-9]/g, '')
    .slice(0, 14);
  const dbPrefix = dbName.slice(0, 40);
  const restoredStage = `${dbPrefix}_rb_${suffix}`;
  const failedCopy = `${dbPrefix}_failed_${suffix}`;

  await exec(process.execPath, [restoreScript, backupPath, restoredStage], {
    cwd: composeDir,
    env: {
      ...process.env,
      ...(composeProjectName ? { COMPOSE_PROJECT_NAME: composeProjectName } : {}),
      ...(migrationsImage ? { PANOPTES_MIGRATIONS_IMAGE: migrationsImage } : {}),
      PANOPTES_COMPOSE_DIR: composeDir,
      COMPOSE_FILE: composeFiles.join(':'),
    },
    timeoutMs: 300_000,
  });

  const terminateSql = `select pg_terminate_backend(pid) from pg_stat_activity where datname = '${dbName}' and pid <> pg_backend_pid();`;
  const renameOldSql = `alter database "${dbName}" rename to "${failedCopy}";`;
  const renameStageSql = `alter database "${restoredStage}" rename to "${dbName}";`;

  await exec(
    'docker',
    [
      ...composeBaseArgs(composeFiles, overridePath),
      'exec',
      '-T',
      'db',
      'sh',
      '-ec',
      // Pass each statement via its own -c flag so psql executes ALTER DATABASE outside a transaction block.
      'exec psql -h /var/run/postgresql -XqAt --no-password -v ON_ERROR_STOP=1 -U "$POSTGRES_USER" -d postgres -c "$1" -c "$2" -c "$3"',
      'panoptes-autoupdate',
      terminateSql,
      renameOldSql,
      renameStageSql,
    ],
    { cwd: composeDir, timeoutMs: 120_000 }
  );

  return { restoredFrom: backupPath, failedCopy };
}

export async function runAutoupdate(options, deps = {}) {
  const exec = deps.exec ?? defaultExec;
  const fetchFn = deps.fetch ?? fetch;
  const sleepFn = deps.sleep ?? ((ms) => delay(ms));
  const now = deps.now ?? (() => new Date());
  const nowMs = () => now().getTime();
  const pollIntervalMs = deps.pollIntervalMs ?? 2000;
  const backupScript = deps.backupScript ?? join(REPO_ROOT, 'scripts', 'backup.mjs');
  const restoreScript = deps.restoreScript ?? join(REPO_ROOT, 'scripts', 'restore.mjs');
  const events = [];

  const log = (event, fields = {}, level = 'info') => {
    const entry = {
      at: now().toISOString(),
      level,
      event,
      ...fields,
    };
    events.push(entry);
    if (deps.onEvent) {
      deps.onEvent(entry);
      return;
    }
    const line = options.json
      ? JSON.stringify(entry)
      : `[panoptes-autoupdate] ${entry.level.toUpperCase()} ${entry.event}${Object.keys(fields).length ? ' ' + JSON.stringify(fields) : ''}`;
    if (level === 'error') console.error(line);
    else console.log(line);
  };

  // Phase 1: Acquire exclusive single-flight lock.
  const lock = await acquireLock(options.lockFile, {
    isProcessAlive: deps.isProcessAlive,
    pid: deps.pid,
    now,
  });
  if (!lock.acquired) {
    log('lock_held', { lockFile: options.lockFile, holder: lock.holder ?? null });
    return { exitCode: 0, status: 'lock_held', events };
  }

  try {
    if (lock.staleReclaimed) {
      log('stale_lock_reclaimed', { lockFile: options.lockFile });
    }

    const autoupdateEnvChannel = !options.channelFromCli
      ? await readEnvFileValue(
          join(options.composeDir, 'autoupdate.env'),
          'PANOPTES_AUTOUPDATE_CHANNEL'
        )
      : '';
    const effectiveChannel =
      autoupdateEnvChannel &&
      CHANNEL_RE.test(autoupdateEnvChannel) &&
      !autoupdateEnvChannel.includes('..')
        ? autoupdateEnvChannel
        : options.channel;

    const dotEnvDbName =
      !options.dbNameFromEnv && options.dbName === 'panoptes'
        ? await readDotEnvValue(options.composeDir, 'PANOPTES_DB_NAME')
        : '';
    const effectiveDbName =
      dotEnvDbName &&
      DB_NAME_RE.test(dotEnvDbName) &&
      !/^(?:pg_|postgres$|template[01]$)/.test(dotEnvDbName)
        ? dotEnvDbName
        : options.dbName;

    const composeFiles = await discoverComposeFiles(
      options.composeDir,
      options.composeFiles,
      options.envComposeFile
    );
    const overridePath = join(options.composeDir, OVERRIDE_FILENAME);
    const hasExistingOverride = await fileExists(overridePath);
    const previousOverrideText = hasExistingOverride ? await readFile(overridePath, 'utf8') : null;
    const statePath = join(options.stateDir, ROLLBACK_STATE_FILENAME);

    // Phase 2: Inspect current running digests vs remote GHCR channel digests.
    const current = await inspectCurrentStack(
      composeFiles,
      hasExistingOverride ? overridePath : '',
      options,
      exec
    );
    const remoteDeskDigest = await resolveRemoteDigest(
      options.deskImage,
      effectiveChannel,
      exec,
      options.composeDir
    );
    const remoteScannerDigest = current.scannerActive
      ? await resolveRemoteDigest(options.scannerImage, effectiveChannel, exec, options.composeDir)
      : '';

    const deskNeedsUpdate =
      current.currentDigests.api !== remoteDeskDigest ||
      current.currentDigests.worker !== remoteDeskDigest;
    const scannerNeedsUpdate =
      current.scannerActive && current.currentDigests.scanner !== remoteScannerDigest;

    if (!deskNeedsUpdate && !scannerNeedsUpdate) {
      log('up_to_date', {
        channel: effectiveChannel,
        deskDigest: remoteDeskDigest,
        scannerDigest: remoteScannerDigest || null,
      });
      return {
        exitCode: 0,
        status: 'up_to_date',
        targetDigests: { desk: remoteDeskDigest, scanner: remoteScannerDigest || null },
        events,
      };
    }

    const plan = {
      channel: effectiveChannel,
      composeFiles,
      services: current.services,
      currentDigests: current.currentDigests,
      targetDigests: {
        desk: remoteDeskDigest,
        scanner: remoteScannerDigest || null,
      },
    };

    if (options.checkOnly) {
      log('update_available', plan);
      return { exitCode: 0, status: 'update_available', ...plan, events };
    }

    if (options.dryRun) {
      log('dry_run_plan', plan);
      return { exitCode: 0, status: 'dry_run', ...plan, events };
    }

    const targetDeskRef = `${options.deskImage}@${remoteDeskDigest}`;
    const targetScannerRef = remoteScannerDigest
      ? `${options.scannerImage}@${remoteScannerDigest}`
      : '';

    // Phase 3: Pull target images BEFORE stopping or modifying anything.
    log('pull_started', { deskRef: targetDeskRef, scannerRef: targetScannerRef || null });
    try {
      await exec('docker', ['pull', targetDeskRef], {
        cwd: options.composeDir,
        timeoutMs: 300_000,
      });
      if (targetScannerRef) {
        await exec('docker', ['pull', targetScannerRef], {
          cwd: options.composeDir,
          timeoutMs: 300_000,
        });
      }
    } catch (error) {
      log(
        'pull_failed',
        { error: error instanceof Error ? error.message : String(error) },
        'error'
      );
      return { exitCode: 1, status: 'pull_failed', ...plan, events };
    }

    // Optional SLSA provenance verification before touching DB or containers.
    if (options.requireAttestation) {
      try {
        await exec(
          'gh',
          ['attestation', 'verify', `oci://${targetDeskRef}`, '--owner', 'eventools-io'],
          { cwd: options.composeDir }
        );
        if (targetScannerRef) {
          await exec(
            'gh',
            ['attestation', 'verify', `oci://${targetScannerRef}`, '--owner', 'eventools-io'],
            { cwd: options.composeDir }
          );
        }
        log('attestation_verified', {
          deskRef: targetDeskRef,
          scannerRef: targetScannerRef || null,
        });
      } catch (error) {
        log(
          'attestation_failed',
          { error: error instanceof Error ? error.message : String(error) },
          'error'
        );
        return { exitCode: 1, status: 'attestation_failed', ...plan, events };
      }
    }

    // Phase 4: Take verified pre-update backup and persist rollback state.
    await mkdir(options.backupDir, { recursive: true, mode: 0o700 });
    await mkdir(options.stateDir, { recursive: true, mode: 0o700 });
    const stamp = now()
      .toISOString()
      .replaceAll(':', '-')
      .replace(/\.\d+Z$/, 'Z');
    const backupPath = join(options.backupDir, `pre-update-${effectiveChannel}-${stamp}.desk.gz`);
    const composeProjectName =
      process.env.COMPOSE_PROJECT_NAME ||
      (await readDotEnvValue(options.composeDir, 'COMPOSE_PROJECT_NAME'));

    log('backup_started', { backupPath });
    let backupMeta;
    try {
      await exec(process.execPath, [backupScript, backupPath], {
        cwd: options.composeDir,
        env: {
          ...process.env,
          ...(composeProjectName ? { COMPOSE_PROJECT_NAME: composeProjectName } : {}),
          PANOPTES_COMPOSE_DIR: options.composeDir,
          COMPOSE_FILE: composeFiles.join(':'),
        },
        timeoutMs: 300_000,
      });
      backupMeta = await verifyBackupArchive(backupPath);
      log('backup_verified', {
        backupPath,
        sha256: backupMeta.sha256,
        bytes: backupMeta.bytes,
      });
    } catch (error) {
      log(
        'backup_failed',
        { backupPath, error: error instanceof Error ? error.message : String(error) },
        'error'
      );
      return { exitCode: 1, status: 'backup_failed', ...plan, events };
    }

    const schemaHeadBefore = await querySchemaHead(
      composeFiles,
      hasExistingOverride ? overridePath : '',
      options.composeDir,
      exec
    );

    const rollbackState = {
      version: 1,
      status: 'in_progress',
      startedAt: now().toISOString(),
      channel: effectiveChannel,
      composeDir: options.composeDir,
      composeFiles,
      services: current.services,
      previousDigests: current.currentDigests,
      targetDigests: {
        desk: remoteDeskDigest,
        scanner: remoteScannerDigest || null,
      },
      schemaHeadBefore,
      backupPath,
      backupSha256: backupMeta.sha256,
    };
    await writeAtomicFile(statePath, JSON.stringify(rollbackState, null, 2) + '\n', 0o600);

    // Phase 5: Write override pinned to target digests and run forward DB migrations.
    const targetOverrideYaml = renderOverrideYaml({
      deskRef: targetDeskRef,
      scannerRef: targetScannerRef,
      includeScanner: current.scannerActive,
    });
    await writeAtomicFile(overridePath, targetOverrideYaml, 0o600);

    const restoreOverrideFile = async () => {
      if (previousOverrideText !== null) {
        await writeAtomicFile(overridePath, previousOverrideText, 0o600);
      } else if (current.currentDigests.desk) {
        const previousDeskRef = `${options.deskImage}@${current.currentDigests.desk}`;
        const previousScannerRef = current.currentDigests.scanner
          ? `${options.scannerImage}@${current.currentDigests.scanner}`
          : '';
        await writeAtomicFile(
          overridePath,
          renderOverrideYaml({
            deskRef: previousDeskRef,
            scannerRef: previousScannerRef,
            includeScanner: current.scannerActive,
          }),
          0o600
        );
      } else {
        try {
          await unlink(overridePath);
        } catch (error) {
          if (error?.code !== 'ENOENT') throw error;
        }
      }
    };

    const previousDeskRefForRestore = current.currentDigests.desk
      ? `${options.deskImage}@${current.currentDigests.desk}`
      : '';

    log('migrate_started', { deskRef: targetDeskRef });
    try {
      await exec(
        'docker',
        [...composeBaseArgs(composeFiles, overridePath), 'run', '--rm', '--no-deps', 'migrate'],
        { cwd: options.composeDir, timeoutMs: 300_000 }
      );
      log('migrate_succeeded', { deskRef: targetDeskRef });
    } catch (error) {
      const schemaHeadAfterFail = await querySchemaHead(
        composeFiles,
        overridePath,
        options.composeDir,
        exec
      );
      const partiallyAdvanced = Boolean(
        schemaHeadBefore && schemaHeadAfterFail && schemaHeadAfterFail !== schemaHeadBefore
      );
      let dbRestoredOnMigrationFail = false;
      let migrationRollbackError = '';
      try {
        if (partiallyAdvanced) {
          await exec(
            'docker',
            [...composeBaseArgs(composeFiles, overridePath), 'stop', ...current.services],
            { cwd: options.composeDir, timeoutMs: 60_000 }
          );
          await restoreBackupDatabase({
            backupPath,
            dbName: effectiveDbName,
            composeFiles,
            overridePath,
            composeDir: options.composeDir,
            composeProjectName,
            migrationsImage: previousDeskRefForRestore,
            restoreScript,
            exec,
            now,
          });
          dbRestoredOnMigrationFail = true;
        }
        await restoreOverrideFile();
        if (partiallyAdvanced) {
          const activeRollbackOverride = (await fileExists(overridePath)) ? overridePath : '';
          await exec(
            'docker',
            [
              ...composeBaseArgs(composeFiles, activeRollbackOverride),
              'up',
              '-d',
              '--no-build',
              '--wait',
              ...current.services,
            ],
            {
              cwd: options.composeDir,
              timeoutMs: Math.max(120_000, options.healthTimeoutSec * 1000),
            }
          );
        }
      } catch (rbErr) {
        migrationRollbackError = rbErr instanceof Error ? rbErr.message : String(rbErr);
      }
      rollbackState.status = 'migration_failed';
      rollbackState.finishedAt = now().toISOString();
      rollbackState.error = error instanceof Error ? error.message : String(error);
      rollbackState.dbRestored = dbRestoredOnMigrationFail;
      if (migrationRollbackError) rollbackState.rollbackError = migrationRollbackError;
      await writeAtomicFile(statePath, JSON.stringify(rollbackState, null, 2) + '\n', 0o600);
      log(
        'migration_failed',
        {
          error: rollbackState.error,
          dbRestored: dbRestoredOnMigrationFail,
          ...(migrationRollbackError ? { rollbackError: migrationRollbackError } : {}),
          backupPath,
        },
        'error'
      );
      return {
        exitCode: 1,
        status: 'migration_failed',
        dbRestored: dbRestoredOnMigrationFail,
        ...(migrationRollbackError ? { rollbackError: migrationRollbackError } : {}),
        backupPath,
        ...plan,
        events,
      };
    }

    const schemaHeadAfter = await querySchemaHead(
      composeFiles,
      overridePath,
      options.composeDir,
      exec
    );
    const migrationsAdvanced = Boolean(
      schemaHeadBefore && schemaHeadAfter && schemaHeadAfter !== schemaHeadBefore
    );

    // Phase 6: Swap running services cleanly and verify /healthz + container health.
    let swapFailureReason = '';
    try {
      log('swap_started', { services: current.services });
      await exec(
        'docker',
        [
          ...composeBaseArgs(composeFiles, overridePath),
          'up',
          '-d',
          '--no-build',
          '--wait',
          ...current.services,
        ],
        { cwd: options.composeDir, timeoutMs: Math.max(120_000, options.healthTimeoutSec * 1000) }
      );

      const healthResult = await waitForHealthy({
        healthUrl: options.healthUrl,
        healthTimeoutSec: options.healthTimeoutSec,
        pollIntervalMs,
        composeFiles,
        overridePath,
        composeDir: options.composeDir,
        expectedServices: current.services,
        exec,
        fetchFn,
        sleepFn,
        nowMs,
      });

      if (!healthResult.ok) {
        swapFailureReason = healthResult.reason;
      }
    } catch (error) {
      swapFailureReason = error instanceof Error ? error.message : String(error);
    }

    if (!swapFailureReason) {
      rollbackState.status = 'healthy';
      rollbackState.finishedAt = now().toISOString();
      rollbackState.schemaHeadAfter = schemaHeadAfter;
      await writeAtomicFile(statePath, JSON.stringify(rollbackState, null, 2) + '\n', 0o600);

      const pruned = await pruneBackups(
        options.backupDir,
        options.retainBackups,
        BACKUP_MAX_AGE_MS,
        nowMs()
      );
      log('update_succeeded', {
        channel: effectiveChannel,
        deskDigest: remoteDeskDigest,
        scannerDigest: remoteScannerDigest || null,
        backupPath,
        prunedBackups: pruned.length,
      });
      return {
        exitCode: 0,
        status: 'updated',
        backupPath,
        backupSha256: backupMeta.sha256,
        ...plan,
        events,
      };
    }

    // Phase 7: Automatic rollback on any post-swap / healthcheck failure.
    log(
      'rollback_started',
      {
        reason: swapFailureReason,
        migrationsAdvanced,
        previousDigests: current.currentDigests,
        backupPath,
      },
      'error'
    );

    let dbRestored = false;
    let rollbackError = '';
    try {
      if (migrationsAdvanced) {
        await exec(
          'docker',
          [...composeBaseArgs(composeFiles, overridePath), 'stop', ...current.services],
          { cwd: options.composeDir, timeoutMs: 60_000 }
        );
        await restoreBackupDatabase({
          backupPath,
          dbName: effectiveDbName,
          composeFiles,
          overridePath,
          composeDir: options.composeDir,
          composeProjectName,
          migrationsImage: previousDeskRefForRestore,
          restoreScript,
          exec,
          now,
        });
        dbRestored = true;
      }

      if (current.currentDigests.desk) {
        const prevDeskRef = `${options.deskImage}@${current.currentDigests.desk}`;
        const prevScannerRef = current.currentDigests.scanner
          ? `${options.scannerImage}@${current.currentDigests.scanner}`
          : '';
        await writeAtomicFile(
          overridePath,
          renderOverrideYaml({
            deskRef: prevDeskRef,
            scannerRef: prevScannerRef,
            includeScanner: current.scannerActive,
          }),
          0o600
        );
      } else {
        await restoreOverrideFile();
      }

      const activeRollbackOverride = (await fileExists(overridePath)) ? overridePath : '';
      await exec(
        'docker',
        [
          ...composeBaseArgs(composeFiles, activeRollbackOverride),
          'up',
          '-d',
          '--no-build',
          '--wait',
          ...current.services,
        ],
        { cwd: options.composeDir, timeoutMs: Math.max(120_000, options.healthTimeoutSec * 1000) }
      );

      const recovery = await waitForHealthy({
        healthUrl: options.healthUrl,
        healthTimeoutSec: options.healthTimeoutSec,
        pollIntervalMs,
        composeFiles,
        overridePath: activeRollbackOverride,
        composeDir: options.composeDir,
        expectedServices: current.services,
        exec,
        fetchFn,
        sleepFn,
        nowMs,
      });

      if (!recovery.ok) {
        rollbackError = `Post-rollback healthcheck failed: ${recovery.reason}`;
      }
    } catch (error) {
      rollbackError = error instanceof Error ? error.message : String(error);
    }

    rollbackState.status = rollbackError ? 'rollback_failed' : 'rolled_back';
    rollbackState.finishedAt = now().toISOString();
    rollbackState.failureReason = swapFailureReason;
    rollbackState.dbRestored = dbRestored;
    if (rollbackError) rollbackState.rollbackError = rollbackError;
    await writeAtomicFile(statePath, JSON.stringify(rollbackState, null, 2) + '\n', 0o600);

    if (rollbackError) {
      log(
        'rollback_failed',
        {
          reason: swapFailureReason,
          rollbackError,
          dbRestored,
          backupPath,
          backupSha256: backupMeta.sha256,
        },
        'error'
      );
      return {
        exitCode: 1,
        status: 'rollback_failed',
        reason: swapFailureReason,
        rollbackError,
        dbRestored,
        backupPath,
        ...plan,
        events,
      };
    }

    log(
      'rollback_succeeded',
      {
        reason: swapFailureReason,
        dbRestored,
        restoredDigests: current.currentDigests,
        backupPath,
        backupSha256: backupMeta.sha256,
      },
      'error'
    );
    return {
      exitCode: 1,
      status: 'rolled_back',
      reason: swapFailureReason,
      dbRestored,
      backupPath,
      ...plan,
      events,
    };
  } finally {
    await lock.release();
  }
}

if (isCommand(import.meta)) {
  try {
    const options = parseArgs(process.argv.slice(2), process.env);
    if (options.help) {
      console.log(usageText());
    } else {
      const result = await runAutoupdate(options);
      process.exitCode = result.exitCode;
    }
  } catch (error) {
    if (error instanceof AutoupdateError && error.code === 'invalid_argument') {
      console.error(error.message);
      console.error(usageText());
      process.exitCode = 2;
    } else {
      console.error(
        JSON.stringify({
          at: new Date().toISOString(),
          level: 'error',
          event: 'autoupdate_error',
          error: error instanceof Error ? error.message : String(error),
        })
      );
      process.exitCode = 1;
    }
  }
}
