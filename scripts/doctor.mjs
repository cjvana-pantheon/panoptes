#!/usr/bin/env node
// Pure Node.js 24 zero-dependency operator diagnostic tool for Panoptes.
// Security contract:
// - Never prints secrets, passwords, DB URLs with credentials, API keys, or OIDC client secrets.
// - Redacts any secret-shaped tokens from diagnostic details and remediation output.
// - Keeps pass, warn, fail, and not_run strictly distinct.
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { constants as fsConstants, existsSync } from 'node:fs';
import { lstat, open, readdir, readFile, stat, statfs } from 'node:fs/promises';
import { isIP } from 'node:net';
import { homedir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { isCommand } from './entrypoint.mjs';

export const DEFAULT_HEALTH_PORT = 58080;
export const DEFAULT_DISK_MIN_GB = 2;
export const DEFAULT_DISK_MIN_PCT = 10;
export const DEFAULT_DISK_FAIL_MB = 512;
export const DEFAULT_DISK_FAIL_PCT = 2;
export const DEFAULT_BACKUP_WARN_HOURS = 24;
export const DEFAULT_BACKUP_STALE_DAYS = 7;

export const SUPPORTED_TRUSTED_PROXY_PRESETS = Object.freeze([
  'tailscale',
  'authelia',
  'authentik',
  'oauth2-proxy',
  'pangolin',
  'custom',
]);

export const SUPPORTED_ACCESS_MODES = Object.freeze([
  'localhost',
  'tailscale',
  'cloudflare-access',
  'reverse-proxy',
  'trusted-proxy',
  'oidc',
  'gateway-jwt',
  'vpn-lan',
]);

const URL_SAFE_DB_PASSWORD_RE = /^[a-zA-Z0-9._~-]{16,128}$/;
const ACCESS_AUD_RE = /^[a-f0-9]{64}$/;
const FORBIDDEN_RAW_SECRET_ENV_KEYS = Object.freeze([
  'PANOPTES_OIDC_CLIENT_SECRET',
  'PANOPTES_TRUSTED_PROXY_SECRET',
  'PANOPTES_MODEL_KEY_ENCRYPTION_KEY',
  'PANOPTES_OPENROUTER_API_KEY',
  'PANOPTES_ANTHROPIC_API_KEY',
  'PANOPTES_OPENAI_API_KEY',
  'PANOPTES_GEMINI_API_KEY',
]);

const SECRET_ENV_NAME_RE =
  /(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL|DSN|ENCRYPTION_KEY|AUTH_KEY)/i;

const SECRET_VALUE_PATTERNS = [
  // Database or HTTP URLs containing credentials: scheme://user:pass@host
  /([a-z][a-z0-9+.-]*:\/\/)([^/\s:@]+):([^/\s@]+)@/gi,
  // Bearer or Basic authorization headers
  /(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}/gi,
  /(Basic\s+)[A-Za-z0-9+/=]{8,}/gi,
  // Common provider/API key prefixes
  /\b(?:sk-or-v1-[0-9a-f]{16,}|sk-ant-[A-Za-z0-9_-]{12,}|sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{20,}|ghp_[A-Za-z0-9]{16,}|github_pat_[A-Za-z0-9_]{16,}|nfp_[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{12,}|rk_(?:live|test)_[A-Za-z0-9]{8,})\b/g,
  // PEM blocks
  /-----BEGIN [A-Z0-9 ]+-----[\s\S]*?-----END [A-Z0-9 ]+-----/g,
  // Key=value pairs for sensitive variable names
  /\b([A-Z0-9_]*(?:PASSWORD|SECRET|TOKEN|API_KEY|PRIVATE_KEY|DATABASE_URL)[A-Z0-9_]*)=([^\s"']+|"[^"]*"|'[^']*')/gi,
];

export class DoctorError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'DoctorError';
    this.code = code;
  }
}

export function redactDoctorText(input) {
  let text = String(input ?? '');
  text = text.replace(SECRET_VALUE_PATTERNS[0], '$1[REDACTED]@');
  text = text.replace(SECRET_VALUE_PATTERNS[1], '$1[REDACTED]');
  text = text.replace(SECRET_VALUE_PATTERNS[2], '$1[REDACTED]');
  text = text.replace(SECRET_VALUE_PATTERNS[3], '[REDACTED]');
  text = text.replace(SECRET_VALUE_PATTERNS[4], '[REDACTED_PEM]');
  text = text.replace(SECRET_VALUE_PATTERNS[5], '$1=[REDACTED]');
  return text;
}

function sanitizeUrlForDisplay(raw) {
  try {
    const parsed = new URL(raw);
    const hostPart = parsed.port ? `${parsed.hostname}:${parsed.port}` : parsed.hostname;
    const pathPart = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '';
    return `${parsed.protocol}//${hostPart}${pathPart}`;
  } catch {
    return '[invalid-url]';
  }
}

function isLoopbackHost(hostname) {
  const lower = String(hostname ?? '')
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, '');
  return lower === 'localhost' || lower === '127.0.0.1' || lower === '::1';
}

export function usageText() {
  return [
    'Usage: node scripts/doctor.mjs [options]',
    '',
    'Operator diagnostic checklist for self-hosted Panoptes installations.',
    'Never prints passwords, database URLs, API keys, or OIDC client secrets.',
    '',
    'Options:',
    '  --dir <path>                Installation directory (default: cwd or ~/.local/share/panoptes)',
    '  --env-file <path>           Path to .env file (default: <dir>/.env)',
    '  --backup-dir <path>         Backup directory to inspect for freshness',
    '  --health-url <url>          Local /healthz URL (default: from .env PANOPTES_PORT or 58080)',
    '  --client-health-url <url>   Optional private clientsOnly /healthz URL to probe',
    '  --disk-min-gb <num>         Warn when free disk space is below <num> GiB (default: 2)',
    '  --disk-min-pct <num>        Warn when free disk space is below <num>% (default: 10)',
    '  --backup-warn-hours <num>   Warn when latest backup exceeds <num> hours (default: 24)',
    '  --backup-stale-days <num>   High-urgency warning beyond <num> days (default: 7)',
    '  --no-health                 Skip the HTTP /healthz probe (marks check as not_run)',
    '  --strict                    Exit 1 on any WARN in addition to FAIL',
    '  --json                      Emit machine-readable JSON report',
    '  --help, -h                  Show this help text',
  ].join('\n');
}

function parsePositiveNumber(raw, flagName, min, max) {
  const value = Number(raw);
  if (!Number.isFinite(value) || value < min || value > max) {
    throw new DoctorError(
      'invalid_argument',
      `${flagName} must be a number between ${min} and ${max}.`
    );
  }
  return value;
}

function detectDefaultInstallDir(env, cwd) {
  if (env.PANOPTES_INSTALL_DIR) return resolve(env.PANOPTES_INSTALL_DIR);
  if (existsSync(join(cwd, '.env')) || existsSync(join(cwd, 'docker-compose.yml'))) {
    return resolve(cwd);
  }
  return join(homedir(), '.local', 'share', 'panoptes');
}

export function parseDoctorArgs(argv, env = process.env, cwd = process.cwd()) {
  const opts = {
    help: false,
    json: false,
    strict: false,
    skipHealth: false,
    installDir: detectDefaultInstallDir(env, cwd),
    envFile: '',
    backupDir: '',
    healthUrl: '',
    clientHealthUrl: '',
    diskMinGb: DEFAULT_DISK_MIN_GB,
    diskMinPct: DEFAULT_DISK_MIN_PCT,
    backupWarnHours: DEFAULT_BACKUP_WARN_HOURS,
    backupStaleDays: DEFAULT_BACKUP_STALE_DAYS,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eq = token.indexOf('=');
    const flag = eq >= 0 ? token.slice(0, eq) : token;
    const inline = eq >= 0 ? token.slice(eq + 1) : null;
    const nextValue = () => {
      if (inline !== null) return inline;
      i += 1;
      const value = argv[i];
      if (value === undefined || value.startsWith('--')) {
        throw new DoctorError('invalid_argument', `Missing value for ${flag}.`);
      }
      return value;
    };

    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--json':
        opts.json = true;
        break;
      case '--strict':
        opts.strict = true;
        break;
      case '--no-health':
        opts.skipHealth = true;
        break;
      case '--dir':
        opts.installDir = resolve(nextValue());
        break;
      case '--env-file':
        opts.envFile = resolve(nextValue());
        break;
      case '--backup-dir':
        opts.backupDir = resolve(nextValue());
        break;
      case '--health-url': {
        const rawUrl = nextValue().trim();
        let parsed;
        try {
          parsed = new URL(rawUrl);
        } catch {
          throw new DoctorError('invalid_argument', 'Invalid --health-url.');
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new DoctorError('invalid_argument', '--health-url must use http or https.');
        }
        opts.healthUrl = rawUrl;
        break;
      }
      case '--client-health-url': {
        const rawUrl = nextValue().trim();
        let parsed;
        try {
          parsed = new URL(rawUrl);
        } catch {
          throw new DoctorError('invalid_argument', 'Invalid --client-health-url.');
        }
        if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
          throw new DoctorError('invalid_argument', '--client-health-url must use http or https.');
        }
        opts.clientHealthUrl = rawUrl;
        break;
      }
      case '--disk-min-gb':
        opts.diskMinGb = parsePositiveNumber(nextValue(), '--disk-min-gb', 0.1, 10000);
        break;
      case '--disk-min-pct':
        opts.diskMinPct = parsePositiveNumber(nextValue(), '--disk-min-pct', 1, 95);
        break;
      case '--backup-warn-hours':
        opts.backupWarnHours = parsePositiveNumber(nextValue(), '--backup-warn-hours', 1, 8760);
        break;
      case '--backup-stale-days':
        opts.backupStaleDays = parsePositiveNumber(nextValue(), '--backup-stale-days', 1, 365);
        break;
      default:
        throw new DoctorError('invalid_argument', `Unknown argument: ${flag}.`);
    }
  }

  if (!opts.envFile) {
    opts.envFile = join(opts.installDir, '.env');
  }
  return opts;
}

function defaultExec(file, args, options = {}) {
  try {
    const stdout = execFileSync(file, args, {
      cwd: options.cwd,
      encoding: 'utf8',
      timeout: options.timeoutMs ?? 8000,
      stdio: ['ignore', 'pipe', 'pipe'],
    });
    return { status: 0, stdout: stdout ?? '', stderr: '' };
  } catch (error) {
    return {
      status: typeof error?.status === 'number' ? error.status : 127,
      stdout: typeof error?.stdout === 'string' ? error.stdout : '',
      stderr: typeof error?.stderr === 'string' ? error.stderr : String(error?.message ?? ''),
    };
  }
}

export function parseDotEnvText(rawText) {
  const map = {};
  for (const rawLine of String(rawText ?? '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 1) continue;
    const key = trimmed.slice(0, eq).trim();
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) continue;
    let value = trimmed.slice(eq + 1).trim();
    if (
      value.length >= 2 &&
      ((value.startsWith('"') && value.endsWith('"')) ||
        (value.startsWith("'") && value.endsWith("'")))
    ) {
      value = value.slice(1, -1);
    }
    map[key] = value;
  }
  return map;
}

function makeCheck({ id, title, status, summary, detail = '', remediation = [], meta = {} }) {
  const cleanRemediation = remediation.map((line) => redactDoctorText(line));
  return {
    id,
    title,
    status,
    summary: redactDoctorText(summary),
    detail: redactDoctorText(detail),
    remediation: cleanRemediation,
    meta,
  };
}

function parseNodeMajor(versionText) {
  const match = String(versionText ?? '').match(/v?([0-9]+)\./);
  return match ? Number.parseInt(match[1], 10) : 0;
}

export function checkRuntime(deps = {}) {
  const exec = deps.exec ?? defaultExec;
  const platform = deps.platform ?? process.platform;

  const dockerVer = exec('docker', ['--version']);
  const dockerComposeVer = dockerVer.status === 0 ? exec('docker', ['compose', 'version']) : null;
  const dockerInfo =
    dockerVer.status === 0 ? exec('docker', ['info', '--format', '{{.ServerVersion}}']) : null;
  const colimaStatus = exec('colima', ['status']);
  const colimaRunning =
    colimaStatus.status === 0 ||
    `${colimaStatus.stdout}\n${colimaStatus.stderr}`.toLowerCase().includes('colima is running');

  if (dockerVer.status === 0 && dockerComposeVer?.status === 0 && dockerInfo?.status === 0) {
    const context = colimaRunning ? 'Colima + Docker' : 'Docker';
    return makeCheck({
      id: 'runtime',
      title: 'Container / Host Runtime',
      status: 'pass',
      summary: `${context} + Docker Compose v2 reachable`,
      detail: `${dockerVer.stdout.trim()}; ${dockerComposeVer.stdout.trim()}`,
      meta: {
        detected: colimaRunning ? 'colima' : 'docker',
        docker: true,
        composeV2: true,
        colima: colimaRunning,
      },
    });
  }

  const podmanVer = exec('podman', ['--version']);
  const podmanInfo = podmanVer.status === 0 ? exec('podman', ['info']) : null;
  const podmanCompose = podmanInfo?.status === 0 ? exec('podman', ['compose', 'version']) : null;
  const podmanStandalone =
    podmanInfo?.status === 0 && podmanCompose?.status !== 0
      ? exec('podman-compose', ['--version'])
      : null;

  if (
    podmanVer.status === 0 &&
    podmanInfo?.status === 0 &&
    (podmanCompose?.status === 0 || podmanStandalone?.status === 0)
  ) {
    const composeLabel = podmanCompose?.status === 0 ? 'podman compose' : 'podman-compose';
    return makeCheck({
      id: 'runtime',
      title: 'Container / Host Runtime',
      status: 'pass',
      summary: `Podman + ${composeLabel} reachable`,
      detail: podmanVer.stdout.trim(),
      meta: { detected: 'podman', podman: true, compose: composeLabel },
    });
  }

  // Bare-metal fallback checks (Node 24+ and psql/pg_isready)
  const nodeVer = exec('node', ['--version']);
  const nodeMajor = parseNodeMajor(nodeVer.stdout);
  const psqlVer = exec('psql', ['--version']);
  const pgIsReadyVer = psqlVer.status !== 0 ? exec('pg_isready', ['--version']) : null;
  const hasPg = psqlVer.status === 0 || pgIsReadyVer?.status === 0;

  if (dockerVer.status === 0 && dockerComposeVer?.status !== 0) {
    return makeCheck({
      id: 'runtime',
      title: 'Container / Host Runtime',
      status: nodeMajor >= 24 && hasPg ? 'warn' : 'fail',
      summary: 'Docker CLI found, but Docker Compose v2 plugin is unavailable',
      detail:
        nodeMajor >= 24 && hasPg
          ? `Bare-metal Node ${nodeVer.stdout.trim()} and PostgreSQL client are available as fallback.`
          : 'Panoptes Compose deployments require Docker Compose v2.',
      remediation: [
        platform === 'darwin'
          ? 'brew install docker-compose'
          : 'sudo apt-get update && sudo apt-get install -y docker-compose-plugin',
        'docker compose version',
      ],
      meta: {
        detected: nodeMajor >= 24 && hasPg ? 'bare-metal' : 'none',
        docker: true,
        composeV2: false,
      },
    });
  }

  if (dockerVer.status === 0 && dockerInfo?.status !== 0) {
    const startHints =
      colimaStatus.status !== 127
        ? ['colima start', 'docker info']
        : platform === 'darwin'
          ? ['open -a Docker', 'colima start', 'docker info']
          : ['sudo systemctl start docker', 'docker info'];
    return makeCheck({
      id: 'runtime',
      title: 'Container / Host Runtime',
      status: nodeMajor >= 24 && hasPg ? 'warn' : 'fail',
      summary: 'Docker CLI found, but the container daemon is not reachable',
      detail:
        nodeMajor >= 24 && hasPg
          ? `Container daemon is stopped; bare-metal Node ${nodeVer.stdout.trim()} + psql are installed.`
          : 'Start Docker, Colima, or Podman before deploying containers.',
      remediation: startHints,
      meta: {
        detected: nodeMajor >= 24 && hasPg ? 'bare-metal' : 'none',
        docker: true,
        daemonReachable: false,
      },
    });
  }

  if (nodeMajor >= 24 && hasPg) {
    return makeCheck({
      id: 'runtime',
      title: 'Container / Host Runtime',
      status: 'pass',
      summary: `Bare-metal runtime ready (Node ${nodeVer.stdout.trim()} + PostgreSQL client)`,
      detail: (psqlVer.status === 0 ? psqlVer.stdout : (pgIsReadyVer?.stdout ?? '')).trim(),
      meta: { detected: 'bare-metal', nodeMajor, postgresClient: true },
    });
  }

  const missing = [];
  if (nodeMajor < 24) missing.push(`Node.js 24+ (found ${nodeVer.stdout.trim() || 'none'})`);
  if (!hasPg) missing.push('PostgreSQL client (psql/pg_isready)');

  return makeCheck({
    id: 'runtime',
    title: 'Container / Host Runtime',
    status: 'fail',
    summary:
      'No reachable container runtime (Docker/Podman/Colima) or complete bare-metal toolchain found',
    detail: `Missing bare-metal prerequisites: ${missing.join(', ')}.`,
    remediation: [
      platform === 'darwin'
        ? 'brew install colima docker docker-compose && colima start'
        : 'sudo apt-get update && sudo apt-get install -y docker.io docker-compose-plugin',
      platform === 'darwin'
        ? 'brew install node@24 pnpm postgresql@17'
        : 'sudo apt-get install -y postgresql-17 && corepack enable pnpm',
    ],
    meta: { detected: 'none', nodeMajor, postgresClient: hasPg },
  });
}

function isWildcardCidr(token) {
  const cleaned = token.trim().toLowerCase();
  return cleaned === '0.0.0.0/0' || cleaned === '::/0' || cleaned === '*';
}

function isOnlyLoopbackCidrs(raw) {
  const parts = String(raw ?? '')
    .split(',')
    .map((p) => p.trim().toLowerCase())
    .filter(Boolean);
  if (parts.length === 0) return false;
  return parts.every(
    (entry) =>
      entry === '127.0.0.1' || entry === '127.0.0.1/32' || entry === '::1' || entry === '::1/128'
  );
}

function looksLikeAuthentik(issuer, label) {
  const text = `${issuer ?? ''} ${label ?? ''}`.toLowerCase();
  return text.includes('authentik') || text.includes('/application/o/');
}

function isPrivateIpLiteral(host) {
  const bare = host.replace(/^\[|\]$/g, '');
  const family = isIP(bare);
  if (family === 4) {
    const parts = bare.split('.').map((n) => Number.parseInt(n, 10));
    const [a = 0, b = 0] = parts;
    return (
      a === 0 ||
      a === 10 ||
      a === 127 ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 192 && b === 168)
    );
  }
  if (family === 6) {
    const lower = bare.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fc') ||
      lower.startsWith('fd') ||
      lower.startsWith('fe8') ||
      lower.startsWith('fe9') ||
      lower.startsWith('fea') ||
      lower.startsWith('feb')
    );
  }
  return false;
}

export async function checkEnvFile(options, deps = {}) {
  const lstatFn = deps.lstat ?? lstat;
  const openFn = deps.open ?? open;
  const readdirFn = deps.readdir ?? readdir;
  const platform = deps.platform ?? process.platform;
  const envPath = options.envFile || join(options.installDir, '.env');
  const checks = [];

  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let envInfo;
  let rawEnv;
  let envHandle;
  try {
    envHandle = await openFn(envPath, openFlags);
    envInfo = await envHandle.stat();
    if (!envInfo.isFile()) {
      checks.push(
        makeCheck({
          id: 'env.permissions',
          title: 'Environment File (.env)',
          status: 'fail',
          summary: `${envPath} must be a regular file, not a symlink`,
          detail: 'Non-regular environment files weaken secret boundaries.',
          remediation: [`rm -f ${envPath} && sh install.sh --dir ${options.installDir}`],
        })
      );
      return { checks, parsedEnv: null };
    }
    rawEnv = await envHandle.readFile('utf8');
  } catch (error) {
    if (error?.code === 'ENOENT') {
      checks.push(
        makeCheck({
          id: 'env.permissions',
          title: 'Environment File (.env)',
          status: 'fail',
          summary: `Missing environment file at ${envPath}`,
          detail: 'Run the setup wizard or setup script to generate a hardened 0600 .env file.',
          remediation: [`sh install.sh --dir ${options.installDir}`, 'pnpm run setup'],
        })
      );
      return { checks, parsedEnv: null };
    }
    if (error?.code === 'ELOOP') {
      checks.push(
        makeCheck({
          id: 'env.permissions',
          title: 'Environment File (.env)',
          status: 'fail',
          summary: `${envPath} must be a regular file, not a symlink`,
          detail: 'Symlinked environment files weaken secret boundaries.',
          remediation: [`rm -f ${envPath} && sh install.sh --dir ${options.installDir}`],
        })
      );
      return { checks, parsedEnv: null };
    }
    throw error;
  } finally {
    await envHandle?.close().catch(() => undefined);
  }

  // 1. Permission check (0600 expected on POSIX)
  const mode = envInfo.mode & 0o777;
  const modeOctal = '0' + mode.toString(8).padStart(3, '0');
  const secretPermWarnings = [];
  const secretsDir = join(options.installDir, 'secrets');
  try {
    const secretEntries = await readdirFn(secretsDir, { withFileTypes: true });
    for (const entry of secretEntries) {
      if (!entry.isFile()) continue;
      const secretFilePath = join(secretsDir, entry.name);
      const secInfo = await lstatFn(secretFilePath);
      const secMode = secInfo.mode & 0o777;
      if (platform !== 'win32' && (secMode & 0o037) !== 0) {
        secretPermWarnings.push(
          `${entry.name} (mode 0${secMode.toString(8).padStart(3, '0')}, expected 0400)`
        );
      }
    }
  } catch {
    // secrets/ is optional for local checkout installs.
  }

  if (platform !== 'win32' && (mode & 0o077) !== 0) {
    const exposure = (mode & 0o007) !== 0 ? 'world-accessible' : 'group-accessible';
    checks.push(
      makeCheck({
        id: 'env.permissions',
        title: 'Environment File Permissions',
        status: 'warn',
        summary: `.env is ${exposure} (mode ${modeOctal}; expected 0600)`,
        detail:
          secretPermWarnings.length > 0
            ? `Also found loose secret files: ${secretPermWarnings.join(', ')}.`
            : 'Restrict .env permissions so other local users cannot read database credentials.',
        remediation: [
          `chmod 0600 ${envPath}`,
          ...(secretPermWarnings.length > 0 ? [`chmod 0400 ${join(secretsDir, '*')}`] : []),
        ],
        meta: { mode: modeOctal, worldReadable: (mode & 0o004) !== 0 },
      })
    );
  } else if (secretPermWarnings.length > 0) {
    checks.push(
      makeCheck({
        id: 'env.permissions',
        title: 'Environment & Secret File Permissions',
        status: 'warn',
        summary: `.env is ${modeOctal}, but secret files have overly broad permissions`,
        detail: `Tighten permissions on: ${secretPermWarnings.join(', ')}.`,
        remediation: [`chmod 0400 ${join(secretsDir, '*')}`],
        meta: { mode: modeOctal, looseSecrets: secretPermWarnings.length },
      })
    );
  } else {
    checks.push(
      makeCheck({
        id: 'env.permissions',
        title: 'Environment File Permissions',
        status: 'pass',
        summary: `.env is owner-only (mode ${modeOctal})`,
        detail: 'Regular file with restricted permissions.',
        meta: { mode: modeOctal },
      })
    );
  }

  const envMap = parseDotEnvText(rawEnv);

  // 2. Required variables + secret placement check (never print values!)
  const requiredKeys = [
    'PANOPTES_PORT',
    'PANOPTES_DB_NAME',
    'PANOPTES_PUBLIC_URL',
    'POSTGRES_PASSWORD',
    'PANOPTES_APP_DB_PASSWORD',
    'DATABASE_URL',
    'PANOPTES_APP_DATABASE_URL',
  ];
  const missingKeys = requiredKeys.filter((key) => !envMap[key] || !envMap[key].trim());
  const forbiddenPresent = FORBIDDEN_RAW_SECRET_ENV_KEYS.filter(
    (key) => envMap[key] && envMap[key].trim() !== ''
  );
  const weakPasswordKeys = [];
  for (const pwKey of ['POSTGRES_PASSWORD', 'PANOPTES_APP_DB_PASSWORD']) {
    const val = envMap[pwKey];
    if (val && !URL_SAFE_DB_PASSWORD_RE.test(val)) {
      weakPasswordKeys.push(pwKey);
    }
  }
  const portRaw = envMap.PANOPTES_PORT ?? '';
  const portNum = Number.parseInt(portRaw, 10);
  const badPort =
    portRaw !== '' && (!/^[0-9]{1,5}$/.test(portRaw) || portNum < 1 || portNum > 65535);

  if (forbiddenPresent.length > 0 || missingKeys.length > 0 || badPort) {
    const problems = [];
    if (missingKeys.length > 0) problems.push(`missing required keys: ${missingKeys.join(', ')}`);
    if (badPort) problems.push('PANOPTES_PORT must be an integer between 1 and 65535');
    if (forbiddenPresent.length > 0) {
      problems.push(
        `plaintext secret keys not permitted in .env: ${forbiddenPresent.join(', ')} (use mode 0400 secret files)`
      );
    }
    const remediations = [];
    if (missingKeys.length > 0) {
      remediations.push(`sh install.sh --dir ${options.installDir} --dry-run`);
    }
    if (forbiddenPresent.length > 0) {
      remediations.push(
        `Remove ${forbiddenPresent.join(', ')} from ${envPath} and mount mode 0400 files under ${secretsDir}.`
      );
    }
    checks.push(
      makeCheck({
        id: 'env.required',
        title: 'Required Environment Variables',
        status: 'fail',
        summary: 'Environment file has missing required variables or forbidden plaintext secrets',
        detail: problems.join('; ') + '.',
        remediation: remediations,
        meta: { missingKeys, forbiddenPresent, badPort },
      })
    );
  } else if (weakPasswordKeys.length > 0) {
    checks.push(
      makeCheck({
        id: 'env.required',
        title: 'Required Environment Variables',
        status: 'warn',
        summary: 'All required variables present, but DB password format may break URLs',
        detail: `${weakPasswordKeys.join(', ')} should be 16-128 URL-safe characters ([a-zA-Z0-9._~-]; avoid base64 / + =).`,
        remediation: [
          'Generate URL-safe passwords with: openssl rand -hex 24',
          'Update matching DATABASE_URL and PANOPTES_APP_DATABASE_URL entries in .env.',
        ],
        meta: { weakPasswordKeys },
      })
    );
  } else {
    const redactedKeyCount = Object.keys(envMap).filter((k) => SECRET_ENV_NAME_RE.test(k)).length;
    checks.push(
      makeCheck({
        id: 'env.required',
        title: 'Required Environment Variables',
        status: 'pass',
        summary: `All ${requiredKeys.length} required variables present and validated`,
        detail: `${redactedKeyCount} sensitive variables verified without displaying values.`,
        meta: { presentCount: requiredKeys.length },
      })
    );
  }

  // Detect active external gateways/OIDC before evaluating PUBLIC_URL
  const hasCfAccess = Boolean(
    envMap.PANOPTES_ACCESS_ISSUER ||
    envMap.PANOPTES_ACCESS_AUDIENCE ||
    envMap.PANOPTES_ACCESS_ORIGIN
  );
  const hasTrustedProxy = Boolean(
    envMap.PANOPTES_TRUSTED_PROXY_PRESET ||
    envMap.PANOPTES_TRUSTED_PROXY_IPS ||
    envMap.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER
  );
  const hasGatewayJwt = Boolean(envMap.PANOPTES_GATEWAY_JWT_PROVIDER);
  const hasOidc = Boolean(
    envMap.PANOPTES_OIDC_ISSUER ||
    envMap.PANOPTES_OIDC_CLIENT_ID ||
    envMap.PANOPTES_OIDC_CLIENT_SECRET_FILE ||
    envMap.PANOPTES_OIDC_CLIENT_SECRET ||
    envMap.PANOPTES_OIDC_ALLOWED_DOMAINS ||
    envMap.PANOPTES_OIDC_ALLOWED_EMAILS
  );

  // 3. PANOPTES_PUBLIC_URL HTTPS check
  const rawPublicUrl = (envMap.PANOPTES_PUBLIC_URL ?? '').trim();
  if (!rawPublicUrl) {
    checks.push(
      makeCheck({
        id: 'env.public_url',
        title: 'Public URL & HTTPS Posture',
        status: 'fail',
        summary: 'PANOPTES_PUBLIC_URL is empty',
        detail:
          'Set PANOPTES_PUBLIC_URL to your HTTPS origin (or http://127.0.0.1:<port> for local-only installs).',
        remediation: ['Set PANOPTES_PUBLIC_URL=https://panoptes.example.com in .env'],
      })
    );
  } else {
    let parsedUrl;
    try {
      parsedUrl = new URL(rawPublicUrl);
    } catch {
      parsedUrl = null;
    }
    if (!parsedUrl || (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:')) {
      checks.push(
        makeCheck({
          id: 'env.public_url',
          title: 'Public URL & HTTPS Posture',
          status: 'fail',
          summary: 'PANOPTES_PUBLIC_URL is not a valid http/https URL',
          detail:
            'Remove trailing garbage, credentials, or invalid scheme from PANOPTES_PUBLIC_URL.',
          remediation: ['Set PANOPTES_PUBLIC_URL=https://panoptes.example.com in .env'],
        })
      );
    } else if (parsedUrl.username || parsedUrl.password) {
      checks.push(
        makeCheck({
          id: 'env.public_url',
          title: 'Public URL & HTTPS Posture',
          status: 'fail',
          summary: 'PANOPTES_PUBLIC_URL must not contain embedded credentials',
          detail: `Sanitized target: ${sanitizeUrlForDisplay(rawPublicUrl)}`,
          remediation: ['Remove username/password from PANOPTES_PUBLIC_URL in .env'],
        })
      );
    } else if (parsedUrl.protocol === 'https:') {
      checks.push(
        makeCheck({
          id: 'env.public_url',
          title: 'Public URL & HTTPS Posture',
          status: 'pass',
          summary: `PANOPTES_PUBLIC_URL uses HTTPS (${sanitizeUrlForDisplay(rawPublicUrl)})`,
          detail:
            'Secure session cookies and OIDC/gateway callbacks are properly protected. Ensure your TLS reverse proxy forwards Cookie and Set-Cookie headers unchanged for this exact host and path.',
          meta: { protocol: 'https:', origin: sanitizeUrlForDisplay(rawPublicUrl) },
        })
      );
    } else if (isLoopbackHost(parsedUrl.hostname)) {
      if (hasCfAccess || hasTrustedProxy || hasGatewayJwt || hasOidc) {
        checks.push(
          makeCheck({
            id: 'env.public_url',
            title: 'Public URL & HTTPS Posture',
            status: 'fail',
            summary: `External auth/OIDC is configured while PANOPTES_PUBLIC_URL uses HTTP (${sanitizeUrlForDisplay(rawPublicUrl)})`,
            detail: 'Shared gateways and OIDC SSO require an HTTPS public origin.',
            remediation: [
              'Set PANOPTES_PUBLIC_URL=https://<your-domain> in .env and restart the API container.',
            ],
            meta: { protocol: 'http:', loopback: true },
          })
        );
      } else {
        checks.push(
          makeCheck({
            id: 'env.public_url',
            title: 'Public URL & HTTPS Posture',
            status: 'pass',
            summary: `Loopback local installation (${sanitizeUrlForDisplay(rawPublicUrl)})`,
            detail: 'HTTP is permitted only for loopback single-machine installations.',
            meta: { protocol: 'http:', loopback: true },
          })
        );
      }
    } else {
      checks.push(
        makeCheck({
          id: 'env.public_url',
          title: 'Public URL & HTTPS Posture',
          status: 'fail',
          summary: `Non-loopback PANOPTES_PUBLIC_URL uses plain HTTP (${sanitizeUrlForDisplay(rawPublicUrl)})`,
          detail:
            'Browsers drop Secure session cookies over remote plain HTTP, so sign-in links, passwords, OIDC, and WebAuthn passkeys will not stay signed in.',
          remediation: [
            'Terminate TLS in front of Panoptes (Caddy, Nginx, Traefik, Tailscale Serve, or Cloudflare Tunnel) and set PANOPTES_PUBLIC_URL=https://<your-domain> in .env.',
            'Verify your reverse proxy forwards Cookie and Set-Cookie headers unchanged for the exact PANOPTES_PUBLIC_URL host and path.',
            'For temporary local-only access without TLS, use SSH loopback forwarding and open http://127.0.0.1:<port> with PANOPTES_PUBLIC_URL=http://127.0.0.1:<port>.',
          ],
          meta: { protocol: 'http:', loopback: false },
        })
      );
    }
  }

  // 4. PANOPTES_ACCESS_MODE & trusted proxy / gateway consistency
  const declaredAccessMode = (envMap.PANOPTES_ACCESS_MODE ?? '').trim().toLowerCase();
  const activeModes = [];
  if (hasCfAccess) activeModes.push('cloudflare-access');
  if (hasTrustedProxy) activeModes.push('trusted-proxy');
  if (hasGatewayJwt) activeModes.push('gateway-jwt');
  if (hasOidc) activeModes.push('oidc');

  if (activeModes.length > 1) {
    checks.push(
      makeCheck({
        id: 'env.access',
        title: 'Access Mode & Trusted Proxy Consistency',
        status: 'fail',
        summary: `Conflicting external auth modes configured: ${activeModes.join(', ')}`,
        detail:
          'Cloudflare Access, Trusted Proxy, Gateway JWT, and OIDC SSO are mutually exclusive; API startup fails closed if more than one is set.',
        remediation: [
          `Keep only one external auth mode in ${envPath} and clear variables for the others.`,
        ],
        meta: { activeModes, declaredAccessMode },
      })
    );
  } else if (declaredAccessMode && !SUPPORTED_ACCESS_MODES.includes(declaredAccessMode)) {
    checks.push(
      makeCheck({
        id: 'env.access',
        title: 'Access Mode & Trusted Proxy Consistency',
        status: 'fail',
        summary: `Unsupported PANOPTES_ACCESS_MODE "${declaredAccessMode}"`,
        detail: `Supported values: ${SUPPORTED_ACCESS_MODES.join(', ')}.`,
        remediation: [`Set PANOPTES_ACCESS_MODE to a supported mode in ${envPath}.`],
        meta: { declaredAccessMode },
      })
    );
  } else {
    const modeMismatch = [];
    if (declaredAccessMode === 'oidc' && !hasOidc) {
      modeMismatch.push('PANOPTES_ACCESS_MODE=oidc requires PANOPTES_OIDC_* settings');
    } else if (declaredAccessMode === 'cloudflare-access' && !hasCfAccess) {
      modeMismatch.push(
        'PANOPTES_ACCESS_MODE=cloudflare-access requires PANOPTES_ACCESS_ISSUER and PANOPTES_ACCESS_AUDIENCE'
      );
    } else if (declaredAccessMode === 'gateway-jwt' && !hasGatewayJwt) {
      modeMismatch.push('PANOPTES_ACCESS_MODE=gateway-jwt requires PANOPTES_GATEWAY_JWT_PROVIDER');
    } else if (declaredAccessMode === 'trusted-proxy' && !hasTrustedProxy) {
      modeMismatch.push(
        'PANOPTES_ACCESS_MODE=trusted-proxy requires PANOPTES_TRUSTED_PROXY_PRESET and PANOPTES_TRUSTED_PROXY_IPS'
      );
    } else if (declaredAccessMode === 'localhost' && activeModes.length > 0) {
      modeMismatch.push(
        `PANOPTES_ACCESS_MODE=localhost conflicts with active ${activeModes.join(', ')} variables`
      );
    }

    if (modeMismatch.length > 0) {
      checks.push(
        makeCheck({
          id: 'env.access',
          title: 'Access Mode & Trusted Proxy Consistency',
          status: 'fail',
          summary: 'PANOPTES_ACCESS_MODE does not match configured gateway variables',
          detail: modeMismatch.join('; ') + '.',
          remediation: [
            `Align PANOPTES_ACCESS_MODE and gateway variables in ${envPath}, or re-run sh install.sh --dry-run.`,
          ],
          meta: { declaredAccessMode, activeModes },
        })
      );
    } else if (hasTrustedProxy) {
      const preset = (envMap.PANOPTES_TRUSTED_PROXY_PRESET ?? '').trim().toLowerCase();
      const ips = (envMap.PANOPTES_TRUSTED_PROXY_IPS ?? '').trim();
      const proxyProblems = [];
      const proxyWarnings = [];

      if (!SUPPORTED_TRUSTED_PROXY_PRESETS.includes(preset)) {
        proxyProblems.push(
          `PANOPTES_TRUSTED_PROXY_PRESET "${preset || '(empty)'}" must be one of: ${SUPPORTED_TRUSTED_PROXY_PRESETS.join(', ')}`
        );
      }
      if (!ips) {
        proxyProblems.push(
          'PANOPTES_TRUSTED_PROXY_IPS is required (fail-closed peer CIDR allowlist)'
        );
      } else if (ips.split(',').some(isWildcardCidr)) {
        proxyProblems.push('PANOPTES_TRUSTED_PROXY_IPS must never contain 0.0.0.0/0 or ::/0');
      }
      if (preset === 'custom' && !(envMap.PANOPTES_TRUSTED_PROXY_EMAIL_HEADER ?? '').trim()) {
        proxyProblems.push('PANOPTES_TRUSTED_PROXY_EMAIL_HEADER is required for preset=custom');
      }
      if (
        !(envMap.PANOPTES_TRUSTED_PROXY_EMAILS ?? '').trim() &&
        !(envMap.PANOPTES_TRUSTED_PROXY_DOMAINS ?? '').trim() &&
        !(envMap.PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP ?? '').trim()
      ) {
        proxyProblems.push(
          'Set at least one of PANOPTES_TRUSTED_PROXY_EMAILS, PANOPTES_TRUSTED_PROXY_DOMAINS, or PANOPTES_TRUSTED_PROXY_REQUIRED_GROUP'
        );
      }
      if (declaredAccessMode === 'tailscale' && preset && preset !== 'tailscale') {
        proxyProblems.push(
          `PANOPTES_ACCESS_MODE=tailscale conflicts with PANOPTES_TRUSTED_PROXY_PRESET=${preset}`
        );
      }

      const hasComposeLocal = existsSync(join(options.installDir, 'compose.local.yaml'));
      if (ips && hasComposeLocal && isOnlyLoopbackCidrs(ips)) {
        proxyWarnings.push(
          'PANOPTES_TRUSTED_PROXY_IPS contains only loopback (127.0.0.1/::1), but compose.local.yaml is present; container traffic from a host proxy arrives over the container bridge CIDR (e.g. 172.16.0.0/12).'
        );
      }

      if (proxyProblems.length > 0) {
        checks.push(
          makeCheck({
            id: 'env.access',
            title: 'Access Mode & Trusted Proxy Consistency',
            status: 'fail',
            summary: `Trusted proxy configuration (${preset || 'unset'}) has blocking errors`,
            detail: proxyProblems.join('; ') + '.',
            remediation: [
              `Fix PANOPTES_TRUSTED_PROXY_* settings in ${envPath} (see docs/access-gateways.md).`,
            ],
            meta: { preset, declaredAccessMode },
          })
        );
      } else if (proxyWarnings.length > 0) {
        checks.push(
          makeCheck({
            id: 'env.access',
            title: 'Access Mode & Trusted Proxy Consistency',
            status: 'warn',
            summary: `Trusted proxy (${preset}) may reject container-bridge peer IPs`,
            detail: proxyWarnings.join(' '),
            remediation: [
              'Add your container bridge CIDR (for example 172.16.0.0/12 for Docker or 10.88.0.0/16 for Podman) to PANOPTES_TRUSTED_PROXY_IPS.',
            ],
            meta: { preset, declaredAccessMode },
          })
        );
      } else {
        checks.push(
          makeCheck({
            id: 'env.access',
            title: 'Access Mode & Trusted Proxy Consistency',
            status: 'pass',
            summary: `Trusted proxy preset "${preset}" is consistent and fail-closed`,
            detail: 'Peer CIDR allowlist and user/domain/group allowlist are configured.',
            meta: { preset, declaredAccessMode: declaredAccessMode || 'trusted-proxy' },
          })
        );
      }
    } else if (hasCfAccess) {
      const cfProblems = [];
      if (!(envMap.PANOPTES_ACCESS_ISSUER ?? '').startsWith('https://')) {
        cfProblems.push('PANOPTES_ACCESS_ISSUER must be an https:// URL');
      }
      if (!ACCESS_AUD_RE.test((envMap.PANOPTES_ACCESS_AUDIENCE ?? '').trim().toLowerCase())) {
        cfProblems.push('PANOPTES_ACCESS_AUDIENCE must be 64 lowercase hex characters');
      }
      if (!(envMap.PANOPTES_ACCESS_EMAILS ?? '').trim()) {
        cfProblems.push('PANOPTES_ACCESS_EMAILS must list approved emails');
      }
      checks.push(
        makeCheck({
          id: 'env.access',
          title: 'Access Mode & Trusted Proxy Consistency',
          status: cfProblems.length > 0 ? 'fail' : 'pass',
          summary:
            cfProblems.length > 0
              ? 'Cloudflare Access settings are incomplete'
              : 'Cloudflare Access configuration is consistent',
          detail:
            cfProblems.length > 0
              ? cfProblems.join('; ') + '.'
              : 'Issuer, 64-hex audience, and approved emails are configured.',
          remediation:
            cfProblems.length > 0
              ? [`Review PANOPTES_ACCESS_* settings in ${envPath} (see docs/shared-access.md).`]
              : [],
          meta: { mode: 'cloudflare-access' },
        })
      );
    } else {
      checks.push(
        makeCheck({
          id: 'env.access',
          title: 'Access Mode & Trusted Proxy Consistency',
          status: 'pass',
          summary:
            activeModes.length === 1
              ? `Access mode "${activeModes[0]}" selected without gateway conflicts`
              : `Local authentication mode (${declaredAccessMode || 'localhost'})`,
          detail: 'No conflicting external gateways detected.',
          meta: { mode: activeModes[0] ?? declaredAccessMode ?? 'localhost' },
        })
      );
    }
  }

  // 5. OIDC completeness + Authentik email_verified hint
  if (!hasOidc) {
    checks.push(
      makeCheck({
        id: 'env.oidc',
        title: 'OIDC SSO Configuration',
        status: 'not_run',
        summary: 'Environment-managed OIDC SSO is not enabled',
        detail:
          'You can configure OIDC live in Settings -> Integrations (/providers) or via install.sh --access-mode oidc.',
        meta: { enabled: false },
      })
    );
  } else {
    const oidcProblems = [];
    const oidcWarnings = [];
    const issuer = (envMap.PANOPTES_OIDC_ISSUER ?? '').trim();
    const clientId = (envMap.PANOPTES_OIDC_CLIENT_ID ?? '').trim();
    const label = (envMap.PANOPTES_OIDC_LABEL ?? '').trim();
    const domains = (envMap.PANOPTES_OIDC_ALLOWED_DOMAINS ?? '').trim();
    const emails = (envMap.PANOPTES_OIDC_ALLOWED_EMAILS ?? '').trim();
    const scopes = (envMap.PANOPTES_OIDC_SCOPES ?? '').trim();
    const rawSecret = (envMap.PANOPTES_OIDC_CLIENT_SECRET ?? '').trim();
    const secretFileEnv = (envMap.PANOPTES_OIDC_CLIENT_SECRET_FILE ?? '').trim();
    const defaultHostSecretFile = join(options.installDir, 'secrets', 'oidc-client-secret.private');

    if (rawSecret) {
      oidcProblems.push(
        'PANOPTES_OIDC_CLIENT_SECRET in .env is rejected by API; use PANOPTES_OIDC_CLIENT_SECRET_FILE (mode 0400)'
      );
    }
    if (!issuer) {
      oidcProblems.push('PANOPTES_OIDC_ISSUER is missing');
    } else {
      try {
        const parsedIssuer = new URL(issuer);
        if (parsedIssuer.protocol !== 'https:') {
          oidcProblems.push('PANOPTES_OIDC_ISSUER must use https://');
        }
        if (parsedIssuer.search || parsedIssuer.hash) {
          oidcProblems.push('PANOPTES_OIDC_ISSUER must not contain query parameters or fragments');
        }
        if (isPrivateIpLiteral(parsedIssuer.hostname) || isLoopbackHost(parsedIssuer.hostname)) {
          oidcProblems.push(
            'PANOPTES_OIDC_ISSUER must not target loopback or private IP addresses'
          );
        }
      } catch {
        oidcProblems.push('PANOPTES_OIDC_ISSUER is not a valid URL');
      }
    }
    if (!clientId) {
      oidcProblems.push('PANOPTES_OIDC_CLIENT_ID is missing');
    }
    if (!domains && !emails) {
      oidcProblems.push(
        'Set PANOPTES_OIDC_ALLOWED_DOMAINS or PANOPTES_OIDC_ALLOWED_EMAILS (fail-closed allowlist)'
      );
    }
    if (scopes && !scopes.split(/\s+/).includes('openid')) {
      oidcProblems.push('PANOPTES_OIDC_SCOPES must include "openid"');
    }

    // Verify client secret file on host when path is host-accessible (skip /run/secrets/... inside container if host file exists)
    const secretFileCandidate =
      secretFileEnv && !secretFileEnv.startsWith('/run/secrets/')
        ? secretFileEnv
        : defaultHostSecretFile;
    let secretFileFound = false;
    try {
      const secStat = await lstatFn(secretFileCandidate);
      if (secStat.isSymbolicLink() || !secStat.isFile()) {
        oidcProblems.push(`OIDC secret file ${secretFileCandidate} must be a regular file`);
      } else {
        secretFileFound = true;
        const secMode = secStat.mode & 0o777;
        if (platform !== 'win32' && (secMode & 0o037) !== 0) {
          oidcWarnings.push(
            `OIDC secret file has mode 0${secMode.toString(8).padStart(3, '0')}; tighten to 0400`
          );
        }
      }
    } catch {
      if (!secretFileEnv.startsWith('/run/secrets/')) {
        oidcProblems.push(`OIDC client secret file not found at ${secretFileCandidate}`);
      }
    }

    const authentikDetected = looksLikeAuthentik(issuer, label);
    const authentikHint =
      'Authentik OIDC hint: configure a custom "email" Scope Mapping returning {"email": request.user.email, "email_verified": True} (after verifying user email) and remove Authentik\'s default OpenID email mapping, or Panoptes rejects callbacks with 401 (email_unverified). See docs/oidc-sso.md#authentik-oidc-setup.';

    if (oidcProblems.length > 0) {
      checks.push(
        makeCheck({
          id: 'env.oidc',
          title: 'OIDC SSO Configuration',
          status: 'fail',
          summary: 'OIDC SSO configuration is incomplete or invalid',
          detail: oidcProblems.join('; ') + '.' + (authentikDetected ? ` ${authentikHint}` : ''),
          remediation: [
            `Review PANOPTES_OIDC_* settings in ${envPath} and mount a mode 0400 secret file.`,
            ...(authentikDetected
              ? ['Configure Authentik custom "email" Scope Mapping with email_verified: true.']
              : []),
          ],
          meta: { enabled: true, authentikDetected, secretFileFound },
        })
      );
    } else if (oidcWarnings.length > 0) {
      checks.push(
        makeCheck({
          id: 'env.oidc',
          title: 'OIDC SSO Configuration',
          status: 'warn',
          summary: 'OIDC SSO settings present with permission warning',
          detail: oidcWarnings.join('; ') + '.' + (authentikDetected ? ` ${authentikHint}` : ''),
          remediation: [
            `chmod 0400 ${secretFileCandidate}`,
            ...(authentikDetected
              ? ['Verify Authentik custom "email" Scope Mapping sets email_verified: true.']
              : []),
          ],
          meta: { enabled: true, authentikDetected, secretFileFound },
        })
      );
    } else {
      const callbackUrl = rawPublicUrl
        ? `${sanitizeUrlForDisplay(rawPublicUrl).replace(/\/+$/, '')}/auth/oidc/callback`
        : '<public-url>/auth/oidc/callback';
      checks.push(
        makeCheck({
          id: 'env.oidc',
          title: 'OIDC SSO Configuration',
          status: 'pass',
          summary: authentikDetected
            ? 'OIDC SSO complete (Authentik detected: verify email_verified Scope Mapping)'
            : `OIDC SSO complete (callback ${callbackUrl})`,
          detail: authentikDetected
            ? `Callback URL: ${callbackUrl}. ${authentikHint}`
            : `Issuer (${sanitizeUrlForDisplay(issuer)}), client ID, allowlist, and secret file validated.`,
          remediation: authentikDetected
            ? ['Verify Authentik custom "email" Scope Mapping returns email_verified: true.']
            : [],
          meta: { enabled: true, authentikDetected, callbackUrl, secretFileFound },
        })
      );
    }
  }

  return { checks, parsedEnv: envMap };
}

export async function checkHealthEndpoint(options, deps = {}) {
  const fetchFn = deps.fetch ?? fetch;
  const parsedEnv = deps.parsedEnv ?? null;

  if (options.skipHealth) {
    return [
      makeCheck({
        id: 'health.api',
        title: 'Local /healthz Probe',
        status: 'not_run',
        summary: 'Skipped (--no-health)',
        detail: 'Pass no --no-health flag to verify API liveness and database migrations.',
      }),
    ];
  }

  const port =
    parsedEnv?.PANOPTES_PORT && /^[0-9]{1,5}$/.test(parsedEnv.PANOPTES_PORT)
      ? parsedEnv.PANOPTES_PORT
      : String(DEFAULT_HEALTH_PORT);
  const healthUrl = options.healthUrl || `http://127.0.0.1:${port}/healthz`;
  const displayUrl = sanitizeUrlForDisplay(healthUrl);
  const checks = [];

  try {
    const response = await fetchFn(healthUrl, {
      method: 'GET',
      redirect: 'manual',
      signal: globalThis.AbortSignal.timeout(5000),
    });

    if (response.status === 403) {
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'warn',
          summary: `GET ${displayUrl} returned HTTP 403 (loopback/clientsOnly bridge mismatch)`,
          detail:
            '/healthz requires a loopback Host header (127.0.0.1:<port>) with zero forwarded proxy headers and a trusted local/container-bridge peer. This commonly indicates a misconfigured clientsOnly bridge or curling through a reverse proxy.',
          remediation: [
            `curl -fsSL -H "Host: 127.0.0.1:${port}" ${displayUrl}`,
            'Verify PANOPTES_PORT, PANOPTES_ACCESS_CLIENT_PORT, and container bridge peer settings.',
          ],
          meta: { status: 403, url: displayUrl },
        })
      );
      return checks;
    }

    if (!response.ok) {
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'fail',
          summary: `GET ${displayUrl} returned HTTP ${response.status}`,
          detail: 'The API process responded with an error status.',
          remediation: [
            `cd ${options.installDir} && docker compose logs --since 15m --tail 60 migrate api`,
            `cd ${options.installDir} && docker compose ps -a`,
          ],
          meta: { status: response.status, url: displayUrl },
        })
      );
      return checks;
    }

    let body;
    try {
      body = await response.json();
    } catch {
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'fail',
          summary: `GET ${displayUrl} returned non-JSON body (HTTP 200)`,
          detail:
            'Another service may be listening on this port, or a reverse proxy returned an HTML page.',
          remediation: [`docker compose port api ${port}`, `curl -i ${displayUrl}`],
          meta: { status: 200, url: displayUrl },
        })
      );
      return checks;
    }

    const migrations = Array.isArray(body?.migrations) ? body.migrations : [];
    const ok = body?.ok === true;

    if (!ok || migrations.length === 0) {
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'fail',
          summary: `GET ${displayUrl} reported unready state (ok=${String(ok)}, migrations=${migrations.length})`,
          detail: 'Database migrations have not completed or API database connectivity failed.',
          remediation: [
            `cd ${options.installDir} && docker compose logs --tail 60 migrate api`,
            `cd ${options.installDir} && docker compose run --rm --no-deps migrate`,
          ],
          meta: { status: 200, ok, migrationsCount: migrations.length, url: displayUrl },
        })
      );
    } else if (typeof body?.client_for === 'string' && body.client_for.length > 0) {
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'warn',
          summary: `GET ${displayUrl} hit a clientsOnly private listener (client_for=${sanitizeUrlForDisplay(body.client_for)})`,
          detail:
            'The primary health URL appears mapped to PANOPTES_ACCESS_CLIENT_PORT (clientsOnly bridge) instead of the browser API listener.',
          remediation: [
            `Check PANOPTES_PORT vs PANOPTES_CLIENT_PORT in ${options.envFile || join(options.installDir, '.env')}.`,
            `Verify port mappings with: cd ${options.installDir} && docker compose ps -a`,
          ],
          meta: {
            status: 200,
            ok: true,
            migrationsCount: migrations.length,
            clientFor: sanitizeUrlForDisplay(body.client_for),
            url: displayUrl,
          },
        })
      );
    } else {
      const latestMigration = String(migrations[migrations.length - 1] ?? '');
      checks.push(
        makeCheck({
          id: 'health.api',
          title: 'Local /healthz Probe',
          status: 'pass',
          summary: `API healthy (${migrations.length} migrations applied)`,
          detail: `${displayUrl} -> HTTP 200 (latest migration: ${latestMigration})`,
          meta: {
            status: 200,
            ok: true,
            migrationsCount: migrations.length,
            latestMigration,
            url: displayUrl,
          },
        })
      );
    }
  } catch (error) {
    const reason = error instanceof Error ? error.message : String(error);
    checks.push(
      makeCheck({
        id: 'health.api',
        title: 'Local /healthz Probe',
        status: 'warn',
        summary: `Local /healthz unreachable at ${displayUrl} (stale or stopped port)`,
        detail: `Probe failed: ${reason}.`,
        remediation: [
          `cd ${options.installDir} && docker compose ps -a`,
          `cd ${options.installDir} && docker compose up -d --wait`,
          `node scripts/doctor.mjs --dir ${options.installDir} --health-url http://127.0.0.1:<actual-port>/healthz`,
        ],
        meta: { reachable: false, url: displayUrl },
      })
    );
  }

  // Optional private clientsOnly listener probe when explicitly provided
  if (options.clientHealthUrl) {
    const clientDisplay = sanitizeUrlForDisplay(options.clientHealthUrl);
    try {
      const res = await fetchFn(options.clientHealthUrl, {
        method: 'GET',
        redirect: 'manual',
        signal: globalThis.AbortSignal.timeout(5000),
      });
      if (res.status === 403) {
        checks.push(
          makeCheck({
            id: 'health.client_listener',
            title: 'Private clientsOnly Listener Probe',
            status: 'warn',
            summary: `Private clientsOnly listener returned HTTP 403 at ${clientDisplay}`,
            detail:
              'clientsOnly listener rejected the probe peer or Host header (misconfigured bridge).',
            remediation: [
              'Confirm PANOPTES_ACCESS_CLIENT_PORT binds to 127.0.0.1 and remove proxy-forwarded headers.',
            ],
            meta: { status: 403, url: clientDisplay },
          })
        );
      } else if (!res.ok) {
        checks.push(
          makeCheck({
            id: 'health.client_listener',
            title: 'Private clientsOnly Listener Probe',
            status: 'fail',
            summary: `Private clientsOnly listener returned HTTP ${res.status} at ${clientDisplay}`,
            remediation: [`cd ${options.installDir} && docker compose logs --tail 40 api`],
            meta: { status: res.status, url: clientDisplay },
          })
        );
      } else {
        const body = await res.json();
        const clientFor = typeof body?.client_for === 'string' ? body.client_for : '';
        if (!clientFor) {
          checks.push(
            makeCheck({
              id: 'health.client_listener',
              title: 'Private clientsOnly Listener Probe',
              status: 'warn',
              summary: `Listener at ${clientDisplay} is missing client_for metadata`,
              detail:
                'Expected a clientsOnly private listener with client_for matching PANOPTES_PUBLIC_URL.',
              remediation: ['Verify PANOPTES_ACCESS_CLIENT_PORT is enabled on the API service.'],
              meta: { status: 200, url: clientDisplay },
            })
          );
        } else {
          checks.push(
            makeCheck({
              id: 'health.client_listener',
              title: 'Private clientsOnly Listener Probe',
              status: 'pass',
              summary: `Private clientsOnly listener healthy (client_for=${sanitizeUrlForDisplay(clientFor)})`,
              detail: `${clientDisplay} -> HTTP 200`,
              meta: {
                status: 200,
                clientFor: sanitizeUrlForDisplay(clientFor),
                url: clientDisplay,
              },
            })
          );
        }
      }
    } catch (error) {
      checks.push(
        makeCheck({
          id: 'health.client_listener',
          title: 'Private clientsOnly Listener Probe',
          status: 'warn',
          summary: `Private clientsOnly listener unreachable at ${clientDisplay}`,
          detail: error instanceof Error ? error.message : String(error),
          remediation: [`cd ${options.installDir} && docker compose ps -a`],
          meta: { reachable: false, url: clientDisplay },
        })
      );
    }
  }

  return checks;
}

export async function checkBackupFreshness(options, deps = {}) {
  const readdirFn = deps.readdir ?? readdir;
  const statFn = deps.stat ?? stat;
  const readFileFn = deps.readFile ?? readFile;
  const openFn = deps.open ?? open;
  const now = deps.now ?? (() => new Date());

  const candidateDirs = options.backupDir
    ? [options.backupDir]
    : [
        join(options.installDir, 'backups', 'daily'),
        join(options.installDir, 'backups', 'autoupdate'),
        join(options.installDir, 'backups'),
      ];

  const found = [];
  for (const dir of candidateDirs) {
    let entries;
    try {
      entries = await readdirFn(dir, { withFileTypes: true });
    } catch {
      continue;
    }
    for (const entry of entries) {
      if (!entry.isFile() || !entry.name.endsWith('.desk.gz')) continue;
      const fullPath = join(dir, entry.name);
      try {
        const info = await statFn(fullPath);
        found.push({ fullPath, name: entry.name, size: info.size, mtimeMs: info.mtimeMs });
      } catch {
        // Ignore racing deletions.
      }
    }
  }

  if (found.length === 0) {
    return makeCheck({
      id: 'backup.freshness',
      title: 'Backup Freshness',
      status: 'warn',
      summary: 'No Panoptes backup archives (*.desk.gz) found',
      detail: `Checked: ${candidateDirs.join(', ')}.`,
      remediation: [
        `node ${join(options.installDir, 'scripts', 'backup.mjs')}`,
        `node ${join(options.installDir, 'scripts', 'install-wizard.mjs')} --run-daily-backup --dir ${options.installDir}`,
      ],
      meta: { count: 0, checkedDirs: candidateDirs },
    });
  }

  found.sort((a, b) => b.mtimeMs - a.mtimeMs || b.name.localeCompare(a.name));
  const newest = found[0];

  const openFlags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0);
  let archiveHandle;
  let archiveStat;
  let archiveBytes;
  try {
    archiveHandle = await openFn(newest.fullPath, openFlags);
    archiveStat = await archiveHandle.stat();
    if (!archiveStat.isFile() || archiveStat.size === 0) {
      return makeCheck({
        id: 'backup.freshness',
        title: 'Backup Freshness',
        status: 'fail',
        summary: `Latest backup ${newest.name} is empty (0 bytes)`,
        detail: `Archive path: ${newest.fullPath}`,
        remediation: [`node ${join(options.installDir, 'scripts', 'backup.mjs')}`],
        meta: { count: found.length, newest: newest.name, bytes: 0 },
      });
    }
    archiveBytes = await archiveHandle.readFile();
    const validGzip =
      archiveBytes.length >= 2 && archiveBytes[0] === 0x1f && archiveBytes[1] === 0x8b;
    if (!validGzip) {
      return makeCheck({
        id: 'backup.freshness',
        title: 'Backup Freshness',
        status: 'fail',
        summary: `Latest backup ${newest.name} is not a valid gzip archive`,
        detail: `Archive failed gzip magic verification at ${newest.fullPath}.`,
        remediation: [`node ${join(options.installDir, 'scripts', 'backup.mjs')}`],
        meta: { count: found.length, newest: newest.name, validGzip: false },
      });
    }
  } catch {
    return makeCheck({
      id: 'backup.freshness',
      title: 'Backup Freshness',
      status: 'fail',
      summary: `Latest backup ${newest.name} could not be read safely`,
      detail: `Archive path: ${newest.fullPath}.`,
      remediation: [`node ${join(options.installDir, 'scripts', 'backup.mjs')}`],
      meta: { count: found.length, newest: newest.name, validGzip: false },
    });
  } finally {
    await archiveHandle?.close().catch(() => undefined);
  }

  // If a .sha256 sidecar exists, verify the digest matches the archive bytes.
  let sidecarVerified = false;
  try {
    const sidecarRaw = await readFileFn(`${newest.fullPath}.sha256`, 'utf8');
    const expectedHash = (sidecarRaw.trim().split(/\s+/)[0] ?? '').toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(expectedHash)) {
      return makeCheck({
        id: 'backup.freshness',
        title: 'Backup Freshness',
        status: 'fail',
        summary: `Latest backup checksum sidecar (${newest.name}.sha256) is malformed`,
        detail: 'Expected a 64-character SHA-256 hex digest.',
        remediation: [`node ${join(options.installDir, 'scripts', 'backup.mjs')}`],
        meta: { count: found.length, newest: newest.name, sidecarVerified: false },
      });
    }
    const actualHash = createHash('sha256').update(archiveBytes).digest('hex');
    if (actualHash !== expectedHash) {
      return makeCheck({
        id: 'backup.freshness',
        title: 'Backup Freshness',
        status: 'fail',
        summary: `Latest backup ${newest.name} failed SHA-256 checksum verification`,
        detail: 'Archive digest does not match its .sha256 sidecar.',
        remediation: [`node ${join(options.installDir, 'scripts', 'backup.mjs')}`],
        meta: { count: found.length, newest: newest.name, sidecarVerified: false },
      });
    }
    sidecarVerified = true;
  } catch (error) {
    if (error?.code !== 'ENOENT') {
      // Sidecar unreadable -> treat as unverified.
    }
  }

  const ageMs = Math.max(0, now().getTime() - newest.mtimeMs);
  const ageHours = ageMs / (60 * 60 * 1000);
  const ageDays = ageHours / 24;
  const warnHours = options.backupWarnHours ?? DEFAULT_BACKUP_WARN_HOURS;
  const staleDays = options.backupStaleDays ?? DEFAULT_BACKUP_STALE_DAYS;
  const verificationLabel = sidecarVerified ? 'SHA-256 verified' : 'gzip verified';

  if (ageDays > staleDays) {
    return makeCheck({
      id: 'backup.freshness',
      title: 'Backup Freshness',
      status: 'warn',
      summary: `Latest backup is ${ageDays.toFixed(1)}d old (exceeds ${staleDays}d threshold)`,
      detail: `${newest.name} (${verificationLabel}, ${newest.size} bytes). Take a fresh backup before any upgrade.`,
      remediation: [
        `node ${join(options.installDir, 'scripts', 'backup.mjs')}`,
        `node ${join(options.installDir, 'scripts', 'install-wizard.mjs')} --run-daily-backup --dir ${options.installDir}`,
      ],
      meta: {
        count: found.length,
        newest: newest.name,
        ageHours: Number(ageHours.toFixed(1)),
        ageDays: Number(ageDays.toFixed(1)),
        sidecarVerified,
      },
    });
  }

  if (ageHours > warnHours) {
    return makeCheck({
      id: 'backup.freshness',
      title: 'Backup Freshness',
      status: 'warn',
      summary: `Latest backup is ${ageHours.toFixed(1)}h old (exceeds ${warnHours}h threshold)`,
      detail: `${newest.name} (${verificationLabel}, ${newest.size} bytes). Check daily backup timer status.`,
      remediation: [
        `node ${join(options.installDir, 'scripts', 'install-wizard.mjs')} --run-daily-backup --dir ${options.installDir}`,
        'systemctl --user status panoptes-backup.timer',
      ],
      meta: {
        count: found.length,
        newest: newest.name,
        ageHours: Number(ageHours.toFixed(1)),
        sidecarVerified,
      },
    });
  }

  return makeCheck({
    id: 'backup.freshness',
    title: 'Backup Freshness',
    status: 'pass',
    summary: `Recent backup ${newest.name} (${ageHours.toFixed(1)}h old, ${verificationLabel})`,
    detail: `${found.length} archive(s) found; latest is ${newest.size} bytes.`,
    meta: {
      count: found.length,
      newest: newest.name,
      ageHours: Number(ageHours.toFixed(1)),
      sidecarVerified,
    },
  });
}

async function resolveExistingPath(targetPath, statFn) {
  let current = resolve(targetPath);
  for (let depth = 0; depth < 24; depth += 1) {
    try {
      await statFn(current);
      return current;
    } catch {
      const parent = dirname(current);
      if (parent === current) break;
      current = parent;
    }
  }
  return resolve('.');
}

function parseDfOutput(stdout) {
  const lines = String(stdout ?? '')
    .trim()
    .split(/\r?\n/)
    .filter(Boolean);
  if (lines.length < 2) return null;
  const cols = lines[lines.length - 1].trim().split(/\s+/);
  // df -Pk columns: Filesystem 1024-blocks Used Available Capacity Mounted-on
  if (cols.length < 5) return null;
  const totalKb = Number.parseInt(cols[1], 10);
  const availKb = Number.parseInt(cols[3], 10);
  if (!Number.isFinite(totalKb) || !Number.isFinite(availKb) || totalKb <= 0) return null;
  return { totalBytes: totalKb * 1024, freeBytes: availKb * 1024 };
}

export async function checkDiskSpace(options, deps = {}) {
  const statFn = deps.stat ?? stat;
  const statfsFn = deps.statfs ?? statfs;
  const exec = deps.exec ?? defaultExec;
  const probePath = await resolveExistingPath(options.backupDir || options.installDir, statFn);

  let totalBytes = 0;
  let freeBytes = 0;
  let source = 'statfs';

  try {
    const fsInfo = await statfsFn(probePath);
    const bsize = Number(fsInfo.bsize);
    const blocks = Number(fsInfo.blocks);
    const bavail = Number(fsInfo.bavail);
    if (
      Number.isFinite(bsize) &&
      Number.isFinite(blocks) &&
      Number.isFinite(bavail) &&
      blocks > 0
    ) {
      totalBytes = bsize * blocks;
      freeBytes = bsize * bavail;
    }
  } catch {
    source = 'df';
  }

  if (totalBytes <= 0) {
    const df = exec('df', ['-Pk', probePath]);
    const parsed = df.status === 0 ? parseDfOutput(df.stdout) : null;
    if (!parsed) {
      return makeCheck({
        id: 'disk.space',
        title: 'Disk Free Space',
        status: 'warn',
        summary: `Unable to determine free disk space for ${probePath}`,
        detail: 'Both statfs() and df -Pk failed.',
        remediation: [`df -h ${probePath}`],
        meta: { path: probePath },
      });
    }
    totalBytes = parsed.totalBytes;
    freeBytes = parsed.freeBytes;
    source = 'df';
  }

  const freeGiB = freeBytes / 1024 ** 3;
  const totalGiB = totalBytes / 1024 ** 3;
  const freePct = (freeBytes / totalBytes) * 100;
  const warnGb = options.diskMinGb ?? DEFAULT_DISK_MIN_GB;
  const warnPct = options.diskMinPct ?? DEFAULT_DISK_MIN_PCT;
  const failBytes = DEFAULT_DISK_FAIL_MB * 1024 * 1024;

  const meta = {
    path: probePath,
    source,
    freeBytes,
    totalBytes,
    freeGiB: Number(freeGiB.toFixed(2)),
    totalGiB: Number(totalGiB.toFixed(2)),
    freePercent: Number(freePct.toFixed(1)),
  };

  if (freeBytes < failBytes || freePct < DEFAULT_DISK_FAIL_PCT) {
    return makeCheck({
      id: 'disk.space',
      title: 'Disk Free Space',
      status: 'fail',
      summary: `Critically low disk space: ${freeGiB.toFixed(2)} GiB (${freePct.toFixed(1)}%) free on ${probePath}`,
      detail: `Below critical threshold (${DEFAULT_DISK_FAIL_MB} MiB or ${DEFAULT_DISK_FAIL_PCT}%). Unsafe to pull images or write PostgreSQL backups.`,
      remediation: [
        'docker image prune -f',
        `ls -lh ${join(options.installDir, 'backups')}`,
        `df -h ${probePath}`,
      ],
      meta,
    });
  }

  if (freeGiB < warnGb || freePct < warnPct) {
    return makeCheck({
      id: 'disk.space',
      title: 'Disk Free Space',
      status: 'warn',
      summary: `Low disk space: ${freeGiB.toFixed(2)} GiB (${freePct.toFixed(1)}%) free on ${probePath}`,
      detail: `Below warning threshold (${warnGb} GiB or ${warnPct}%) recommended before image pulls and backups.`,
      remediation: ['docker image prune -f', `df -h ${probePath}`],
      meta,
    });
  }

  return makeCheck({
    id: 'disk.space',
    title: 'Disk Free Space',
    status: 'pass',
    summary: `${freeGiB.toFixed(2)} GiB (${freePct.toFixed(1)}%) free of ${totalGiB.toFixed(2)} GiB`,
    detail: `Path checked: ${probePath} (${source}).`,
    meta,
  });
}

export function formatDoctorReport(report) {
  const lines = [
    '======================================================================',
    '  Panoptes Operator Doctor',
    '======================================================================',
    `  Install dir: ${report.installDir}`,
    `  Checked at:  ${report.checkedAt}`,
    '',
  ];

  const badge = (status) => {
    if (status === 'pass') return '[PASS]';
    if (status === 'warn') return '[WARN]';
    if (status === 'fail') return '[FAIL]';
    return '[NOT_RUN]';
  };

  for (const check of report.checks) {
    lines.push(`${badge(check.status)} ${check.title} (${check.id})`);
    lines.push(`       ${check.summary}`);
    if (check.detail) {
      lines.push(`       ${check.detail}`);
    }
    if (check.remediation.length > 0 && (check.status === 'warn' || check.status === 'fail')) {
      lines.push('       Remediation:');
      for (const cmd of check.remediation) {
        lines.push(`         - ${cmd}`);
      }
    } else if (check.remediation.length > 0) {
      lines.push('       Note:');
      for (const cmd of check.remediation) {
        lines.push(`         - ${cmd}`);
      }
    }
  }

  lines.push(
    '',
    '----------------------------------------------------------------------',
    `  Summary: ${report.summary.pass} PASS, ${report.summary.warn} WARN, ${report.summary.fail} FAIL, ${report.summary.not_run} NOT_RUN`,
    '======================================================================'
  );
  return lines.join('\n') + '\n';
}

export async function runDoctor(rawOptions, deps = {}) {
  const options =
    rawOptions && typeof rawOptions === 'object'
      ? rawOptions
      : parseDoctorArgs([], deps.env ?? process.env);
  const now = deps.now ?? (() => new Date());

  const checks = [];
  checks.push(checkRuntime(deps));

  const envOutcome = await checkEnvFile(options, deps);
  checks.push(...envOutcome.checks);

  const healthChecks = await checkHealthEndpoint(options, {
    ...deps,
    parsedEnv: envOutcome.parsedEnv,
  });
  checks.push(...healthChecks);

  checks.push(await checkBackupFreshness(options, deps));
  checks.push(await checkDiskSpace(options, deps));

  const summary = { pass: 0, warn: 0, fail: 0, not_run: 0 };
  for (const item of checks) {
    if (item.status === 'pass') summary.pass += 1;
    else if (item.status === 'warn') summary.warn += 1;
    else if (item.status === 'fail') summary.fail += 1;
    else summary.not_run += 1;
  }

  const ok = summary.fail === 0 && (!options.strict || summary.warn === 0);
  const exitCode = ok ? 0 : 1;

  return {
    schemaVersion: 1,
    ok,
    exitCode,
    checkedAt: now().toISOString(),
    installDir: options.installDir,
    summary,
    checks,
  };
}

if (isCommand(import.meta)) {
  try {
    const options = parseDoctorArgs(process.argv.slice(2), process.env);
    if (options.help) {
      process.stdout.write(usageText() + '\n');
    } else {
      const report = await runDoctor(options);
      if (options.json) {
        process.stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        process.stdout.write(formatDoctorReport(report));
      }
      process.exitCode = report.exitCode;
    }
  } catch (error) {
    if (error instanceof DoctorError && error.code === 'invalid_argument') {
      process.stderr.write(`${error.message}\n${usageText()}\n`);
      process.exitCode = 2;
    } else {
      process.stderr.write(
        `doctor: ${redactDoctorText(error instanceof Error ? error.message : String(error))}\n`
      );
      process.exitCode = 1;
    }
  }
}
