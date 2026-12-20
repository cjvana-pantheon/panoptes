#!/usr/bin/env node
// Unified zero-dependency operator CLI and read-only diagnostics tool for Panoptes.
// Uses Node.js 24 built-ins only; invokes external commands solely via spawnSync argv arrays.
import { spawnSync } from 'node:child_process';
import { closeSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { isCommand } from './entrypoint.mjs';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');

export const DEFAULT_PORT = 8080;
export const DEFAULT_HEALTH_URL = `http://127.0.0.1:${DEFAULT_PORT}/healthz`;
export const DEFAULT_INSTALL_DIR = join(homedir(), '.local', 'share', 'panoptes');
export const MCP_TOKEN_PLACEHOLDER = '<PASTE_TOKEN_FROM_/tokens>';
export const SUPPORTED_MCP_FORMATS = Object.freeze(['claude', 'codex', 'cursor', 'json']);

export const FORBIDDEN_ENV_SECRET_KEYS = Object.freeze([
  'PANOPTES_OPENROUTER_KEY',
  'PANOPTES_ANTHROPIC_KEY',
  'PANOPTES_OPENAI_KEY',
  'PANOPTES_GEMINI_KEY',
  'PANOPTES_OLLAMA_KEY',
  'PANOPTES_OIDC_CLIENT_SECRET',
  'PANOPTES_MODEL_KEY_ENCRYPTION_KEY',
  'PANOPTES_TRUSTED_PROXY_SECRET',
  'PANOPTES_PROXY_SECRET',
  'PANOPTES_SCANNER_GITHUB_TOKEN',
]);

const FORBIDDEN_ENV_SECRET_KEY_SET = new Set(FORBIDDEN_ENV_SECRET_KEYS);

const ENV_FILES_TO_CHECK = Object.freeze(['.env', 'worker.env', 'scanner.env', 'autoupdate.env']);

const COMPOSE_BASE_CANDIDATES = Object.freeze(['docker-compose.yml', 'compose.yaml']);
const COMPOSE_AUTO_OVERLAYS = Object.freeze([
  'compose.local.yaml',
  'compose.autoupdate.override.yaml',
]);

const LINUX_TIMERS = Object.freeze([
  { id: 'autoupdate', unit: 'panoptes-autoupdate.timer' },
  { id: 'backup', unit: 'panoptes-backup.timer' },
]);

const MAC_LAUNCH_AGENTS = Object.freeze([
  { id: 'autoupdate', filename: 'io.eventools.panoptes.autoupdate.plist' },
  { id: 'backup', filename: 'io.eventools.panoptes.backup.plist' },
]);

export const SUBCOMMAND_SCRIPTS = Object.freeze({
  install: 'install-wizard.mjs',
  autoupdate: 'autoupdate.mjs',
  backup: 'backup.mjs',
  restore: 'restore.mjs',
  demo: 'demo-seed.mjs',
  sarif: 'panoptes-sarif-gate.mjs',
  scan: 'panoptes-scan.mjs',
  dogfood: 'panoptes-dogfood.mjs',
});

const PORT_RE = /^[1-9][0-9]{0,4}$/;
const ENV_KEY_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const ENV_PORT_LINE_RE =
  /^(?:export[ \t]+)?PANOPTES_PORT[ \t]*=[ \t]*["']?([1-9][0-9]{0,4})["']?[ \t]*(?:#[^\r\n]*)?$/;
const ENV_BIND_LINE_RE =
  /^(?:export[ \t]+)?(PANOPTES_BIND_ADDRESS|PANOPTES_BIND)[ \t]*=[ \t]*["']?([^"'\s#]+)["']?[ \t]*(?:#[^\r\n]*)?$/;
const SAFE_BIND_HOST_RE = /^(\[[0-9A-Fa-f:.]{2,64}\]|[0-9A-Fa-f:.]{2,64}|[A-Za-z0-9.-]{1,253})$/;
const ENV_COMPOSE_LINE_RE =
  /^(?:export[ \t]+)?COMPOSE_FILE[ \t]*=[ \t]*["']?([A-Za-z0-9._:/,-]+)["']?[ \t]*(?:#[^\r\n]*)?$/;
const SAFE_COMPOSE_NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}\.ya?ml$/;

export class CliUsageError extends Error {
  constructor(message) {
    super(message);
    this.name = 'CliUsageError';
    this.exitCode = 2;
  }
}

function readJsonVersion(filePath) {
  try {
    const raw = readFileSync(filePath, 'utf8');
    const parsed = JSON.parse(raw);
    if (
      parsed &&
      typeof parsed === 'object' &&
      typeof parsed.version === 'string' &&
      parsed.version.trim().length > 0
    ) {
      return parsed.version.trim();
    }
  } catch {
    // Missing or unreadable manifest falls through to the next candidate.
  }
  return '';
}

export function resolveCliVersion(rootDir = REPO_ROOT) {
  return (
    readJsonVersion(join(rootDir, 'package.json')) ||
    readJsonVersion(join(rootDir, 'apps', 'api', 'package.json')) ||
    '1.0.0'
  );
}

export const CLI_VERSION = resolveCliVersion();

export function usageText() {
  return [
    'Panoptes operator CLI (panoptes)',
    '',
    'Usage:',
    '  panoptes <command> [options]',
    '  panoptes --version',
    '  panoptes --help',
    '',
    'Diagnostics and configuration:',
    '  doctor [--dir <path>] [--health-url <url>] [--json]',
    '      Run read-only runtime, file permission, secret hygiene, Compose, /healthz, and timer checks.',
    '  status [--dir <path>] [--health-url <url>] [--json]',
    '      Show a quick snapshot of Node.js, container runtime, containers, and /healthz.',
    '  mcp-config [--port <port>] [--format claude|codex|cursor|json]',
    '      Print redacted MCP client configuration snippets with <PASTE_TOKEN_FROM_/tokens>.',
    '',
    'Operator workflows (forwarded directly without shell interpolation):',
    '  install [args...]       Run the interactive or non-interactive installation wizard',
    '  autoupdate [args...]    Run atomic GHCR update checks and rollouts',
    '  backup [args...]        Create a verified logical database backup archive',
    '  restore [args...]       Restore a backup archive into a new staging database',
    '  demo [args...]          Seed synthetic Northwind Ledger demo fixtures (requires PANOPTES_DEMO_SEED=true)',
    '  scan [args...]          Run Panoptes novel deterministic scanners (agent-guard, auth-parity, intent-drift, attack-delta, hndl-pqc)',
    '  sarif [args...]         Run the SARIF 2.1.0 normalizer, secret redactor, and PR severity gate',
    '  dogfood [args...]       Run the surface-first defensive security dogfooding & coverage ledger CLI',
    '',
    'Examples:',
    '  panoptes doctor --dir ~/.local/share/panoptes',
    '  panoptes doctor --json',
    '  panoptes status --health-url http://127.0.0.1:58080/healthz',
    '  panoptes mcp-config --port 8080 --format claude',
  ].join('\n');
}

function defaultExec(binary, args, options = {}) {
  const result = spawnSync(binary, args, {
    cwd: options.cwd,
    env: options.env ?? process.env,
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 15_000,
    shell: false,
    stdio: ['ignore', 'pipe', 'pipe'],
  });
  return {
    status: typeof result.status === 'number' ? result.status : 1,
    stdout: typeof result.stdout === 'string' ? result.stdout : '',
    stderr: typeof result.stderr === 'string' ? result.stderr : '',
    errorCode: result.error && typeof result.error.code === 'string' ? result.error.code : null,
  };
}

function defaultDispatchSpawn(nodeExecPath, args, options = {}) {
  const result = spawnSync(nodeExecPath, args, {
    cwd: options.cwd,
    env: options.env ?? process.env,
    stdio: 'inherit',
    shell: false,
  });
  return {
    status: typeof result.status === 'number' ? result.status : 1,
    errorCode: result.error && typeof result.error.code === 'string' ? result.error.code : null,
  };
}

export function validatePort(raw, label = '--port') {
  const value = String(raw ?? '').trim();
  if (!PORT_RE.test(value)) {
    throw new CliUsageError(`${label} must be a whole number from 1 to 65535.`);
  }
  const parsed = Number.parseInt(value, 10);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new CliUsageError(`${label} must be a whole number from 1 to 65535.`);
  }
  return parsed;
}

export function validateHealthUrl(raw, label = '--health-url') {
  const value = String(raw ?? '').trim();
  if (!value || value.includes('\r') || value.includes('\n') || value.includes('\0')) {
    throw new CliUsageError(`${label} must be a single-line http or https URL.`);
  }
  let parsed;
  try {
    parsed = new URL(value);
  } catch {
    throw new CliUsageError(`${label} must be a valid http or https URL.`);
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== ''
  ) {
    throw new CliUsageError(
      `${label} must use http or https and must not include embedded credentials.`
    );
  }
  return parsed.toString();
}

function scrubBriefDetail(raw) {
  const firstLine = String(raw ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .find((line) => line.length > 0);
  if (!firstLine) return '';
  const asciiOnly = firstLine
    .replace(/[^\x20-\x7E]/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
  const scrubbed = asciiOnly
    .replace(/\bBearer [!-~]+/gi, 'Bearer [REDACTED]')
    .replace(
      /\b(?:sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{12,})\b/g,
      '[REDACTED]'
    );
  return scrubbed.length > 180 ? `${scrubbed.slice(0, 177)}...` : scrubbed;
}

function formatOctalMode(mode) {
  return `0${(mode & 0o777).toString(8).padStart(3, '0')}`;
}

/**
 * Extracts environment variable key names from a dotenv document without retaining
 * or returning any assigned values.
 */
export function extractEnvKeyNames(content) {
  const keys = [];
  const seen = new Set();
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const trimmed = rawLine.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const withoutExport = trimmed.startsWith('export ') ? trimmed.slice(7).trim() : trimmed;
    const eqIndex = withoutExport.indexOf('=');
    if (eqIndex <= 0) continue;
    const key = withoutExport.slice(0, eqIndex).trim();
    if (!ENV_KEY_RE.test(key) || seen.has(key)) continue;
    seen.add(key);
    keys.push(key);
  }
  return keys;
}

/**
 * Extracts only a valid numeric PANOPTES_PORT assignment from a dotenv document.
 */
export function extractSafePortFromEnv(content) {
  let port = null;
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const match = ENV_PORT_LINE_RE.exec(rawLine.trim());
    if (!match || !match[1]) continue;
    const parsed = Number.parseInt(match[1], 10);
    if (Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 65535) {
      port = parsed;
    }
  }
  return port;
}

/**
 * Normalizes a PANOPTES_BIND_ADDRESS / PANOPTES_BIND host for client health probes.
 * Maps wildcard listeners (0.0.0.0 / ::) to 127.0.0.1 and brackets bare IPv6 literals.
 */
function normalizeBindHostForProbe(raw) {
  const value = String(raw ?? '').trim();
  if (!value || !SAFE_BIND_HOST_RE.test(value)) return null;
  const unbracketed = value.startsWith('[') && value.endsWith(']') ? value.slice(1, -1) : value;
  if (unbracketed === '0.0.0.0' || unbracketed === '::' || unbracketed === '0:0:0:0:0:0:0:0') {
    return '127.0.0.1';
  }
  if (unbracketed.includes(':')) {
    return `[${unbracketed}]`;
  }
  return unbracketed;
}

/**
 * Extracts only a safe PANOPTES_BIND_ADDRESS or PANOPTES_BIND host from a dotenv document.
 * PANOPTES_BIND_ADDRESS takes precedence over PANOPTES_BIND when both appear.
 */
export function extractSafeBindHostFromEnv(content) {
  let bindAddress = null;
  let bindFallback = null;
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const match = ENV_BIND_LINE_RE.exec(rawLine.trim());
    if (!match || !match[1] || !match[2]) continue;
    const normalized = normalizeBindHostForProbe(match[2]);
    if (!normalized) continue;
    if (match[1] === 'PANOPTES_BIND_ADDRESS') bindAddress = normalized;
    else bindFallback = normalized;
  }
  return bindAddress ?? bindFallback;
}

/**
 * Extracts only safe Compose filenames from a COMPOSE_FILE assignment in a dotenv document.
 */
function extractSafeComposeFilesFromEnv(content) {
  let rawList = '';
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    const match = ENV_COMPOSE_LINE_RE.exec(rawLine.trim());
    if (match && match[1]) {
      rawList = match[1];
    }
  }
  return rawList;
}

/**
 * Opens an env file once to inspect its file descriptor mode and extract ONLY
 * key names, optional numeric PANOPTES_PORT, and optional COMPOSE_FILE names,
 * avoiding TOCTOU races and never returning secret values.
 */
function inspectEnvFileSafe(filePath) {
  let fd;
  try {
    fd = openSync(filePath, 'r');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
    if (code === 'ENOENT') return { present: false };
    return { present: true, errorCode: String(code || 'EIO') };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { present: true, notRegularFile: true, mode: st.mode & 0o777 };
    }
    const content = readFileSync(fd, 'utf8');
    return {
      present: true,
      mode: st.mode & 0o777,
      keys: extractEnvKeyNames(content),
      port: extractSafePortFromEnv(content),
      bindHost: extractSafeBindHostFromEnv(content),
      composeFile: extractSafeComposeFilesFromEnv(content),
    };
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
    return { present: true, errorCode: String(code || 'EIO') };
  } finally {
    closeSync(fd);
  }
}

function listDirectorySafe(dirPath) {
  try {
    return { ok: true, entries: readdirSync(dirPath, { withFileTypes: true }) };
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
    return { ok: false, errorCode: String(code || 'EIO'), entries: [] };
  }
}

function lstatSafe(targetPath) {
  try {
    return { ok: true, stat: lstatSync(targetPath) };
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? error.code : '';
    return { ok: false, errorCode: String(code || 'EIO'), stat: null };
  }
}

export function resolveDefaultInstallDir(deps = {}) {
  const cwd = resolve(deps.cwd ?? process.cwd());
  const env = deps.env ?? process.env;
  if (env.PANOPTES_INSTALL_DIR && env.PANOPTES_INSTALL_DIR.trim()) {
    return resolve(env.PANOPTES_INSTALL_DIR.trim());
  }
  const cwdListing = listDirectorySafe(cwd);
  if (cwdListing.ok) {
    const names = new Set(cwdListing.entries.map((entry) => entry.name));
    if (
      names.has('docker-compose.yml') ||
      names.has('compose.yaml') ||
      names.has('.env') ||
      names.has('secrets')
    ) {
      return cwd;
    }
  }
  const fallbackDir = deps.defaultInstallDir ?? DEFAULT_INSTALL_DIR;
  const fallbackStat = lstatSafe(fallbackDir);
  if (fallbackStat.ok && fallbackStat.stat && fallbackStat.stat.isDirectory()) {
    return fallbackDir;
  }
  return cwd;
}

export function checkNodeRuntime(nodeVersion = process.versions.node) {
  const clean = String(nodeVersion ?? '')
    .replace(/^v/, '')
    .trim();
  const majorMatch = /^([0-9]+)/.exec(clean);
  const major = majorMatch && majorMatch[1] ? Number.parseInt(majorMatch[1], 10) : 0;
  if (Number.isSafeInteger(major) && major >= 24) {
    return {
      id: 'node-runtime',
      label: 'Node.js runtime',
      status: 'pass',
      summary: `Node.js v${clean} meets the >=24 requirement.`,
      details: { version: clean, major, minimumMajor: 24 },
    };
  }
  return {
    id: 'node-runtime',
    label: 'Node.js runtime',
    status: 'fail',
    summary: `Node.js v${clean || 'unknown'} is below the required Node.js 24 runtime.`,
    remediation: 'Install Node.js 24 or newer and re-run panoptes doctor.',
    details: { version: clean || 'unknown', major, minimumMajor: 24 },
  };
}

export function detectContainerRuntime(deps = {}) {
  const exec = deps.exec ?? defaultExec;
  const diagnostics = [];

  const dockerVersion = exec('docker', ['--version']);
  if (dockerVersion.status === 0) {
    const dockerCompose = exec('docker', ['compose', 'version']);
    if (dockerCompose.status === 0) {
      const dockerInfo = exec('docker', ['info', '--format', '{{.ServerVersion}}']);
      if (dockerInfo.status === 0) {
        return {
          mode: 'docker',
          binary: 'docker',
          composeBinary: 'docker',
          composeArgs: ['compose'],
          rootless: /rootless/i.test(`${dockerInfo.stdout}\n${dockerInfo.stderr}`),
          version: scrubBriefDetail(dockerVersion.stdout),
          composeVersion: scrubBriefDetail(dockerCompose.stdout),
          diagnostics,
        };
      }
      diagnostics.push('Docker CLI and Compose found, but the Docker daemon is not reachable.');
    } else {
      diagnostics.push('Docker CLI found, but the docker compose v2 plugin is unavailable.');
    }
  }

  const podmanVersion = exec('podman', ['--version']);
  if (podmanVersion.status === 0) {
    const podmanInfo = exec('podman', ['info']);
    if (podmanInfo.status === 0) {
      const rootless = /rootless:\s*true/i.test(podmanInfo.stdout);
      const podmanCompose = exec('podman', ['compose', 'version']);
      if (podmanCompose.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman',
          composeArgs: ['compose'],
          rootless,
          version: scrubBriefDetail(podmanVersion.stdout),
          composeVersion: scrubBriefDetail(podmanCompose.stdout),
          diagnostics,
        };
      }
      const standalone = exec('podman-compose', ['--version']);
      if (standalone.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman-compose',
          composeArgs: [],
          rootless,
          version: scrubBriefDetail(podmanVersion.stdout),
          composeVersion: scrubBriefDetail(standalone.stdout),
          diagnostics,
        };
      }
      diagnostics.push(
        'Podman daemon is reachable, but neither podman compose nor podman-compose is installed.'
      );
    } else {
      diagnostics.push('Podman CLI found, but podman info failed (machine may be stopped).');
    }
  }

  const nerdctlVersion = exec('nerdctl', ['--version']);
  if (nerdctlVersion.status === 0) {
    const nerdctlCompose = exec('nerdctl', ['compose', 'version']);
    const nerdctlInfo = exec('nerdctl', ['info']);
    if (nerdctlCompose.status === 0 && nerdctlInfo.status === 0) {
      return {
        mode: 'nerdctl',
        binary: 'nerdctl',
        composeBinary: 'nerdctl',
        composeArgs: ['compose'],
        rootless: /rootless/i.test(nerdctlInfo.stdout),
        version: scrubBriefDetail(nerdctlVersion.stdout),
        composeVersion: scrubBriefDetail(nerdctlCompose.stdout),
        diagnostics,
      };
    }
    diagnostics.push('nerdctl found, but containerd or nerdctl compose is not reachable.');
  }

  return {
    mode: 'bare-metal',
    binary: null,
    composeBinary: null,
    composeArgs: [],
    rootless: true,
    version: '',
    composeVersion: '',
    diagnostics,
  };
}

function buildContainerRuntimeCheck(runtime, hasComposeFiles) {
  if (runtime.mode !== 'bare-metal') {
    const parts = [runtime.version, runtime.composeVersion].filter(Boolean);
    const suffix = parts.length > 0 ? ` (${parts.join('; ')})` : '';
    const rootlessTag = runtime.rootless ? ' [rootless]' : '';
    return {
      id: 'container-runtime',
      label: 'Container runtime',
      status: 'pass',
      summary: `${runtime.mode}${rootlessTag} detected${suffix}.`,
      details: {
        mode: runtime.mode,
        composeBinary: runtime.composeBinary,
        composeArgs: runtime.composeArgs,
        rootless: runtime.rootless,
      },
    };
  }
  if (runtime.diagnostics.length > 0 || hasComposeFiles) {
    const reason =
      runtime.diagnostics.length > 0
        ? runtime.diagnostics.join(' ')
        : 'Compose files exist in this directory, but no container runtime is reachable.';
    return {
      id: 'container-runtime',
      label: 'Container runtime',
      status: 'warn',
      summary: `Bare-metal fallback active. ${reason}`,
      remediation:
        'Start Docker, Podman, or containerd (nerdctl) for container mode, or continue in bare-metal mode.',
      details: {
        mode: 'bare-metal',
        composeBinary: null,
        composeArgs: [],
        rootless: true,
        diagnostics: runtime.diagnostics,
      },
    };
  }
  return {
    id: 'container-runtime',
    label: 'Container runtime',
    status: 'pass',
    summary: 'Bare-metal mode detected (no container runtime installed).',
    details: {
      mode: 'bare-metal',
      composeBinary: null,
      composeArgs: [],
      rootless: true,
      diagnostics: [],
    },
  };
}

function discoverComposeFilesFromEntries(dirEntries, configuredComposeFile = '') {
  const fileNames = new Set(
    dirEntries.filter((entry) => entry.isFile()).map((entry) => entry.name)
  );
  if (configuredComposeFile && configuredComposeFile.trim()) {
    const sep = configuredComposeFile.includes(',') ? ',' : ':';
    const requested = configuredComposeFile
      .split(sep)
      .map((item) => basename(item.trim()))
      .filter((name) => SAFE_COMPOSE_NAME_RE.test(name));
    if (requested.length > 0) {
      const files = [];
      const missing = [];
      for (const name of requested) {
        if (fileNames.has(name)) {
          if (!files.includes(name)) files.push(name);
        } else {
          missing.push(name);
        }
      }
      return { files, missing };
    }
  }

  let baseFile = '';
  for (const candidate of COMPOSE_BASE_CANDIDATES) {
    if (fileNames.has(candidate)) {
      baseFile = candidate;
      break;
    }
  }
  if (!baseFile) return { files: [], missing: [] };

  const files = [baseFile];
  for (const overlay of COMPOSE_AUTO_OVERLAYS) {
    if (fileNames.has(overlay)) files.push(overlay);
  }
  return { files, missing: [] };
}

function checkDirectoryAndPermissions(installDir, dirListing, envInspections, platform) {
  if (!dirListing.ok) {
    const missing = dirListing.errorCode === 'ENOENT';
    return {
      id: 'file-permissions',
      label: 'File permissions',
      status: 'fail',
      summary: missing
        ? `Install directory does not exist: ${installDir}.`
        : `Install directory is not readable (${dirListing.errorCode}): ${installDir}.`,
      remediation:
        'Pass --dir <path> pointing to your Panoptes installation or run "panoptes install".',
      details: { installDir, errorCode: dirListing.errorCode },
    };
  }

  if (platform === 'win32') {
    return {
      id: 'file-permissions',
      label: 'File permissions',
      status: 'not_run',
      summary:
        'POSIX permission checks do not apply on Windows; verify NTFS ACLs restrict .env and secrets/.',
      details: { installDir, platform },
    };
  }

  const failures = [];
  const warnings = [];
  const checkedEnvFiles = [];
  const checkedSecretFiles = [];

  for (const name of ENV_FILES_TO_CHECK) {
    const info = envInspections.get(name);
    if (!info || !info.present) continue;
    checkedEnvFiles.push(name);
    if (info.errorCode) {
      failures.push(`${name} could not be read (${info.errorCode}).`);
      continue;
    }
    if (info.notRegularFile) {
      failures.push(`${name} must be a regular file.`);
      continue;
    }
    const mode = info.mode;
    if ((mode & 0o077) !== 0) {
      failures.push(`${name} has mode ${formatOctalMode(mode)}; expected 0600.`);
    } else if (mode !== 0o600 && mode !== 0o400) {
      warnings.push(`${name} has mode ${formatOctalMode(mode)}; expected 0600.`);
    }
  }

  // Check standalone *.private files at installDir root if any exist.
  for (const entry of dirListing.entries) {
    if (!entry.name.endsWith('.private')) continue;
    const targetPath = join(installDir, entry.name);
    const statRes = lstatSafe(targetPath);
    if (!statRes.ok || !statRes.stat) {
      if (statRes.errorCode !== 'ENOENT') {
        failures.push(`${entry.name} could not be inspected (${statRes.errorCode}).`);
      }
      continue;
    }
    checkedSecretFiles.push(entry.name);
    if (statRes.stat.isSymbolicLink() || !statRes.stat.isFile()) {
      failures.push(`${entry.name} must be a regular file (not a symlink).`);
      continue;
    }
    const mode = statRes.stat.mode & 0o777;
    if ((mode & 0o077) !== 0 || (mode & 0o111) !== 0 || (mode !== 0o400 && mode !== 0o600)) {
      failures.push(`${entry.name} has mode ${formatOctalMode(mode)}; expected 0400.`);
    } else if (mode !== 0o400) {
      warnings.push(`${entry.name} has mode ${formatOctalMode(mode)}; expected 0400.`);
    }
  }

  // Inspect secrets/ directory and every file inside without reading file contents.
  const secretsDir = join(installDir, 'secrets');
  const secretsDirStat = lstatSafe(secretsDir);
  if (secretsDirStat.ok && secretsDirStat.stat) {
    if (secretsDirStat.stat.isSymbolicLink() || !secretsDirStat.stat.isDirectory()) {
      failures.push('secrets must be a regular directory (not a symlink).');
    } else {
      const dirMode = secretsDirStat.stat.mode & 0o777;
      if ((dirMode & 0o077) !== 0) {
        failures.push(`secrets/ directory has mode ${formatOctalMode(dirMode)}; expected 0700.`);
      }
      const secretsListing = listDirectorySafe(secretsDir);
      if (!secretsListing.ok) {
        failures.push(`secrets/ directory could not be listed (${secretsListing.errorCode}).`);
      } else {
        for (const entry of secretsListing.entries) {
          const entryPath = join(secretsDir, entry.name);
          const stRes = lstatSafe(entryPath);
          if (!stRes.ok || !stRes.stat) {
            if (stRes.errorCode !== 'ENOENT') {
              failures.push(`secrets/${entry.name} could not be inspected (${stRes.errorCode}).`);
            }
            continue;
          }
          checkedSecretFiles.push(`secrets/${entry.name}`);
          if (stRes.stat.isSymbolicLink() || !stRes.stat.isFile()) {
            failures.push(`secrets/${entry.name} must be a regular file (not a symlink).`);
            continue;
          }
          const mode = stRes.stat.mode & 0o777;
          if ((mode & 0o077) !== 0 || (mode & 0o111) !== 0 || (mode !== 0o400 && mode !== 0o600)) {
            failures.push(
              `secrets/${entry.name} has mode ${formatOctalMode(mode)}; expected 0400.`
            );
          } else if (mode !== 0o400) {
            warnings.push(
              `secrets/${entry.name} has mode ${formatOctalMode(mode)}; expected 0400.`
            );
          }
        }
      }
    }
  } else if (secretsDirStat.errorCode !== 'ENOENT') {
    failures.push(`secrets/ could not be inspected (${secretsDirStat.errorCode}).`);
  }

  if (failures.length > 0) {
    return {
      id: 'file-permissions',
      label: 'File permissions',
      status: 'fail',
      summary: failures.join(' '),
      remediation:
        'Restrict env files to mode 0600 (chmod 0600 .env), secrets/ to 0700, and files under secrets/ to 0400.',
      details: {
        installDir,
        checkedEnvFiles,
        checkedSecretFiles,
        failures,
        warnings,
      },
    };
  }

  if (warnings.length > 0) {
    return {
      id: 'file-permissions',
      label: 'File permissions',
      status: 'warn',
      summary: warnings.join(' '),
      remediation:
        'Run chmod 0400 on files under secrets/ (and *.private) and chmod 0600 on .env, worker.env, scanner.env, and autoupdate.env.',
      details: {
        installDir,
        checkedEnvFiles,
        checkedSecretFiles,
        failures,
        warnings,
      },
    };
  }

  if (checkedEnvFiles.length === 0 && checkedSecretFiles.length === 0) {
    return {
      id: 'file-permissions',
      label: 'File permissions',
      status: 'warn',
      summary: `No .env or secret files found in ${installDir}.`,
      remediation: 'Run "panoptes install" or pass --dir <path> for an existing installation.',
      details: {
        installDir,
        checkedEnvFiles,
        checkedSecretFiles,
        failures,
        warnings,
      },
    };
  }

  return {
    id: 'file-permissions',
    label: 'File permissions',
    status: 'pass',
    summary: `Verified permissions on ${checkedEnvFiles.length} env file(s) and ${checkedSecretFiles.length} secret file(s).`,
    details: {
      installDir,
      checkedEnvFiles,
      checkedSecretFiles,
      failures,
      warnings,
    },
  };
}

function checkSecretHygiene(envInspections) {
  const scannedFiles = [];
  let totalKeys = 0;
  const violations = [];

  for (const name of ENV_FILES_TO_CHECK) {
    const info = envInspections.get(name);
    if (!info || !info.present || !Array.isArray(info.keys)) continue;
    scannedFiles.push(name);
    totalKeys += info.keys.length;
    for (const key of info.keys) {
      if (FORBIDDEN_ENV_SECRET_KEY_SET.has(key)) {
        violations.push({
          file: name,
          key,
          recommendedKey: `${key}_FILE`,
        });
      }
    }
  }

  if (scannedFiles.length === 0) {
    return {
      id: 'secret-hygiene',
      label: 'Secret hygiene',
      status: 'not_run',
      summary:
        'No .env, worker.env, scanner.env, or autoupdate.env files were readable; key-name scan did not run.',
      details: { scannedFiles, totalKeys, violations },
    };
  }

  if (violations.length > 0) {
    const list = violations.map((item) => `${item.key} in ${item.file}`).join(', ');
    return {
      id: 'secret-hygiene',
      label: 'Secret hygiene',
      status: 'fail',
      summary: `Forbidden raw secret key(s) found in env file(s): ${list}. Values were not printed.`,
      remediation:
        'Move each raw secret into a mode 0400 file under secrets/, remove the raw key from .env, and configure the matching *_FILE setting instead.',
      details: { scannedFiles, totalKeys, violations },
    };
  }

  return {
    id: 'secret-hygiene',
    label: 'Secret hygiene',
    status: 'pass',
    summary: `Scanned ${totalKeys} key name(s) across ${scannedFiles.join(', ')}; zero forbidden raw secret keys found.`,
    details: { scannedFiles, totalKeys, violations },
  };
}

function checkComposeConfig(installDir, composeDiscovery, runtime, deps = {}) {
  const { files: composeFiles, missing } = composeDiscovery;
  if (missing.length > 0) {
    return {
      id: 'compose-config',
      label: 'Compose config',
      status: 'fail',
      summary: `Configured Compose file(s) missing in ${installDir}: ${missing.join(', ')}.`,
      remediation:
        'Restore the missing Compose file(s) or update COMPOSE_FILE in .env to match existing files.',
      details: { files: composeFiles, missing },
    };
  }
  if (composeFiles.length === 0) {
    return {
      id: 'compose-config',
      label: 'Compose config',
      status: 'not_run',
      summary: `No docker-compose.yml or compose.yaml found in ${installDir}; Compose validation did not run.`,
      details: { files: [], missing: [] },
    };
  }
  if (!runtime.composeBinary) {
    return {
      id: 'compose-config',
      label: 'Compose config',
      status: 'not_run',
      summary: 'No container compose binary is reachable; Compose validation did not run.',
      details: { files: composeFiles, missing: [] },
    };
  }

  const exec = deps.exec ?? defaultExec;
  const args = [
    ...runtime.composeArgs,
    ...composeFiles.flatMap((file) => ['-f', file]),
    'config',
    '-q',
  ];
  const result = exec(runtime.composeBinary, args, {
    cwd: installDir,
    timeoutMs: 20_000,
  });

  if (result.status === 0) {
    return {
      id: 'compose-config',
      label: 'Compose config',
      status: 'pass',
      summary: `Compose configuration is valid (${composeFiles.join(', ')}).`,
      details: { files: composeFiles, binary: runtime.composeBinary },
    };
  }

  const detail = scrubBriefDetail(result.stderr || result.stdout);
  return {
    id: 'compose-config',
    label: 'Compose config',
    status: 'fail',
    summary: detail
      ? `Compose configuration validation failed (${composeFiles.join(', ')}): ${detail}`
      : `Compose configuration validation failed (${composeFiles.join(', ')}).`,
    remediation: `Run "${runtime.composeBinary} ${[...runtime.composeArgs, ...composeFiles.flatMap((f) => ['-f', f]), 'config'].join(' ')}" inside ${installDir} to inspect the configuration error.`,
    details: { files: composeFiles, binary: runtime.composeBinary, exitCode: result.status },
  };
}

export async function probeHealthEndpoint(healthUrl, deps = {}) {
  const fetchFn = deps.fetch ?? fetch;
  const nowMs = deps.nowMs ?? (() => Date.now());
  const started = nowMs();

  try {
    const response = await fetchFn(healthUrl, {
      method: 'GET',
      redirect: 'error',
      signal: globalThis.AbortSignal.timeout(5000),
    });
    const latencyMs = Math.max(0, nowMs() - started);
    if (!response.ok) {
      return {
        id: 'healthz',
        label: 'Health probe',
        status: 'fail',
        summary: `${healthUrl} returned HTTP ${response.status} (${latencyMs} ms).`,
        remediation:
          'Inspect Panoptes API and PostgreSQL logs and verify migrations completed cleanly.',
        details: { url: healthUrl, httpStatus: response.status, ok: false, latencyMs },
      };
    }

    let payload = null;
    try {
      payload = await response.json();
    } catch {
      return {
        id: 'healthz',
        label: 'Health probe',
        status: 'fail',
        summary: `${healthUrl} returned HTTP 200 with invalid JSON (${latencyMs} ms).`,
        remediation:
          'Confirm --health-url points to the Panoptes API /healthz endpoint and not an intermediary error page.',
        details: { url: healthUrl, httpStatus: response.status, ok: false, latencyMs },
      };
    }

    if (!payload || typeof payload !== 'object' || payload.ok !== true) {
      return {
        id: 'healthz',
        label: 'Health probe',
        status: 'fail',
        summary: `${healthUrl} returned HTTP 200 without ok: true (${latencyMs} ms).`,
        remediation: 'Confirm the Panoptes API is healthy and connected to PostgreSQL.',
        details: { url: healthUrl, httpStatus: response.status, ok: false, latencyMs },
      };
    }

    const migrationsCount = Array.isArray(payload.migrations) ? payload.migrations.length : null;
    const clientFor = typeof payload.client_for === 'string' ? payload.client_for : null;
    const migrationNote = migrationsCount !== null ? `${migrationsCount} migrations applied, ` : '';
    return {
      id: 'healthz',
      label: 'Health probe',
      status: 'pass',
      summary: `${healthUrl} responded HTTP 200 ok (${migrationNote}${latencyMs} ms).`,
      details: {
        url: healthUrl,
        httpStatus: response.status,
        ok: true,
        migrations: migrationsCount,
        clientFor,
        latencyMs,
      },
    };
  } catch (error) {
    const latencyMs = Math.max(0, nowMs() - started);
    const reason = scrubBriefDetail(error instanceof Error ? error.message : 'connection failed');
    return {
      id: 'healthz',
      label: 'Health probe',
      status: 'fail',
      summary: `${healthUrl} is unreachable (${reason || 'connection failed'}).`,
      remediation: `Verify Panoptes is running and reachable at ${healthUrl}, or pass --health-url <url>.`,
      details: { url: healthUrl, httpStatus: null, ok: false, latencyMs },
    };
  }
}

function checkScheduledTimers(deps = {}) {
  const platform = deps.platform ?? process.platform;
  const exec = deps.exec ?? defaultExec;
  const homeDir = deps.homeDir ?? homedir();

  if (platform === 'linux') {
    const states = [];
    for (const timer of LINUX_TIMERS) {
      const res = exec('systemctl', ['--user', 'is-active', timer.unit], { timeoutMs: 5000 });
      const rawState =
        scrubBriefDetail(res.stdout || res.stderr) || (res.status === 0 ? 'active' : 'inactive');
      const active = res.status === 0 && rawState === 'active';
      states.push({
        id: timer.id,
        unit: timer.unit,
        active,
        state: res.errorCode === 'ENOENT' ? 'systemctl-not-found' : rawState,
      });
    }

    const activeCount = states.filter((item) => item.active).length;
    const detailText = states.map((item) => `${item.unit}: ${item.state}`).join('; ');
    if (activeCount === states.length) {
      return {
        id: 'timers',
        label: 'Scheduled timers',
        status: 'pass',
        summary: `Systemd user timers active (${detailText}).`,
        details: { platform, manager: 'systemd', timers: states },
      };
    }

    const inactiveUnits = states.filter((item) => !item.active).map((item) => item.unit);
    return {
      id: 'timers',
      label: 'Scheduled timers',
      status: 'warn',
      summary: `Systemd user timers not all active (${detailText}).`,
      remediation: `Enable timers with "systemctl --user enable --now ${inactiveUnits.join(' ')}" or run "panoptes install".`,
      details: { platform, manager: 'systemd', timers: states },
    };
  }

  if (platform === 'darwin') {
    const launchAgentsDir = join(homeDir, 'Library', 'LaunchAgents');
    const agents = MAC_LAUNCH_AGENTS.map((agent) => {
      const fullPath = join(launchAgentsDir, agent.filename);
      const stRes = lstatSafe(fullPath);
      const present = Boolean(stRes.ok && stRes.stat && stRes.stat.isFile());
      return {
        id: agent.id,
        filename: agent.filename,
        present,
      };
    });

    const presentCount = agents.filter((item) => item.present).length;
    const detailText = agents
      .map((item) => `${item.filename}: ${item.present ? 'present' : 'absent'}`)
      .join('; ');
    if (presentCount === agents.length) {
      return {
        id: 'timers',
        label: 'Scheduled timers',
        status: 'pass',
        summary: `macOS LaunchAgents present (${detailText}).`,
        details: { platform, manager: 'launchd', launchAgentsDir, agents },
      };
    }

    return {
      id: 'timers',
      label: 'Scheduled timers',
      status: 'warn',
      summary: `macOS LaunchAgents incomplete (${detailText}).`,
      remediation:
        'Run "panoptes install" to generate LaunchAgent plists in ~/Library/LaunchAgents, or run updates and backups manually.',
      details: { platform, manager: 'launchd', launchAgentsDir, agents },
    };
  }

  return {
    id: 'timers',
    label: 'Scheduled timers',
    status: 'not_run',
    summary: `Scheduled timer inspection is supported on Linux (systemd) and macOS (LaunchAgents); current platform is ${platform}.`,
    details: { platform, manager: 'unsupported' },
  };
}

function summarizeChecks(checks) {
  const counts = { pass: 0, warn: 0, fail: 0, not_run: 0 };
  for (const check of checks) {
    if (Object.hasOwn(counts, check.status)) {
      counts[check.status] += 1;
    }
  }
  let status = 'not_run';
  if (counts.fail > 0) status = 'fail';
  else if (counts.warn > 0) status = 'warn';
  else if (counts.pass > 0) status = 'pass';
  return {
    counts,
    status,
    ok: counts.fail === 0,
    exitCode: counts.fail === 0 ? 0 : 1,
  };
}

function resolveHealthUrlForRun(explicitHealthUrl, env, envFilePort, envFileBindHost = null) {
  if (explicitHealthUrl) {
    return validateHealthUrl(explicitHealthUrl, '--health-url');
  }
  if (env.PANOPTES_HEALTH_URL && env.PANOPTES_HEALTH_URL.trim()) {
    return validateHealthUrl(env.PANOPTES_HEALTH_URL.trim(), 'PANOPTES_HEALTH_URL');
  }
  const rawEnvBind =
    (env.PANOPTES_BIND_ADDRESS && env.PANOPTES_BIND_ADDRESS.trim()) ||
    (env.PANOPTES_BIND && env.PANOPTES_BIND.trim()) ||
    '';
  const bindHost =
    (rawEnvBind ? normalizeBindHostForProbe(rawEnvBind) : null) ?? envFileBindHost ?? '127.0.0.1';
  if (env.PANOPTES_PORT && env.PANOPTES_PORT.trim()) {
    const port = validatePort(env.PANOPTES_PORT, 'PANOPTES_PORT');
    return validateHealthUrl(`http://${bindHost}:${port}/healthz`, 'PANOPTES_BIND_ADDRESS');
  }
  if (typeof envFilePort === 'number') {
    return validateHealthUrl(`http://${bindHost}:${envFilePort}/healthz`, 'PANOPTES_BIND_ADDRESS');
  }
  if (bindHost !== '127.0.0.1') {
    return validateHealthUrl(`http://${bindHost}:${DEFAULT_PORT}/healthz`, 'PANOPTES_BIND_ADDRESS');
  }
  return DEFAULT_HEALTH_URL;
}

export async function runDoctor(options = {}, deps = {}) {
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const now = deps.now ?? (() => new Date());
  const installDir = options.dir
    ? resolve(options.dir)
    : resolveDefaultInstallDir({ cwd: deps.cwd, env, defaultInstallDir: deps.defaultInstallDir });

  const dirListing = listDirectorySafe(installDir);
  const envInspections = new Map();
  if (dirListing.ok) {
    for (const name of ENV_FILES_TO_CHECK) {
      envInspections.set(name, inspectEnvFileSafe(join(installDir, name)));
    }
  }

  const dotenvInfo = envInspections.get('.env');
  const dotenvPort = dotenvInfo?.port ?? null;
  const dotenvBindHost = dotenvInfo?.bindHost ?? null;
  const configuredCompose = env.COMPOSE_FILE || dotenvInfo?.composeFile || '';
  const healthUrl = resolveHealthUrlForRun(options.healthUrl, env, dotenvPort, dotenvBindHost);
  const composeDiscovery = dirListing.ok
    ? discoverComposeFilesFromEntries(dirListing.entries, configuredCompose)
    : { files: [], missing: [] };

  const nodeCheck = checkNodeRuntime(deps.nodeVersion ?? process.versions.node);
  const runtime = detectContainerRuntime({ exec: deps.exec });
  const runtimeCheck = buildContainerRuntimeCheck(
    runtime,
    composeDiscovery.files.length > 0 || composeDiscovery.missing.length > 0
  );
  const permissionsCheck = checkDirectoryAndPermissions(
    installDir,
    dirListing,
    envInspections,
    platform
  );
  const secretHygieneCheck = checkSecretHygiene(envInspections);
  const composeCheck = checkComposeConfig(installDir, composeDiscovery, runtime, {
    exec: deps.exec,
  });
  const healthCheck = await probeHealthEndpoint(healthUrl, {
    fetch: deps.fetch,
    nowMs: deps.nowMs,
  });
  const timerCheck = checkScheduledTimers({
    platform,
    exec: deps.exec,
    homeDir: deps.homeDir,
  });

  const checks = [
    nodeCheck,
    runtimeCheck,
    permissionsCheck,
    secretHygieneCheck,
    composeCheck,
    healthCheck,
    timerCheck,
  ];
  const summary = summarizeChecks(checks);

  return {
    command: 'doctor',
    version: deps.version ?? CLI_VERSION,
    checkedAt: now().toISOString(),
    installDir,
    healthUrl,
    ok: summary.ok,
    status: summary.status,
    exitCode: summary.exitCode,
    counts: summary.counts,
    runtime: {
      nodeVersion: nodeCheck.details.version,
      mode: runtime.mode,
      composeBinary: runtime.composeBinary,
      composeArgs: runtime.composeArgs,
      rootless: runtime.rootless,
    },
    checks,
  };
}

export function formatDoctorReport(report) {
  const lines = [
    `Panoptes doctor (v${report.version})`,
    `Install directory: ${report.installDir}`,
    `Health endpoint:   ${report.healthUrl}`,
    `Checked at:        ${report.checkedAt}`,
    '',
  ];

  const badge = {
    pass: '[PASS]',
    warn: '[WARN]',
    fail: '[FAIL]',
    not_run: '[NOT_RUN]',
  };

  for (const check of report.checks) {
    const tag = (badge[check.status] ?? '[INFO]').padEnd(9);
    const label = check.label.padEnd(20);
    lines.push(`${tag} ${label} ${check.summary}`);
    if (check.remediation) {
      lines.push(`          Action: ${check.remediation}`);
    }
  }

  lines.push(
    '',
    `Summary: ${report.counts.pass} pass, ${report.counts.warn} warn, ${report.counts.fail} fail, ${report.counts.not_run} not_run (overall: ${report.status})`
  );
  return lines.join('\n') + '\n';
}

function inspectRunningContainers(installDir, composeFiles, runtime, deps = {}) {
  if (composeFiles.length === 0 || !runtime.composeBinary) {
    return {
      status: 'not_run',
      summary:
        composeFiles.length === 0
          ? 'No Compose files found in install directory; container inventory skipped.'
          : 'No container runtime detected; container inventory skipped.',
      services: [],
    };
  }
  const exec = deps.exec ?? defaultExec;
  const args = [
    ...runtime.composeArgs,
    ...composeFiles.flatMap((file) => ['-f', file]),
    'ps',
    '--format',
    'json',
  ];
  const res = exec(runtime.composeBinary, args, { cwd: installDir, timeoutMs: 10_000 });
  if (res.status !== 0) {
    return {
      status: 'warn',
      summary: `Could not query running containers (${scrubBriefDetail(res.stderr || res.stdout) || 'compose ps failed'}).`,
      services: [],
    };
  }
  const services = [];
  const trimmed = res.stdout.trim();
  if (trimmed) {
    const tryParseEntry = (obj) => {
      if (!obj || typeof obj !== 'object') return;
      const name = String(obj.Service ?? obj.Name ?? obj.name ?? '').trim();
      const state = String(obj.State ?? obj.Status ?? obj.state ?? 'unknown').trim();
      if (name) services.push({ name, state });
    };
    try {
      const parsed = JSON.parse(trimmed);
      if (Array.isArray(parsed)) parsed.forEach(tryParseEntry);
      else tryParseEntry(parsed);
    } catch {
      for (const line of trimmed.split(/\r?\n/)) {
        const clean = line.trim();
        if (!clean) continue;
        try {
          tryParseEntry(JSON.parse(clean));
        } catch {
          // Ignore non-JSON lines from compose output.
        }
      }
    }
  }
  if (services.length === 0) {
    return {
      status: 'warn',
      summary: 'Zero running Compose containers reported.',
      services,
    };
  }
  return {
    status: 'pass',
    summary: `${services.length} Compose container(s) reported (${services.map((s) => `${s.name}:${s.state}`).join(', ')}).`,
    services,
  };
}

export async function runStatus(options = {}, deps = {}) {
  const env = deps.env ?? process.env;
  const now = deps.now ?? (() => new Date());
  const installDir = options.dir
    ? resolve(options.dir)
    : resolveDefaultInstallDir({ cwd: deps.cwd, env, defaultInstallDir: deps.defaultInstallDir });

  const dirListing = listDirectorySafe(installDir);
  const dotenvInfo = dirListing.ok
    ? inspectEnvFileSafe(join(installDir, '.env'))
    : { present: false };
  const healthUrl = resolveHealthUrlForRun(
    options.healthUrl,
    env,
    dotenvInfo.port ?? null,
    dotenvInfo.bindHost ?? null
  );
  const configuredCompose = env.COMPOSE_FILE || dotenvInfo.composeFile || '';
  const composeDiscovery = dirListing.ok
    ? discoverComposeFilesFromEntries(dirListing.entries, configuredCompose)
    : { files: [], missing: [] };

  const nodeCheck = checkNodeRuntime(deps.nodeVersion ?? process.versions.node);
  const runtime = detectContainerRuntime({ exec: deps.exec });
  const containers = inspectRunningContainers(installDir, composeDiscovery.files, runtime, {
    exec: deps.exec,
  });
  const health = await probeHealthEndpoint(healthUrl, {
    fetch: deps.fetch,
    nowMs: deps.nowMs,
  });

  const ok = nodeCheck.status === 'pass' && health.status === 'pass';
  const status = !ok ? 'fail' : containers.status === 'warn' ? 'warn' : 'pass';

  return {
    command: 'status',
    version: deps.version ?? CLI_VERSION,
    checkedAt: now().toISOString(),
    installDir,
    healthUrl,
    ok,
    status,
    exitCode: ok ? 0 : 1,
    runtime: {
      nodeVersion: nodeCheck.details.version,
      nodeStatus: nodeCheck.status,
      mode: runtime.mode,
      version: runtime.version,
      composeVersion: runtime.composeVersion,
      rootless: runtime.rootless,
    },
    containers,
    health,
  };
}

export function formatStatusReport(report) {
  const lines = [
    `Panoptes status (v${report.version})`,
    `Checked at:  ${report.checkedAt}`,
    `Node.js:     v${report.runtime.nodeVersion} (${report.runtime.nodeStatus})`,
    `Runtime:     ${report.runtime.mode}${report.runtime.version ? ` (${report.runtime.version})` : ''}`,
    `Containers:  ${report.containers.summary}`,
    `Health:      [${report.health.status.toUpperCase()}] ${report.health.summary}`,
  ];
  if (report.health.remediation) {
    lines.push(`Action:      ${report.health.remediation}`);
  }
  return lines.join('\n') + '\n';
}

export function renderMcpConfig({ port = DEFAULT_PORT, format = 'json' } = {}) {
  const validPort = validatePort(port, '--port');
  const normalizedFormat = String(format ?? 'json')
    .trim()
    .toLowerCase();
  if (!SUPPORTED_MCP_FORMATS.includes(normalizedFormat)) {
    throw new CliUsageError(
      `Unsupported --format "${format}". Choose one of: ${SUPPORTED_MCP_FORMATS.join(', ')}.`
    );
  }
  const endpoint = `http://127.0.0.1:${validPort}/mcp`;
  const placeholder = MCP_TOKEN_PLACEHOLDER;

  if (normalizedFormat === 'claude') {
    const snippet = JSON.stringify(
      {
        mcpServers: {
          panoptes: {
            type: 'http',
            url: endpoint,
            headers: {
              Authorization: `Bearer ${placeholder}`,
            },
          },
        },
      },
      null,
      2
    );
    return [
      `# Claude Code MCP configuration for Panoptes (${endpoint})`,
      '# Create a least-privilege bearer token at /tokens and replace the placeholder.',
      '',
      '# Option 1: Register with the Claude CLI:',
      `claude mcp add --transport http panoptes ${endpoint} --header "Authorization: Bearer ${placeholder}"`,
      '',
      '# Option 2: Add to .mcp.json:',
      snippet,
      '',
    ].join('\n');
  }

  if (normalizedFormat === 'codex') {
    return [
      `# Codex CLI MCP configuration for Panoptes (${endpoint})`,
      '# Create a least-privilege bearer token at /tokens and export it before launch:',
      `#   export PANOPTES_MCP_TOKEN='${placeholder}'`,
      '',
      '[mcp_servers.panoptes]',
      `url = "${endpoint}"`,
      'bearer_token_env_var = "PANOPTES_MCP_TOKEN"',
      '',
    ].join('\n');
  }

  if (normalizedFormat === 'cursor') {
    return (
      JSON.stringify(
        {
          mcpServers: {
            panoptes: {
              url: endpoint,
              headers: {
                Authorization: `Bearer ${placeholder}`,
              },
            },
          },
        },
        null,
        2
      ) + '\n'
    );
  }

  return (
    JSON.stringify(
      {
        note: `Create a least-privilege bearer token in Panoptes at /tokens and replace ${placeholder}. Never commit bearer tokens to source control.`,
        endpoint,
        placeholder,
        claude: {
          command: `claude mcp add --transport http panoptes ${endpoint} --header "Authorization: Bearer ${placeholder}"`,
          mcpServers: {
            panoptes: {
              type: 'http',
              url: endpoint,
              headers: {
                Authorization: `Bearer ${placeholder}`,
              },
            },
          },
        },
        codex: {
          envExample: `export PANOPTES_MCP_TOKEN='${placeholder}'`,
          mcp_servers: {
            panoptes: {
              url: endpoint,
              bearer_token_env_var: 'PANOPTES_MCP_TOKEN',
            },
          },
        },
        cursor: {
          mcpServers: {
            panoptes: {
              url: endpoint,
              headers: {
                Authorization: `Bearer ${placeholder}`,
              },
            },
          },
        },
      },
      null,
      2
    ) + '\n'
  );
}

export function dispatchSubcommand(subcommand, forwardedArgs = [], deps = {}) {
  if (!Object.hasOwn(SUBCOMMAND_SCRIPTS, subcommand)) {
    throw new CliUsageError(
      `Unknown command "${subcommand}". Run "panoptes --help" to list available commands.`
    );
  }
  const scriptFile = SUBCOMMAND_SCRIPTS[subcommand];
  const scriptPath = resolve(deps.scriptsDir ?? SCRIPTS_DIR, scriptFile);
  const nodeExecPath = deps.nodeExecPath ?? process.execPath;
  const spawnFn = deps.spawn ?? defaultDispatchSpawn;
  const safeArgs = forwardedArgs.map((arg) => String(arg));
  const result = spawnFn(nodeExecPath, [scriptPath, ...safeArgs], {
    cwd: deps.cwd,
    env: deps.env ?? process.env,
  });
  return {
    exitCode: typeof result.status === 'number' ? result.status : 1,
    scriptPath,
    argv: [scriptPath, ...safeArgs],
  };
}

function parseDoctorOrStatusArgs(command, argv) {
  const options = {
    help: false,
    json: false,
    dir: '',
    healthUrl: '',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eqIndex = token.indexOf('=');
    const flag = eqIndex >= 0 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex >= 0 ? token.slice(eqIndex + 1) : null;
    const nextValue = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new CliUsageError(`Missing value for ${flag} in "panoptes ${command}".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--json':
        options.json = true;
        break;
      case '--dir':
        options.dir = nextValue();
        break;
      case '--health-url':
        options.healthUrl = nextValue();
        break;
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes ${command}". Run "panoptes --help" for usage.`
        );
    }
  }
  return options;
}

function parseMcpConfigArgs(argv, env = process.env) {
  const defaultPort =
    env.PANOPTES_PORT && PORT_RE.test(env.PANOPTES_PORT.trim())
      ? Number.parseInt(env.PANOPTES_PORT.trim(), 10)
      : DEFAULT_PORT;

  const options = {
    help: false,
    port: defaultPort,
    format: 'json',
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    const eqIndex = token.indexOf('=');
    const flag = eqIndex >= 0 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex >= 0 ? token.slice(eqIndex + 1) : null;
    const nextValue = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new CliUsageError(`Missing value for ${flag} in "panoptes mcp-config".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--port':
        options.port = validatePort(nextValue(), '--port');
        break;
      case '--format':
        options.format = nextValue();
        break;
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes mcp-config". Run "panoptes --help" for usage.`
        );
    }
  }
  return options;
}

export async function runCli(argv = process.argv.slice(2), deps = {}) {
  const stdout = deps.stdout ?? process.stdout;
  const stderr = deps.stderr ?? process.stderr;
  const env = deps.env ?? process.env;
  const version = deps.version ?? CLI_VERSION;

  const [command, ...rest] = argv;

  if (!command || command === '--help' || command === '-h' || command === 'help') {
    if (command === 'help' && rest[0] && Object.hasOwn(SUBCOMMAND_SCRIPTS, rest[0])) {
      const forwarded = dispatchSubcommand(rest[0], ['--help'], deps);
      return forwarded.exitCode;
    }
    stdout.write(usageText() + '\n');
    return 0;
  }

  if (command === '--version' || command === '-v' || command === 'version') {
    stdout.write(`panoptes ${version}\n`);
    return 0;
  }

  try {
    if (command === 'doctor') {
      const options = parseDoctorOrStatusArgs('doctor', rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runDoctor(options, deps);
      if (options.json) {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(formatDoctorReport(report));
      }
      return report.exitCode;
    }

    if (command === 'status') {
      const options = parseDoctorOrStatusArgs('status', rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runStatus(options, deps);
      if (options.json) {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(formatStatusReport(report));
      }
      return report.exitCode;
    }

    if (command === 'mcp-config') {
      const options = parseMcpConfigArgs(rest, env);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      stdout.write(renderMcpConfig(options));
      return 0;
    }

    if (Object.hasOwn(SUBCOMMAND_SCRIPTS, command)) {
      const dispatched = dispatchSubcommand(command, rest, deps);
      return dispatched.exitCode;
    }

    throw new CliUsageError(
      `Unknown command "${command}". Run "panoptes --help" to list available commands.`
    );
  } catch (error) {
    if (error instanceof CliUsageError) {
      stderr.write(`panoptes: ${error.message}\n`);
      return error.exitCode;
    }
    const message =
      error instanceof Error ? scrubBriefDetail(error.message) : 'Unexpected failure.';
    stderr.write(`panoptes: ${message}\n`);
    return 1;
  }
}

if (isCommand(import.meta)) {
  process.exitCode = await runCli(process.argv.slice(2));
}
