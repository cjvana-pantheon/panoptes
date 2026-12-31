#!/usr/bin/env node
// Unified zero-dependency operator CLI and read-only diagnostics tool for Panoptes.
// Uses Node.js 24 built-ins only; invokes external commands solely via spawnSync argv arrays.
import { spawnSync } from 'node:child_process';
import { closeSync, fstatSync, lstatSync, openSync, readdirSync, readFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { basename, join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { inspectComposeServices, summarizeComposeServices } from './doctor.mjs';
import { isCommand } from './entrypoint.mjs';

const SCRIPTS_DIR = import.meta.dirname;
const REPO_ROOT = resolve(SCRIPTS_DIR, '..');

export const DEFAULT_PORT = 8080;
export const DEFAULT_MCP_PORT = 8090;
export const DEFAULT_HEALTH_URL = `http://127.0.0.1:${DEFAULT_PORT}/healthz`;
export const DEFAULT_INSTALL_DIR = join(homedir(), '.local', 'share', 'panoptes');
export const MCP_TOKEN_PLACEHOLDER = '<PASTE_TOKEN_FROM_/tokens>';
export const MCP_PROTOCOL_VERSION = '2025-11-25';
export const DEFAULT_PUBLIC_URL = 'https://panoptes.example.com';
export const SUPPORTED_MCP_FORMATS = Object.freeze(['claude', 'codex', 'cursor', 'json']);
export const SUPPORTED_MCP_TOPOLOGIES = Object.freeze(['local', 'tailscale', 'kubernetes', 'ssh']);
export const SUPPORTED_FIX_PREVIEW_FORMATS = Object.freeze(['markdown', 'json']);
export const SUPPORTED_WAF_SUGGEST_FORMATS = Object.freeze(['markdown', 'json']);
export const SUPPORTED_WAF_SUGGEST_PROVIDERS = Object.freeze([
  'all',
  'cloudflare',
  'aws_waf',
  'modsecurity',
  'nginx',
  'cloud_armor',
  'fastly',
  'envoy',
]);
export const SUPPORTED_WAF_SIMULATE_FORMATS = Object.freeze(['markdown', 'json']);
export const SUPPORTED_WAF_SIMULATE_PROVIDERS = Object.freeze([
  'cloudflare',
  'aws_waf',
  'modsecurity',
  'nginx',
  'cloud_armor',
  'fastly',
  'envoy',
]);
export const SUPPORTED_WAF_TICKET_TRACKERS = Object.freeze(['generic', 'github', 'jira', 'linear']);
export const SUPPORTED_REPLAY_FORMATS = Object.freeze(['markdown', 'json']);
export const SUPPORTED_VEX_STATUSES = Object.freeze([
  'not_affected',
  'affected',
  'fixed',
  'under_investigation',
]);

export const MCP_SECRET_STORE_GUIDANCE = Object.freeze([
  Object.freeze({
    id: 'keychain',
    label: 'macOS Keychain',
    commands: Object.freeze([
      'security add-generic-password -U -a "$USER" -s panoptes-mcp-token -w',
      'export PANOPTES_MCP_TOKEN="$(security find-generic-password -a "$USER" -s panoptes-mcp-token -w)"',
    ]),
  }),
  Object.freeze({
    id: 'secret-tool',
    label: 'Linux Secret Service (secret-tool)',
    commands: Object.freeze([
      'secret-tool store --label="Panoptes MCP token" service panoptes account mcp',
      'export PANOPTES_MCP_TOKEN="$(secret-tool lookup service panoptes account mcp)"',
    ]),
  }),
  Object.freeze({
    id: 'onepassword',
    label: '1Password CLI (op)',
    commands: Object.freeze([
      'export PANOPTES_MCP_TOKEN="$(op read \'op://Security/Panoptes MCP/token\')"',
    ]),
  }),
  Object.freeze({
    id: 'env-file',
    label: 'Restricted env file (chmod 600)',
    commands: Object.freeze([
      'install -m 600 /dev/null ~/.config/panoptes/mcp.env',
      'chmod 600 ~/.config/panoptes/mcp.env',
      '# Store PANOPTES_MCP_TOKEN=... inside ~/.config/panoptes/mcp.env (never commit tokens to agent JSON files)',
    ]),
  }),
]);

export const FORBIDDEN_ENV_SECRET_KEYS = Object.freeze([
  'PANOPTES_OPENROUTER_KEY',
  'PANOPTES_ANTHROPIC_KEY',
  'PANOPTES_OPENAI_KEY',
  'PANOPTES_GEMINI_KEY',
  'PANOPTES_OLLAMA_KEY',
  'PANOPTES_LLAMACPP_KEY',
  'PANOPTES_LITELLM_KEY',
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
  'db-upgrade': 'db-upgrade.mjs',
  demo: 'demo-seed.mjs',
  sarif: 'panoptes-sarif-gate.mjs',
  scan: 'panoptes-scan.mjs',
  dogfood: 'panoptes-dogfood.mjs',
  'ci-gate': 'panoptes-ci-gate.mjs',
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
const ENV_PROFILES_LINE_RE =
  /^(?:export[ \t]+)?COMPOSE_PROFILES[ \t]*=[ \t]*["']?([A-Za-z0-9._*,-]+)["']?[ \t]*(?:#[^\r\n]*)?$/;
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
    '  mcp test [<url>] [--url <url>] [--port <port>] [--token-file <path>] [--origin <origin>] [--json]',
    '      Run a strictly read-only MCP initialize + tools/list probe against <url>/mcp.',
    '      Reads bearer token from --token-file, PANOPTES_MCP_TOKEN, or PANOPTES_TOKEN (never --token).',
    '  mcp config [--topology local|tailscale|kubernetes|ssh] [--port <port>] [--public-url <url>] [--format claude|codex|cursor|json]',
    '      Print redacted MCP client snippets, private client port guidance (default 8090), and OS secret-store recipes.',
    '  mcp-config [options]',
    '      Alias for "panoptes mcp config".',
    '  fix-preview (--sarif <file> | --json <findings.json>) [--format markdown|json]',
    '      Build a strictly read-only, deterministic remediation playbook and patch preview offline.',
    '  waf-suggest (--sarif <file> | --json <findings.json>) [--provider all|cloudflare|aws_waf|modsecurity|nginx|cloud_armor|fastly|envoy] [--ticket] [--tracker generic|github|jira|linear] [--format markdown|json]',
    '      Generate strictly offline, audit-first temporary WAF mitigation rules paired with mandatory root-cause remediation follow-ups (and optional copyable ticket Markdown).',
    '  waf-simulate (--input <file> | --sarif <file> | --json <findings.json>) [--provider cloudflare|aws_waf|modsecurity|nginx|cloud_armor|fastly|envoy] [--format markdown|json]',
    '      Simulate temporary WAF rules offline against benign/evasion corpora, estimate provider rule budgets, and consolidate duplicate findings with a unified remediation sprint plan.',
    '  replay [--scenario <id>] [--format markdown|json]',
    '      Run Panoptes deterministic cross-layer purple-team detection replay (SIEM + eBPF EDR + Behavioral ML v2 + Attack Stories + WAF dry-run) offline and print the validation scorecard.',
    '  vex import <file.json> [--dry-run] [--url <url>] [--token-file <path>] [--origin <origin>] [--json]',
    '      Validate an OpenVEX v0.2.0 or CycloneDX 1.4-1.6 VEX file offline, then upload to vex.import when --url or PANOPTES_URL is set.',
    '  vex list [--url <url>] [--token-file <path>] [--vuln-id <id>] [--status <status>] [--include-revoked] [--limit <n>] [--json]',
    '      List imported vendor VEX statements and correlated active finding counts from a Panoptes server.',
    '',
    'Operator workflows (forwarded directly without shell interpolation):',
    '  install [args...]       Run the interactive or non-interactive installation wizard',
    '  autoupdate [args...]    Run atomic GHCR update checks and rollouts',
    '  backup [args...]        Create a verified logical database backup archive',
    '  restore [args...]       Restore a backup archive into a new staging database',
    '  db-upgrade [args...]    Move Compose data from PostgreSQL 17 to 19, or check or undo it',
    '  demo [args...]          Seed synthetic Northwind Ledger demo fixtures (requires PANOPTES_DEMO_SEED=true)',
    '  scan [args...]          Run Panoptes novel deterministic scanners (agent-guard, auth-parity, intent-drift, attack-delta, hndl-pqc)',
    '  sarif [args...]         Run the SARIF 2.1.0 normalizer, secret redactor, and PR severity gate',
    '  ci-gate [args...]       Inspect remote Panoptes CI policies and run budgeted cloudflare/security-audit-skill PR audits',
    '  dogfood [args...]       Run the surface-first defensive security dogfooding & coverage ledger CLI',
    '',
    'Examples:',
    '  panoptes doctor --dir ~/.local/share/panoptes',
    '  panoptes doctor --json',
    '  panoptes status --health-url http://127.0.0.1:58080/healthz',
    '  panoptes mcp test --url http://127.0.0.1:8090 --json',
    '  panoptes mcp config --topology tailscale --port 8090 --format claude',
    '  panoptes mcp-config --port 8080 --format claude',
    '  panoptes fix-preview --sarif panoptes-native.sarif',
    '  panoptes fix-preview --json findings.json --format json',
    '  panoptes waf-suggest --sarif panoptes-native.sarif --provider cloudflare --ticket',
    '  panoptes waf-suggest --json findings.json --provider fastly --format json',
    '  panoptes waf-simulate --input panoptes-native.sarif --provider envoy',
    '  panoptes replay --format markdown',
    '  panoptes replay --scenario sqli_waf_bypass_to_edr_shell --format json',
    '  panoptes vex import advisory.openvex.json --dry-run',
    '  panoptes vex list --url http://127.0.0.1:58080 --vuln-id CVE-2025-12345',
    '  panoptes ci-gate policy --repo owner/repo --url https://panoptes.example.com',
    '  panoptes ci-gate audit --repo owner/repo --branch feat/auth --base-branch main --diff-base origin/main --wait',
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
      /\b(?:panoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{16,}|sk-[A-Za-z0-9_-]{8,}|AIza[0-9A-Za-z_-]{16,}|gh[pousr]_[A-Za-z0-9]{12,})\b/g,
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
 * Extracts only plain profile names from a COMPOSE_PROFILES assignment in a dotenv document.
 */
function extractSafeComposeProfilesFromEnv(content) {
  let profiles = '';
  for (const rawLine of String(content ?? '').split(/\r?\n/)) {
    profiles = ENV_PROFILES_LINE_RE.exec(rawLine.trim())?.[1] ?? profiles;
  }
  return profiles;
}

/**
 * Opens an env file once to inspect its file descriptor mode and extract ONLY
 * key names, optional numeric PANOPTES_PORT, and optional COMPOSE_FILE and
 * COMPOSE_PROFILES names, avoiding TOCTOU races and never returning secret values.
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
      composeProfiles: extractSafeComposeProfilesFromEnv(content),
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
      return { files, missing, configured: true };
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

  // Compose quotes the .env text it could not parse, and that text can be a password.
  const detail = scrubBriefDetail(result.stderr || result.stdout).replace(/["'`].*$/, '[REDACTED]');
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
  const { services, ...containers } = inspectContainers(installDir, composeDiscovery, runtime, {
    exec: deps.exec,
    profiles: env.COMPOSE_PROFILES ?? dotenvInfo?.composeProfiles,
  });
  const containersCheck = {
    id: 'containers',
    label: 'Compose services',
    ...containers,
    details: { services },
  };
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
    containersCheck,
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

function inspectContainers(installDir, composeDiscovery, runtime, deps = {}) {
  const composeFiles = composeDiscovery.files;
  if (composeFiles.length === 0 || !runtime.composeBinary) {
    return {
      status: 'not_run',
      summary:
        composeFiles.length === 0
          ? 'No Compose files found in install directory; container state was not checked.'
          : 'No container runtime detected; container state was not checked.',
      services: [],
    };
  }
  const outcome = inspectComposeServices({
    exec: deps.exec ?? defaultExec,
    binary: runtime.composeBinary,
    composeArgs: runtime.composeArgs,
    queryArgs: composeFiles.flatMap((file) => ['-f', file]),
    cwd: installDir,
    profiles: deps.profiles,
    composeFiles,
    configured: composeDiscovery.configured === true,
  });
  return {
    status: outcome.status,
    summary: summarizeComposeServices(outcome),
    ...(outcome.commands.length > 0
      ? { remediation: `Run "${outcome.commands.join('" and "')}" inside ${installDir}.` }
      : {}),
    services: outcome.services,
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
  const containers = inspectContainers(installDir, composeDiscovery, runtime, {
    exec: deps.exec,
    profiles: env.COMPOSE_PROFILES ?? dotenvInfo.composeProfiles,
  });
  const health = await probeHealthEndpoint(healthUrl, {
    fetch: deps.fetch,
    nowMs: deps.nowMs,
  });

  // /healthz speaks for the API alone. A stopped worker is visible only in the container state.
  const ok =
    nodeCheck.status === 'pass' && health.status === 'pass' && containers.status !== 'fail';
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
    `Containers:  [${report.containers.status.toUpperCase()}] ${report.containers.summary}`,
    ...(report.containers.remediation ? [`Action:      ${report.containers.remediation}`] : []),
    `Health:      [${report.health.status.toUpperCase()}] ${report.health.summary}`,
  ];
  if (report.health.remediation) {
    lines.push(`Action:      ${report.health.remediation}`);
  }
  return lines.join('\n') + '\n';
}

function scrubMcpDetail(raw, secret = '') {
  let text = String(raw ?? '');
  if (secret && secret.length >= 4) {
    text = text.replaceAll(secret, '[REDACTED]');
  }
  return scrubBriefDetail(text);
}

export function validateMcpUrl(raw, label = '--url') {
  const validated = validateHealthUrl(raw, label);
  const parsed = new URL(validated);
  const normalizedPath = parsed.pathname.replace(/\/+$/, '');
  if (!normalizedPath) {
    parsed.pathname = '/mcp';
  } else if (normalizedPath !== '/mcp' && !normalizedPath.endsWith('/mcp')) {
    parsed.pathname = `${normalizedPath}/mcp`;
  } else {
    parsed.pathname = normalizedPath;
  }
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString();
}

export function validateOriginHeader(raw, label = '--origin') {
  const validated = validateHealthUrl(raw, label);
  const parsed = new URL(validated);
  return parsed.origin;
}

function readBearerTokenFile(filePath) {
  let fd;
  try {
    fd = openSync(filePath, 'r');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : 'EIO';
    throw new CliUsageError(`Unable to open --token-file "${filePath}" (${code}).`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new CliUsageError(`--token-file "${filePath}" must be a regular file.`);
    }
    const raw = readFileSync(fd, 'utf8').trim();
    if (!raw) {
      throw new CliUsageError(`--token-file "${filePath}" is empty.`);
    }
    if (/[\r\n\0]/.test(raw)) {
      throw new CliUsageError(
        `--token-file "${filePath}" must contain a single-line bearer token.`
      );
    }
    return raw;
  } finally {
    closeSync(fd);
  }
}

function resolveMcpBearerToken(options, env) {
  if (options.tokenFile) {
    return {
      token: readBearerTokenFile(options.tokenFile),
      source: 'token-file',
    };
  }
  const fromMcpEnv =
    typeof env.PANOPTES_MCP_TOKEN === 'string' ? env.PANOPTES_MCP_TOKEN.trim() : '';
  if (fromMcpEnv) {
    if (/[\r\n\0]/.test(fromMcpEnv)) {
      throw new CliUsageError('PANOPTES_MCP_TOKEN must be a single-line bearer token.');
    }
    return { token: fromMcpEnv, source: 'PANOPTES_MCP_TOKEN' };
  }
  const fromTokenEnv = typeof env.PANOPTES_TOKEN === 'string' ? env.PANOPTES_TOKEN.trim() : '';
  if (fromTokenEnv) {
    if (/[\r\n\0]/.test(fromTokenEnv)) {
      throw new CliUsageError('PANOPTES_TOKEN must be a single-line bearer token.');
    }
    return { token: fromTokenEnv, source: 'PANOPTES_TOKEN' };
  }
  throw new CliUsageError(
    'No bearer token supplied. Provide --token-file <path>, PANOPTES_MCP_TOKEN, or PANOPTES_TOKEN (never pass raw tokens via --token). Mint a read-scoped token at /tokens and store it in your secret store or a chmod 600 env file.'
  );
}

function resolveMcpDefaultPortFromEnv(env = process.env) {
  for (const key of ['PANOPTES_ACCESS_CLIENT_PORT', 'PANOPTES_CLIENT_PORT', 'PANOPTES_PORT']) {
    const val = typeof env[key] === 'string' ? env[key].trim() : '';
    if (val && PORT_RE.test(val)) {
      const parsed = Number.parseInt(val, 10);
      if (Number.isSafeInteger(parsed) && parsed >= 1 && parsed <= 65535) {
        return parsed;
      }
    }
  }
  return DEFAULT_MCP_PORT;
}

function resolveMcpTestEndpoint(options, env = process.env) {
  if (options.url) {
    return validateMcpUrl(options.url, '--url');
  }
  if (options.port !== undefined && options.port !== null && String(options.port).trim() !== '') {
    const validPort = validatePort(options.port, '--port');
    return `http://127.0.0.1:${validPort}/mcp`;
  }
  if (typeof env.PANOPTES_MCP_URL === 'string' && env.PANOPTES_MCP_URL.trim()) {
    return validateMcpUrl(env.PANOPTES_MCP_URL.trim(), 'PANOPTES_MCP_URL');
  }
  if (typeof env.PANOPTES_URL === 'string' && env.PANOPTES_URL.trim()) {
    return validateMcpUrl(env.PANOPTES_URL.trim(), 'PANOPTES_URL');
  }
  const fallbackPort = resolveMcpDefaultPortFromEnv(env);
  return `http://127.0.0.1:${fallbackPort}/mcp`;
}

function parseJsonRpcFromSse(rawText, expectedId) {
  const candidates = [];
  let dataLines = [];
  const flush = () => {
    if (dataLines.length === 0) return;
    const payload = dataLines.join('\n').trim();
    dataLines = [];
    if (!payload || payload === '[DONE]') return;
    try {
      const parsed = JSON.parse(payload);
      if (parsed && typeof parsed === 'object') {
        candidates.push(parsed);
      }
    } catch {
      // Ignore non-JSON SSE frames.
    }
  };
  for (const line of String(rawText ?? '').split(/\r?\n/)) {
    if (line.trim() === '') {
      flush();
    } else if (line.startsWith('data:')) {
      dataLines.push(line.slice(5).trimStart());
    }
  }
  flush();
  return (
    candidates.find((item) => item.id === expectedId) ??
    candidates.find((item) => 'result' in item || 'error' in item) ??
    null
  );
}

async function parseMcpRpcResponse(response, expectedId, secret) {
  const rawText = await response.text();
  const contentType = String(response.headers?.get?.('content-type') ?? '').toLowerCase();
  let parsed = null;
  if (contentType.includes('text/event-stream')) {
    parsed = parseJsonRpcFromSse(rawText, expectedId);
  } else {
    try {
      const json = JSON.parse(rawText);
      if (json && typeof json === 'object') parsed = json;
    } catch {
      if (rawText.includes('data:')) {
        parsed = parseJsonRpcFromSse(rawText, expectedId);
      }
    }
  }
  return {
    parsed,
    snippet: scrubMcpDetail(rawText, secret),
  };
}

function buildMcpHttpTroubleshooting({ status, snippet, endpoint, originSent }) {
  const parsedUrl = new URL(endpoint);
  const targetPort = parsedUrl.port || (parsedUrl.protocol === 'https:' ? '443' : '80');
  const lowerSnippet = snippet.toLowerCase();
  const isOriginMismatch =
    lowerSnippet.includes('unexpected request origin') ||
    (status === 403 && lowerSnippet.includes('origin'));

  if (status === 403 && isOriginMismatch) {
    return {
      errorKind: 'origin_rejected',
      troubleshooting: [
        `Server rejected the Origin header (${originSent ?? 'browser/proxy Origin'}) with "Unexpected request origin".`,
        `For dual-listener / gateway deployments (PANOPTES_ACCESS_CLIENT_PORT, default ${DEFAULT_MCP_PORT}), omit Origin on non-browser MCP clients or send http://127.0.0.1:${targetPort} (never the public browser URL).`,
        'On single-listener deployments, match PANOPTES_PUBLIC_URL or add the expected origin to PANOPTES_ALLOWED_ORIGINS.',
      ],
    };
  }

  if (status === 403) {
    return {
      errorKind: 'forbidden',
      troubleshooting: [
        'Check Origin validation: if a client or proxy injects an Origin header, Panoptes rejects unexpected origins with HTTP 403.',
        `Check listener port: on gateway or OIDC deployments, send bearer MCP requests to the private client listener (PANOPTES_ACCESS_CLIENT_PORT, default ${DEFAULT_MCP_PORT}) rather than the public browser port (current target port: ${targetPort}).`,
        'Check token scope and status at /tokens: ensure the token has at least "read" scope, is not revoked or expired, and is not blocked by an upstream access gateway.',
      ],
    };
  }

  if (status === 401) {
    return {
      errorKind: 'unauthorized',
      troubleshooting: [
        'Verify the bearer token in --token-file, PANOPTES_MCP_TOKEN, or PANOPTES_TOKEN is active, unexpired, and not revoked at /tokens.',
        'If the token expired or was revoked, create a replacement read-scoped custom token at /tokens, update your secret store, and re-run "panoptes mcp test".',
        'Check for accidental quotes, trailing spaces, or stale values in your OS secret store or chmod 600 env file.',
        `On gateway/OIDC deployments, verify you are targeting the private client listener port (default ${DEFAULT_MCP_PORT}) instead of the browser SSO port.`,
      ],
    };
  }

  if (status === 404 || status === 405) {
    return {
      errorKind: status === 404 ? 'not_found' : 'method_not_allowed',
      troubleshooting: [
        `Confirm ${endpoint} targets the Panoptes Streamable HTTP /mcp endpoint (POST only).`,
        `Verify you are connecting to the API or private client listener port (default ${DEFAULT_MCP_PORT} for dual-listener setups, ${DEFAULT_PORT} for local installs).`,
      ],
    };
  }

  if (status === 400 && lowerSnippet.includes('protocol')) {
    return {
      errorKind: 'unsupported_protocol',
      troubleshooting: [
        `The server rejected MCP-Protocol-Version ${MCP_PROTOCOL_VERSION}. Upgrade Panoptes API to a release supporting Streamable HTTP MCP ${MCP_PROTOCOL_VERSION}.`,
      ],
    };
  }

  return {
    errorKind: 'http_error',
    troubleshooting: [
      `Verify Panoptes API is healthy (/healthz) and serving /mcp at ${endpoint}.`,
      `If behind a reverse proxy or access gateway, connect directly to the private client port (default ${DEFAULT_MCP_PORT}) over loopback, Tailscale/VPN, Kubernetes ClusterIP, or SSH port-forward.`,
    ],
  };
}

function classifyDiscoveredTools(rawTools) {
  const readOnlyNames = [];
  const writeNames = [];
  const unspecifiedNames = [];

  for (const item of rawTools) {
    if (!item || typeof item !== 'object' || typeof item.name !== 'string') continue;
    const name = item.name.trim();
    if (!name) continue;
    const ann = item.annotations && typeof item.annotations === 'object' ? item.annotations : null;
    if (ann && ann.readOnlyHint === true) {
      readOnlyNames.push(name);
    } else if (ann && (ann.readOnlyHint === false || ann.destructiveHint === true)) {
      writeNames.push(name);
    } else {
      unspecifiedNames.push(name);
    }
  }

  readOnlyNames.sort();
  writeNames.sort();
  unspecifiedNames.sort();

  return {
    total: readOnlyNames.length + writeNames.length + unspecifiedNames.length,
    readOnly: readOnlyNames.length,
    write: writeNames.length,
    unspecified: unspecifiedNames.length,
    readOnlyNames,
    writeNames,
    unspecifiedNames,
  };
}

export async function runMcpTest(options = {}, deps = {}) {
  const env = deps.env ?? process.env;
  const fetchFn = deps.fetch ?? fetch;
  const now = deps.now ?? (() => new Date());
  const nowMs = deps.nowMs ?? (() => Date.now());
  const version = deps.version ?? CLI_VERSION;

  const endpoint = resolveMcpTestEndpoint(options, env);
  const { token, source: tokenSource } = resolveMcpBearerToken(options, env);
  const originSent = options.origin ? validateOriginHeader(options.origin, '--origin') : null;
  const timeoutMs =
    options.timeoutMs !== undefined && options.timeoutMs !== null
      ? Number(options.timeoutMs)
      : 10_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
    throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
  }

  const baseHeaders = (protocolVersion, sessionId = null) => ({
    Authorization: `Bearer ${token}`,
    'Content-Type': 'application/json',
    Accept: 'application/json, text/event-stream',
    'MCP-Protocol-Version': protocolVersion,
    ...(originSent ? { Origin: originSent } : {}),
    ...(sessionId ? { 'Mcp-Session-Id': sessionId } : {}),
  });

  const makeFailure = ({
    httpStatus = null,
    errorKind,
    summary,
    troubleshooting,
    server = null,
    protocolVersion = null,
    initStep,
    toolsStep,
    totalLatencyMs,
  }) => ({
    command: 'mcp test',
    version,
    checkedAt: now().toISOString(),
    endpoint,
    tokenSource,
    originSent,
    ok: false,
    status: 'fail',
    exitCode: 1,
    httpStatus,
    errorKind,
    server,
    protocolVersion,
    tools: null,
    latencyMs: totalLatencyMs,
    steps: {
      initialize: initStep,
      toolsList: toolsStep,
    },
    summary: scrubMcpDetail(summary, token),
    troubleshooting: troubleshooting.map((line) => scrubMcpDetail(line, token)),
  });

  const startedAll = nowMs();

  // Step 1: Strictly read-only JSON-RPC initialize
  const initStarted = nowMs();
  let initResponse;
  try {
    initResponse = await fetchFn(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: baseHeaders(MCP_PROTOCOL_VERSION),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 1,
        method: 'initialize',
        params: {
          protocolVersion: MCP_PROTOCOL_VERSION,
          capabilities: {},
          clientInfo: { name: 'panoptes-cli', version },
        },
      }),
      signal: globalThis.AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const initLatencyMs = Math.max(0, nowMs() - initStarted);
    const totalLatencyMs = Math.max(0, nowMs() - startedAll);
    const rawMsg = error instanceof Error ? error.message : 'connection failed';
    const cleanReason = scrubMcpDetail(rawMsg, token) || 'connection failed';
    const isRedirect = /redirect/i.test(rawMsg);
    return makeFailure({
      httpStatus: null,
      errorKind: isRedirect ? 'redirect_blocked' : 'network_error',
      summary: isRedirect
        ? `MCP initialize failed: unexpected HTTP redirect at ${endpoint}.`
        : `MCP initialize failed: ${endpoint} is unreachable (${cleanReason}).`,
      troubleshooting: isRedirect
        ? [
            'Redirects are rejected on /mcp. This commonly happens when targeting a public SSO/OIDC or Cloudflare Access browser URL instead of the private client listener.',
            `Target the private client listener port (PANOPTES_ACCESS_CLIENT_PORT, default ${DEFAULT_MCP_PORT}) over loopback, Tailscale/VPN, Kubernetes Service, or SSH port-forward.`,
          ]
        : [
            `Verify Panoptes is running and reachable at ${endpoint}.`,
            `For dual-listener setups, verify the private client port (default ${DEFAULT_MCP_PORT}) or local port (${DEFAULT_PORT}) and any Tailscale/Kubernetes/SSH tunnel.`,
          ],
      initStep: { ok: false, httpStatus: null, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: null, latencyMs: 0 },
      totalLatencyMs,
    });
  }

  const initLatencyMs = Math.max(0, nowMs() - initStarted);
  const initBody = await parseMcpRpcResponse(initResponse, 1, token);

  if (!initResponse.ok) {
    const totalLatencyMs = Math.max(0, nowMs() - startedAll);
    const diag = buildMcpHttpTroubleshooting({
      status: initResponse.status,
      snippet: initBody.snippet,
      endpoint,
      originSent,
    });
    const detailSuffix = initBody.snippet ? ` (${initBody.snippet})` : '';
    return makeFailure({
      httpStatus: initResponse.status,
      errorKind: diag.errorKind,
      summary: `MCP initialize returned HTTP ${initResponse.status}${detailSuffix}.`,
      troubleshooting: diag.troubleshooting,
      initStep: { ok: false, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: null, latencyMs: 0 },
      totalLatencyMs,
    });
  }

  if (!initBody.parsed || typeof initBody.parsed !== 'object') {
    const totalLatencyMs = Math.max(0, nowMs() - startedAll);
    return makeFailure({
      httpStatus: initResponse.status,
      errorKind: 'invalid_response',
      summary: `MCP initialize returned HTTP ${initResponse.status} without a valid JSON-RPC payload.`,
      troubleshooting: [
        `Confirm ${endpoint} routes directly to the Panoptes Streamable HTTP /mcp endpoint rather than a static site or HTML error page.`,
      ],
      initStep: { ok: false, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: null, latencyMs: 0 },
      totalLatencyMs,
    });
  }

  if (initBody.parsed.error) {
    const totalLatencyMs = Math.max(0, nowMs() - startedAll);
    const rpcMsg = scrubMcpDetail(
      initBody.parsed.error?.message ?? 'JSON-RPC initialize error',
      token
    );
    return makeFailure({
      httpStatus: initResponse.status,
      errorKind: 'jsonrpc_error',
      summary: `MCP initialize returned JSON-RPC error: ${rpcMsg}.`,
      troubleshooting: [
        `Confirm the server supports MCP protocol version ${MCP_PROTOCOL_VERSION} and Streamable HTTP transport.`,
      ],
      initStep: { ok: false, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: null, latencyMs: 0 },
      totalLatencyMs,
    });
  }

  const initResult =
    initBody.parsed.result && typeof initBody.parsed.result === 'object'
      ? initBody.parsed.result
      : {};
  const serverInfo =
    initResult.serverInfo && typeof initResult.serverInfo === 'object' ? initResult.serverInfo : {};
  const server = {
    name:
      typeof serverInfo.name === 'string' && serverInfo.name.trim()
        ? scrubMcpDetail(serverInfo.name, token)
        : 'unknown',
    version:
      typeof serverInfo.version === 'string' && serverInfo.version.trim()
        ? scrubMcpDetail(serverInfo.version, token)
        : 'unknown',
  };
  const negotiatedProtocol =
    typeof initResult.protocolVersion === 'string' && initResult.protocolVersion.trim()
      ? scrubMcpDetail(initResult.protocolVersion, token)
      : MCP_PROTOCOL_VERSION;
  const sessionId =
    typeof initResponse.headers?.get?.('mcp-session-id') === 'string'
      ? initResponse.headers.get('mcp-session-id').trim() || null
      : null;

  // Step 2: Strictly read-only JSON-RPC tools/list
  const toolsStarted = nowMs();
  let toolsResponse;
  try {
    toolsResponse = await fetchFn(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: baseHeaders(negotiatedProtocol, sessionId),
      body: JSON.stringify({
        jsonrpc: '2.0',
        id: 2,
        method: 'tools/list',
        params: {},
      }),
      signal: globalThis.AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const toolsLatencyMs = Math.max(0, nowMs() - toolsStarted);
    const totalLatencyMs = Math.max(0, nowMs() - startedAll);
    const reason = scrubMcpDetail(
      error instanceof Error ? error.message : 'connection failed',
      token
    );
    return makeFailure({
      httpStatus: null,
      errorKind: 'network_error',
      summary: `MCP tools/list failed after initialize succeeded (${reason || 'connection failed'}).`,
      troubleshooting: [
        'Verify the MCP connection remained stable between initialize and tools/list and that no reverse proxy timed out or dropped POST requests.',
      ],
      server,
      protocolVersion: negotiatedProtocol,
      initStep: { ok: true, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: null, latencyMs: toolsLatencyMs },
      totalLatencyMs,
    });
  }

  const toolsLatencyMs = Math.max(0, nowMs() - toolsStarted);
  const toolsBody = await parseMcpRpcResponse(toolsResponse, 2, token);
  const totalLatencyMs = Math.max(0, nowMs() - startedAll);

  if (!toolsResponse.ok) {
    const diag = buildMcpHttpTroubleshooting({
      status: toolsResponse.status,
      snippet: toolsBody.snippet,
      endpoint,
      originSent,
    });
    const detailSuffix = toolsBody.snippet ? ` (${toolsBody.snippet})` : '';
    return makeFailure({
      httpStatus: toolsResponse.status,
      errorKind: diag.errorKind,
      summary: `MCP tools/list returned HTTP ${toolsResponse.status}${detailSuffix}.`,
      troubleshooting: diag.troubleshooting,
      server,
      protocolVersion: negotiatedProtocol,
      initStep: { ok: true, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: toolsResponse.status, latencyMs: toolsLatencyMs },
      totalLatencyMs,
    });
  }

  if (!toolsBody.parsed || typeof toolsBody.parsed !== 'object' || toolsBody.parsed.error) {
    const rpcMsg = toolsBody.parsed?.error
      ? scrubMcpDetail(toolsBody.parsed.error?.message ?? 'JSON-RPC tools/list error', token)
      : 'missing valid JSON-RPC payload';
    return makeFailure({
      httpStatus: toolsResponse.status,
      errorKind: toolsBody.parsed?.error ? 'jsonrpc_error' : 'invalid_response',
      summary: `MCP tools/list failed: ${rpcMsg}.`,
      troubleshooting: [
        'Confirm your bearer token is authorized for MCP tool discovery at /tokens.',
      ],
      server,
      protocolVersion: negotiatedProtocol,
      initStep: { ok: true, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsStep: { ok: false, httpStatus: toolsResponse.status, latencyMs: toolsLatencyMs },
      totalLatencyMs,
    });
  }

  const rawTools = Array.isArray(toolsBody.parsed.result?.tools)
    ? toolsBody.parsed.result.tools
    : [];
  const tools = classifyDiscoveredTools(rawTools);
  const advisories = [];
  if (tools.total === 0) {
    advisories.push(
      'Zero MCP tools were returned for this bearer token. CI and collector tokens intentionally receive an empty MCP tool list; create an interactive token with read (or triage/run) scope at /tokens if agents need MCP tools.'
    );
  }

  return {
    command: 'mcp test',
    version,
    checkedAt: now().toISOString(),
    endpoint,
    tokenSource,
    originSent,
    ok: true,
    status: 'pass',
    exitCode: 0,
    httpStatus: toolsResponse.status,
    errorKind: null,
    server,
    protocolVersion: negotiatedProtocol,
    tools,
    latencyMs: totalLatencyMs,
    steps: {
      initialize: { ok: true, httpStatus: initResponse.status, latencyMs: initLatencyMs },
      toolsList: { ok: true, httpStatus: toolsResponse.status, latencyMs: toolsLatencyMs },
    },
    summary: `Connected to ${server.name} ${server.version} (MCP ${negotiatedProtocol}): ${tools.total} tool(s) discovered (${tools.readOnly} read-only, ${tools.write} write) in ${totalLatencyMs} ms.`,
    troubleshooting: advisories,
  };
}

export function formatMcpTestReport(report) {
  const lines = [
    `Panoptes MCP probe (v${report.version})`,
    `Endpoint:     ${report.endpoint}`,
    `Token source: ${report.tokenSource} (value never printed)`,
    ...(report.originSent ? [`Origin sent:  ${report.originSent}`] : []),
    `Status:       [${report.ok ? 'PASS' : 'FAIL'}]${report.httpStatus ? ` HTTP ${report.httpStatus}` : ''}`,
  ];

  if (report.server) {
    lines.push(`Server:       ${report.server.name} ${report.server.version}`);
  }
  if (report.protocolVersion) {
    lines.push(`Protocol:     ${report.protocolVersion}`);
  }
  if (report.tools) {
    const extra = report.tools.unspecified > 0 ? `, ${report.tools.unspecified} unspecified` : '';
    lines.push(
      `Tools:        ${report.tools.total} total (${report.tools.readOnly} read-only, ${report.tools.write} write${extra})`
    );
  }
  lines.push(
    `Latency:      ${report.latencyMs} ms (initialize: ${report.steps.initialize.latencyMs} ms, tools/list: ${report.steps.toolsList.latencyMs} ms)`,
    `Summary:      ${report.summary}`
  );

  if (Array.isArray(report.troubleshooting) && report.troubleshooting.length > 0) {
    lines.push('', report.ok ? 'Notes:' : 'Troubleshooting:');
    for (let i = 0; i < report.troubleshooting.length; i += 1) {
      lines.push(`  ${i + 1}. ${report.troubleshooting[i]}`);
    }
  }

  return `${lines.join('\n')}\n`;
}

function buildTopologySpec(topology, port, publicUrl) {
  switch (topology) {
    case 'tailscale':
      return {
        topology: 'tailscale',
        title: 'Private network / Tailscale / WireGuard',
        endpoint: `http://<tailscale-ip>:${port}/mcp`,
        tunnelCommand: null,
        publicVsPrivateNote: `Public browser UI & /tokens stay on ${publicUrl}; private MCP bearer clients connect directly to private client port ${port} over your Tailnet/VPN without SSH.`,
        originGuidance: `If an Origin header is sent to port ${port}, Panoptes rejects unexpected origins with HTTP 403. Omit Origin on CLI/MCP clients or forward locally so Origin matches http://127.0.0.1:${port}.`,
      };
    case 'kubernetes':
      return {
        topology: 'kubernetes',
        title: 'Kubernetes in-cluster Service',
        endpoint: `http://panoptes-api.<namespace>.svc.cluster.local:${port}/mcp`,
        tunnelCommand: null,
        publicVsPrivateNote: `Public browser Ingress (${publicUrl}) handles SSO and /tokens; in-cluster agents call the ClusterIP Service on private client port ${port} (or <fullname>-mcp when enabled in Helm) with no SSH required.`,
        originGuidance: `Omit Origin on in-cluster MCP clients. Sending the public Ingress origin (${publicUrl}) to the private client port (${port}) returns HTTP 403 ("Unexpected request origin").`,
      };
    case 'ssh':
      return {
        topology: 'ssh',
        title: 'SSH local port-forward fallback',
        endpoint: `http://127.0.0.1:${port}/mcp`,
        tunnelCommand: `ssh -N -o ExitOnForwardFailure=yes -o ForwardAgent=no -L 127.0.0.1:${port}:127.0.0.1:${port} <desk-host>`,
        publicVsPrivateNote: `Browser UI & /tokens stay on ${publicUrl}; forward the remote private client port (${port}) to 127.0.0.1:${port} on your workstation.`,
        originGuidance: `Omit Origin on CLI/MCP clients or send http://127.0.0.1:${port}. Never send ${publicUrl} as Origin against the private client listener.`,
      };
    case 'local':
    default:
      return {
        topology: 'local',
        title: 'Local / loopback direct',
        endpoint: `http://127.0.0.1:${port}/mcp`,
        tunnelCommand: null,
        publicVsPrivateNote: `Public browser UI & /tokens use ${publicUrl} (or http://127.0.0.1:${DEFAULT_PORT} locally); dual-listener MCP bearer traffic targets private client port ${port} (default ${DEFAULT_MCP_PORT}).`,
        originGuidance: `Omit Origin on non-browser CLI/MCP clients, or send http://127.0.0.1:${port} on dual-listener ports. Unexpected origins return HTTP 403.`,
      };
  }
}

function formatSecretStoreComments() {
  const lines = [
    '# Store your bearer token in an OS secret store or chmod 600 env file (never hardcode real tokens):',
  ];
  for (const store of MCP_SECRET_STORE_GUIDANCE) {
    lines.push(`#   ${store.label}:`);
    for (const cmd of store.commands) {
      lines.push(`#     ${cmd}`);
    }
  }
  return lines;
}

export function renderMcpConfig({
  port = DEFAULT_MCP_PORT,
  format = 'json',
  topology = 'local',
  publicUrl = DEFAULT_PUBLIC_URL,
} = {}) {
  const validPort = validatePort(port, '--port');
  const normalizedFormat = String(format ?? 'json')
    .trim()
    .toLowerCase();
  if (!SUPPORTED_MCP_FORMATS.includes(normalizedFormat)) {
    throw new CliUsageError(
      `Unsupported --format "${format}". Choose one of: ${SUPPORTED_MCP_FORMATS.join(', ')}.`
    );
  }
  const normalizedTopology = String(topology ?? 'local')
    .trim()
    .toLowerCase();
  if (!SUPPORTED_MCP_TOPOLOGIES.includes(normalizedTopology)) {
    throw new CliUsageError(
      `Unsupported --topology "${topology}". Choose one of: ${SUPPORTED_MCP_TOPOLOGIES.join(', ')}.`
    );
  }
  const validPublicUrl = new URL(validateHealthUrl(publicUrl, '--public-url')).origin;
  const spec = buildTopologySpec(normalizedTopology, validPort, validPublicUrl);
  const endpoint = spec.endpoint;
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
      `# Claude Code MCP configuration for Panoptes (${spec.title})`,
      `# Topology:            ${spec.topology}`,
      `# Public browser URL:  ${validPublicUrl} (manage tokens at ${validPublicUrl}/tokens)`,
      `# Private client port: ${validPort} (MCP endpoint: ${endpoint})`,
      `# Note: ${spec.publicVsPrivateNote}`,
      `# Origin rule: ${spec.originGuidance}`,
      ...(spec.tunnelCommand
        ? ['', '# Start SSH port-forward first:', `#   ${spec.tunnelCommand}`]
        : []),
      '',
      ...formatSecretStoreComments(),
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
      `# Codex CLI MCP configuration for Panoptes (${spec.title})`,
      `# Topology:            ${spec.topology}`,
      `# Public browser URL:  ${validPublicUrl} (manage tokens at ${validPublicUrl}/tokens)`,
      `# Private client port: ${validPort} (MCP endpoint: ${endpoint})`,
      `# Note: ${spec.publicVsPrivateNote}`,
      `# Origin rule: ${spec.originGuidance}`,
      ...(spec.tunnelCommand
        ? ['', '# Start SSH port-forward first:', `#   ${spec.tunnelCommand}`]
        : []),
      '',
      ...formatSecretStoreComments(),
      '',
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
        note: `Create a least-privilege bearer token in Panoptes at ${validPublicUrl}/tokens and replace ${placeholder}. Never hardcode or commit real bearer tokens.`,
        topology: spec.topology,
        topologyTitle: spec.title,
        publicUrl: validPublicUrl,
        privateClientPort: validPort,
        endpoint,
        tunnelCommand: spec.tunnelCommand,
        publicVsPrivateNote: spec.publicVsPrivateNote,
        originGuidance: spec.originGuidance,
        placeholder,
        secretStores: MCP_SECRET_STORE_GUIDANCE,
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
  const defaultPort = resolveMcpDefaultPortFromEnv(env);
  const defaultPublicUrl =
    typeof env.PANOPTES_PUBLIC_URL === 'string' && env.PANOPTES_PUBLIC_URL.trim()
      ? env.PANOPTES_PUBLIC_URL.trim()
      : DEFAULT_PUBLIC_URL;

  const options = {
    help: false,
    port: defaultPort,
    format: 'json',
    topology: 'local',
    publicUrl: defaultPublicUrl,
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes mcp config".`);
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
      case '--topology':
        options.topology = nextValue();
        break;
      case '--public-url':
        options.publicUrl = nextValue();
        break;
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token. Store tokens in an OS secret store or chmod 600 env file instead.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes mcp config". Run "panoptes --help" for usage.`
        );
    }
  }
  return options;
}

function parseMcpTestArgs(argv) {
  const options = {
    help: false,
    json: false,
    url: '',
    port: null,
    tokenFile: '',
    origin: '',
    timeoutMs: 10_000,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    if (!token.startsWith('-')) {
      if (options.url) {
        throw new CliUsageError(
          'Specify at most one MCP URL (positional <url> or --url <url>) in "panoptes mcp test".'
        );
      }
      options.url = token;
      continue;
    }
    const eqIndex = token.indexOf('=');
    const flag = eqIndex >= 0 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex >= 0 ? token.slice(eqIndex + 1) : null;
    const nextValue = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new CliUsageError(`Missing value for ${flag} in "panoptes mcp test".`);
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
      case '--url': {
        const nextUrl = nextValue();
        if (options.url) {
          throw new CliUsageError(
            'Specify at most one MCP URL (positional <url> or --url <url>) in "panoptes mcp test".'
          );
        }
        options.url = nextUrl;
        break;
      }
      case '--port':
        options.port = validatePort(nextValue(), '--port');
        break;
      case '--token-file':
        options.tokenFile = nextValue();
        break;
      case '--origin':
        options.origin = nextValue();
        break;
      case '--timeout-ms': {
        const rawTimeout = nextValue().trim();
        if (!/^[0-9]+$/.test(rawTimeout)) {
          throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
        }
        options.timeoutMs = Number.parseInt(rawTimeout, 10);
        break;
      }
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token because CLI arguments appear in process listings. Use --token-file <path>, PANOPTES_MCP_TOKEN, or PANOPTES_TOKEN instead.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes mcp test". Run "panoptes --help" for usage.`
        );
    }
  }
  return options;
}

const MAX_FIX_PREVIEW_BYTES = 50 * 1024 * 1024;
let remediationEnginePromise = null;

async function loadRemediationEngine() {
  if (remediationEnginePromise !== null) return remediationEnginePromise;
  const enginePath = resolve(REPO_ROOT, 'packages', 'core', 'src', 'remediation-recipes.ts');
  remediationEnginePromise = import(pathToFileURL(enginePath).href).catch((error) => {
    remediationEnginePromise = null;
    throw error;
  });
  return remediationEnginePromise;
}

function readJsonInputFile(filePath, flagLabel) {
  let fd;
  try {
    fd = openSync(filePath, 'r');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : 'EIO';
    throw new CliUsageError(`Unable to open ${flagLabel} "${filePath}" (${code}).`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new CliUsageError(`${flagLabel} "${filePath}" must be a regular file.`);
    }
    if (st.size > MAX_FIX_PREVIEW_BYTES) {
      throw new CliUsageError(
        `${flagLabel} "${filePath}" exceeds the ${MAX_FIX_PREVIEW_BYTES} byte safety limit.`
      );
    }
    const raw = readFileSync(fd, 'utf8');
    try {
      return JSON.parse(raw);
    } catch {
      throw new CliUsageError(`${flagLabel} "${filePath}" does not contain valid JSON.`);
    }
  } finally {
    closeSync(fd);
  }
}

export async function runFixPreview(options = {}, deps = {}) {
  const version = deps.version ?? CLI_VERSION;
  const sarifPath = typeof options.sarif === 'string' ? options.sarif.trim() : '';
  const jsonPath = typeof options.jsonInput === 'string' ? options.jsonInput.trim() : '';

  if (sarifPath && jsonPath) {
    throw new CliUsageError(
      'Specify either --sarif <file> or --json <findings.json> for "panoptes fix-preview", not both.'
    );
  }
  if (!sarifPath && !jsonPath) {
    throw new CliUsageError(
      'Provide --sarif <file> or --json <findings.json> for "panoptes fix-preview".'
    );
  }

  const inputFormat = sarifPath ? 'sarif' : 'json';
  const flagLabel = sarifPath ? '--sarif' : '--json';
  const rawInputPath = sarifPath || jsonPath;
  const sourceFile = resolve(deps.cwd ?? process.cwd(), rawInputPath);
  const parsed = readJsonInputFile(sourceFile, flagLabel);
  const engine = await loadRemediationEngine();

  let findings;
  try {
    findings =
      inputFormat === 'sarif'
        ? engine.extractFindingsFromSarif(parsed)
        : engine.extractFindingsFromJson(parsed);
  } catch (error) {
    const detail = error instanceof Error ? scrubBriefDetail(error.message) : 'invalid input';
    throw new CliUsageError(
      `Invalid ${inputFormat.toUpperCase()} input in "${rawInputPath}": ${detail}`
    );
  }

  const plan = engine.buildBatchRemediationPlan(findings);
  return {
    command: 'fix-preview',
    version,
    advisoryOnly: true,
    inputFormat,
    sourceFile,
    plan,
  };
}

export async function formatFixPreviewReport(report) {
  const engine = await loadRemediationEngine();
  return engine.formatRemediationPlanMarkdown(report.plan, {
    sourceLabel: report.sourceFile,
  });
}

function parseFixPreviewArgs(argv) {
  const options = {
    help: false,
    sarif: '',
    jsonInput: '',
    format: 'markdown',
    formatExplicit: false,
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes fix-preview".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--sarif':
        options.sarif = nextValue();
        break;
      case '--json': {
        if (inlineValue !== null) {
          options.jsonInput = inlineValue;
          break;
        }
        const peek = argv[i + 1];
        if (peek !== undefined && !peek.startsWith('-')) {
          i += 1;
          options.jsonInput = peek;
          break;
        }
        if (options.sarif) {
          if (options.formatExplicit && options.format !== 'json') {
            throw new CliUsageError(
              'Cannot combine --format markdown with shorthand --json output in "panoptes fix-preview".'
            );
          }
          options.format = 'json';
          options.formatExplicit = true;
          break;
        }
        throw new CliUsageError('Missing value for --json in "panoptes fix-preview".');
      }
      case '--format': {
        const rawFmt = nextValue().trim().toLowerCase();
        if (!SUPPORTED_FIX_PREVIEW_FORMATS.includes(rawFmt)) {
          throw new CliUsageError(
            `Unsupported --format "${rawFmt}" for "panoptes fix-preview". Choose one of: ${SUPPORTED_FIX_PREVIEW_FORMATS.join(', ')}.`
          );
        }
        options.format = rawFmt;
        options.formatExplicit = true;
        break;
      }
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes fix-preview". Run "panoptes --help" for usage.`
        );
    }
  }

  return options;
}

const DEFAULT_WAF_MITIGATION_DISCLAIMER =
  'Temporary edge mitigation only. A WAF or edge rule reduces immediate external exposure while engineering implements a root-cause fix; it does not remediate underlying code or configuration defects, does not close this finding, and does not pause remediation SLA clocks. Start in audit/log mode, enforce a bounded expiry, and retire the rule after the underlying fix is verified.';

let wafMitigationEnginePromise = null;
let detectionReplayEnginePromise = null;
let tsxLoaderRegistered = false;

async function ensureTsxLoader() {
  if (tsxLoaderRegistered) return;
  const tsxApi = await import('tsx/esm/api');
  tsxApi.register();
  tsxLoaderRegistered = true;
}

async function loadWafMitigationEngine() {
  if (wafMitigationEnginePromise !== null) return wafMitigationEnginePromise;
  wafMitigationEnginePromise = (async () => {
    try {
      const [wafMod, followupMod] = await Promise.all([
        import('@panoptes/core/waf-mitigations'),
        import('@panoptes/core/remediation-followups'),
      ]);
      return {
        suggestWafMitigations: wafMod.suggestWafMitigations,
        simulateWafRule: wafMod.simulateWafRule,
        consolidateWafSuggestions: wafMod.consolidateWafSuggestions,
        buildRemediationTicketMarkdown: followupMod.buildRemediationTicketMarkdown,
        MITIGATION_CLASSIFICATION: followupMod.MITIGATION_CLASSIFICATION,
        MITIGATION_DISCLAIMER: followupMod.MITIGATION_DISCLAIMER,
      };
    } catch {
      // Standalone Node.js invocation without Vitest/tsx loader falls back to tsx/esm/api.
    }

    await ensureTsxLoader();

    const wafPath = resolve(REPO_ROOT, 'packages', 'core', 'src', 'waf-mitigations.ts');
    const followupPath = resolve(REPO_ROOT, 'packages', 'core', 'src', 'remediation-followups.ts');
    const [wafMod, followupMod] = await Promise.all([
      import(pathToFileURL(wafPath).href),
      import(pathToFileURL(followupPath).href),
    ]);
    return {
      suggestWafMitigations: wafMod.suggestWafMitigations,
      simulateWafRule: wafMod.simulateWafRule,
      consolidateWafSuggestions: wafMod.consolidateWafSuggestions,
      buildRemediationTicketMarkdown: followupMod.buildRemediationTicketMarkdown,
      MITIGATION_CLASSIFICATION: followupMod.MITIGATION_CLASSIFICATION,
      MITIGATION_DISCLAIMER: followupMod.MITIGATION_DISCLAIMER,
    };
  })().catch((error) => {
    wafMitigationEnginePromise = null;
    throw error;
  });
  return wafMitigationEnginePromise;
}

async function loadDetectionReplayEngine() {
  if (detectionReplayEnginePromise !== null) return detectionReplayEnginePromise;
  detectionReplayEnginePromise = (async () => {
    try {
      const mod = await import('../packages/core/src/detection-replay.ts');
      return {
        PURPLE_TEAM_SCENARIO_IDS: mod.PURPLE_TEAM_SCENARIO_IDS,
        PURPLE_TEAM_SCENARIOS: mod.PURPLE_TEAM_SCENARIOS,
        runDetectionReplay: mod.runDetectionReplay,
        formatDetectionReplayMarkdown: mod.formatDetectionReplayMarkdown,
      };
    } catch {
      // Standalone Node.js invocation without Vitest/tsx loader falls back to tsx/esm/api.
    }

    await ensureTsxLoader();
    const replayPath = resolve(REPO_ROOT, 'packages', 'core', 'src', 'detection-replay.ts');
    const mod = await import(pathToFileURL(replayPath).href);
    return {
      PURPLE_TEAM_SCENARIO_IDS: mod.PURPLE_TEAM_SCENARIO_IDS,
      PURPLE_TEAM_SCENARIOS: mod.PURPLE_TEAM_SCENARIOS,
      runDetectionReplay: mod.runDetectionReplay,
      formatDetectionReplayMarkdown: mod.formatDetectionReplayMarkdown,
    };
  })().catch((error) => {
    detectionReplayEnginePromise = null;
    throw error;
  });
  return detectionReplayEnginePromise;
}

function isPlainRecord(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

function unwrapCliText(value) {
  if (typeof value === 'string') return value.trim();
  if (isPlainRecord(value) && typeof value.text === 'string') return value.text.trim();
  return '';
}

function readFirstCliString(record, keys) {
  if (!isPlainRecord(record)) return null;
  for (const key of keys) {
    const text = unwrapCliText(record[key]);
    if (text.length > 0) return text;
  }
  return null;
}

const WAF_LOCATION_KEYS = Object.freeze([
  'path',
  'file',
  'file_path',
  'route',
  'endpoint',
  'url_path',
  'uri',
  'url',
  'method',
  'http_method',
  'parameter',
  'param',
  'query_param',
  'field',
  'header',
  'header_name',
  'hostname',
  'host',
  'domain',
  'content_type',
]);

function normalizeWafSeverity(raw) {
  if (typeof raw === 'number') {
    if (!Number.isFinite(raw) || raw < 0) return null;
    if (raw >= 9.0) return 'critical';
    if (raw >= 7.0) return 'high';
    if (raw >= 4.0) return 'medium';
    if (raw > 0) return 'low';
    return 'info';
  }
  if (typeof raw !== 'string') return null;
  const text = raw.trim().toLowerCase();
  if (!text) return null;
  if (
    text === 'critical' ||
    text === 'high' ||
    text === 'medium' ||
    text === 'low' ||
    text === 'info'
  ) {
    return text;
  }
  if (/^\d+(?:\.\d+)?$/.test(text)) {
    const score = Number(text);
    if (Number.isFinite(score)) {
      if (score >= 9.0) return 'critical';
      if (score >= 7.0) return 'high';
      if (score >= 4.0) return 'medium';
      if (score > 0) return 'low';
      return 'info';
    }
  }
  if (text === 'error') return 'high';
  if (text === 'warning') return 'medium';
  if (text === 'note') return 'low';
  if (text === 'none') return 'info';
  return null;
}

function extractWafFindingsFromSarif(parsed, remediationEngine) {
  const sarifItems = remediationEngine.extractFindingsFromSarif(parsed);
  return sarifItems.map((item) => {
    const props = isPlainRecord(item.properties) ? item.properties : {};
    const location = {};
    if (typeof item.path === 'string' && item.path.trim()) {
      location.path = item.path.trim();
    }
    if (typeof item.start_line === 'number' && Number.isInteger(item.start_line)) {
      location.line = item.start_line;
    }
    for (const key of WAF_LOCATION_KEYS) {
      const val = unwrapCliText(props[key]);
      if (val && !Object.hasOwn(location, key)) {
        location[key] = val;
      }
    }
    const evidence = {
      ...props,
      ...(item.package ? { package: item.package } : {}),
      ...(item.cve ? { cve: item.cve } : {}),
      ...(item.engine ? { engine: item.engine } : {}),
    };
    const title = item.title || item.message || item.rule_id;
    const rawSeverity =
      typeof props.severity === 'string' && props.severity.trim()
        ? props.severity
        : typeof props['security-severity'] === 'number'
          ? props['security-severity']
          : item.severity;
    const severity = normalizeWafSeverity(rawSeverity);
    return {
      finding: {
        id: readFirstCliString(props, ['id']),
        rule_id: item.rule_id,
        source: item.engine ?? readFirstCliString(props, ['source']),
        title,
        description: item.message ?? item.description ?? null,
        remediation: item.remediation ?? null,
        location,
        evidence,
        asset_key: item.asset_key ?? null,
        asset_kind: readFirstCliString(props, ['asset_kind', 'assetKind']),
        severity,
      },
      summary: {
        id: readFirstCliString(props, ['id']),
        rule_id: item.rule_id,
        title,
        severity: severity ?? 'medium',
        source: item.engine ?? readFirstCliString(props, ['source']),
        path: item.path ?? null,
      },
    };
  });
}

function extractWafFindingsFromJson(parsed) {
  let rawList = null;
  if (Array.isArray(parsed)) {
    rawList = parsed;
  } else if (isPlainRecord(parsed)) {
    if (Array.isArray(parsed.findings)) rawList = parsed.findings;
    else if (Array.isArray(parsed.results)) rawList = parsed.results;
    else if (Array.isArray(parsed.items)) rawList = parsed.items;
  }
  if (rawList === null) {
    throw new Error(
      'Input JSON must be an array of findings or an object containing a "findings", "results", or "items" array.'
    );
  }

  const out = [];
  for (const item of rawList) {
    if (!isPlainRecord(item)) continue;
    const ruleId = readFirstCliString(item, ['rule_id', 'ruleId', 'check_id', 'cve', 'id']);
    if (!ruleId) continue;

    const rawLocation = isPlainRecord(item.location) ? { ...item.location } : {};
    const rawEvidence = isPlainRecord(item.evidence)
      ? { ...item.evidence }
      : isPlainRecord(item.properties)
        ? { ...item.properties }
        : {};

    for (const key of WAF_LOCATION_KEYS) {
      if (!Object.hasOwn(rawLocation, key)) {
        const val = unwrapCliText(item[key]);
        if (val) rawLocation[key] = val;
      }
    }
    const rawLine = item.start_line ?? item.startLine ?? item.line;
    if (
      !Object.hasOwn(rawLocation, 'line') &&
      typeof rawLine === 'number' &&
      Number.isInteger(rawLine) &&
      rawLine > 0
    ) {
      rawLocation.line = rawLine;
    }

    const pkg = readFirstCliString(item, ['package', 'pkgName', 'packageName']);
    if (pkg && !Object.hasOwn(rawEvidence, 'package')) rawEvidence.package = pkg;
    const cve = readFirstCliString(item, ['cve']);
    if (cve && !Object.hasOwn(rawEvidence, 'cve')) rawEvidence.cve = cve;

    const id = readFirstCliString(item, ['id']);
    const source = readFirstCliString(item, ['source', 'engine']);
    const title =
      readFirstCliString(item, ['title', 'rule_name', 'ruleName', 'summary']) ??
      readFirstCliString(item, ['message', 'description']) ??
      ruleId;
    const description = readFirstCliString(item, ['description', 'message', 'detail']);
    const remediation = readFirstCliString(item, ['remediation', 'resolution']);
    const rawSeverity =
      typeof item.severity === 'number'
        ? item.severity
        : readFirstCliString(item, ['severity', 'security-severity', 'level']);
    const severity = normalizeWafSeverity(rawSeverity);
    const assetKey = readFirstCliString(item, ['asset_key', 'assetKey']);
    const assetKind = readFirstCliString(item, ['asset_kind', 'assetKind']);
    const path =
      readFirstCliString(rawLocation, ['path', 'file', 'file_path', 'route', 'endpoint']) ??
      readFirstCliString(item, ['path', 'file', 'filePath', 'target']);

    out.push({
      finding: {
        id,
        rule_id: ruleId,
        source,
        title,
        description,
        remediation,
        location: rawLocation,
        evidence: rawEvidence,
        asset_key: assetKey,
        asset_kind: assetKind,
        severity,
      },
      summary: {
        id,
        rule_id: ruleId,
        title,
        severity: severity ?? 'medium',
        source,
        path,
      },
    });
  }
  return out;
}

function toAsciiSingleLine(raw, maxLen = 400) {
  let out = '';
  const text = String(raw ?? '');
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if (code >= 0x20 && code <= 0x7e) {
      out += text[i];
    } else if (code === 0x09 || code === 0x0a || code === 0x0d) {
      out += ' ';
    }
  }
  const normalized = out.replace(/\s+/g, ' ').trim();
  return normalized.length <= maxLen ? normalized : `${normalized.slice(0, maxLen - 3)}...`;
}

function toAsciiMultiline(raw) {
  let out = '';
  const text = String(raw ?? '');
  for (let i = 0; i < text.length; i += 1) {
    const code = text.charCodeAt(i);
    if ((code >= 0x20 && code <= 0x7e) || code === 0x0a) {
      out += text[i];
    } else if (code === 0x09) {
      out += '  ';
    }
  }
  return out.trimEnd();
}

function escapeWafMarkdownSpan(raw, maxLen = 240) {
  return toAsciiSingleLine(raw, maxLen).replaceAll('`', "'").replaceAll('|', '\\|');
}

function codeFenceLangForWafProvider(provider) {
  switch (provider) {
    case 'aws_waf':
      return 'json';
    case 'nginx':
      return 'nginx';
    case 'modsecurity':
      return 'apache';
    case 'fastly':
      return 'vcl';
    case 'envoy':
      return 'yaml';
    default:
      return 'text';
  }
}

export async function runWafSuggest(options = {}, deps = {}) {
  const version = deps.version ?? CLI_VERSION;
  const sarifPath = typeof options.sarif === 'string' ? options.sarif.trim() : '';
  const jsonPath = typeof options.jsonInput === 'string' ? options.jsonInput.trim() : '';
  const includeTicket = Boolean(options.ticket);
  const rawTracker =
    typeof options.tracker === 'string' && options.tracker.trim()
      ? options.tracker.trim().toLowerCase()
      : 'generic';
  const rawProvider =
    typeof options.provider === 'string' && options.provider.trim()
      ? options.provider.trim().toLowerCase()
      : 'all';

  if (!SUPPORTED_WAF_SUGGEST_PROVIDERS.includes(rawProvider)) {
    throw new CliUsageError(
      `Unsupported --provider "${rawProvider}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_SUGGEST_PROVIDERS.join(', ')}.`
    );
  }
  if (!SUPPORTED_WAF_TICKET_TRACKERS.includes(rawTracker)) {
    throw new CliUsageError(
      `Unsupported --tracker "${rawTracker}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_TICKET_TRACKERS.join(', ')}.`
    );
  }
  if (sarifPath && jsonPath) {
    throw new CliUsageError(
      'Specify either --sarif <file> or --json <findings.json> for "panoptes waf-suggest", not both.'
    );
  }
  if (!sarifPath && !jsonPath) {
    throw new CliUsageError(
      'Provide --sarif <file> or --json <findings.json> for "panoptes waf-suggest".'
    );
  }

  const inputFormat = sarifPath ? 'sarif' : 'json';
  const flagLabel = sarifPath ? '--sarif' : '--json';
  const rawInputPath = sarifPath || jsonPath;
  const sourceFile = resolve(deps.cwd ?? process.cwd(), rawInputPath);
  const parsed = readJsonInputFile(sourceFile, flagLabel);

  const [wafEngine, remediationEngine] = await Promise.all([
    loadWafMitigationEngine(),
    inputFormat === 'sarif' ? loadRemediationEngine() : Promise.resolve(null),
  ]);

  let extracted;
  try {
    extracted =
      inputFormat === 'sarif'
        ? extractWafFindingsFromSarif(parsed, remediationEngine)
        : extractWafFindingsFromJson(parsed);
  } catch (error) {
    const detail = error instanceof Error ? scrubBriefDetail(error.message) : 'invalid input';
    throw new CliUsageError(
      `Invalid ${inputFormat.toUpperCase()} input in "${rawInputPath}": ${detail}`
    );
  }

  const items = [];
  const notApplicableReasons = [];
  let wafApplicableCount = 0;
  let totalRules = 0;

  for (const entry of extracted) {
    const rawSuggestion = wafEngine.suggestWafMitigations(entry.finding);
    const filteredRules =
      rawProvider === 'all'
        ? rawSuggestion.rules
        : rawSuggestion.rules.filter((rule) => rule.provider === rawProvider);
    const suggestion = {
      ...rawSuggestion,
      rules: filteredRules,
    };

    if (suggestion.waf_applicable) {
      wafApplicableCount += 1;
      totalRules += filteredRules.length;
    } else {
      notApplicableReasons.push({
        rule_id: toAsciiSingleLine(entry.summary.rule_id, 200),
        title: toAsciiSingleLine(entry.summary.title, 300),
        severity: suggestion.severity,
        reason: toAsciiSingleLine(suggestion.applicability_reason, 500),
      });
    }

    const primaryRule = suggestion.waf_applicable ? (filteredRules[0] ?? null) : null;
    const ticketMarkdown = includeTicket
      ? wafEngine.buildRemediationTicketMarkdown({
          finding_id: entry.summary.id,
          rule_id: entry.summary.rule_id,
          severity: suggestion.severity,
          asset_key: entry.finding.asset_key,
          source_file: suggestion.extracted_context.source_file ?? entry.summary.path,
          title: suggestion.recommended_followup.title,
          remediation_kind: suggestion.recommended_followup.remediation_kind,
          priority: suggestion.recommended_followup.priority,
          recommended_due_days: suggestion.recommended_followup.recommended_due_days,
          root_cause_summary: suggestion.recommended_followup.root_cause_summary,
          fix_plan: suggestion.recommended_followup.fix_plan,
          verification_criteria: suggestion.recommended_followup.verification_criteria,
          mitigation: primaryRule
            ? {
                provider: primaryRule.provider,
                rule_name: primaryRule.rule_name,
                rule_mode: 'audit_only',
                target_scope: primaryRule.target_scope,
                ttl_days: primaryRule.recommended_ttl_days,
              }
            : null,
          target_tracker: rawTracker,
        })
      : undefined;

    items.push({
      finding: {
        id: entry.summary.id,
        rule_id: toAsciiSingleLine(entry.summary.rule_id, 200),
        title: toAsciiSingleLine(entry.summary.title, 300),
        severity: suggestion.severity,
        source: entry.summary.source ? toAsciiSingleLine(entry.summary.source, 120) : null,
        path: entry.summary.path ? toAsciiSingleLine(entry.summary.path, 300) : null,
      },
      suggestion,
      ...(ticketMarkdown !== undefined ? { ticket_markdown: ticketMarkdown } : {}),
    });
  }

  return {
    command: 'waf-suggest',
    version,
    classification: wafEngine.MITIGATION_CLASSIFICATION ?? 'temporary_mitigation',
    is_remediation: false,
    remediation_required: true,
    advisoryOnly: true,
    mitigation_disclaimer: wafEngine.MITIGATION_DISCLAIMER ?? DEFAULT_WAF_MITIGATION_DISCLAIMER,
    inputFormat,
    sourceFile,
    provider: rawProvider,
    includeTicket,
    tracker: rawTracker,
    summary: {
      total_findings: items.length,
      waf_applicable_count: wafApplicableCount,
      not_applicable_count: notApplicableReasons.length,
      total_rules: totalRules,
      followup_count: items.length,
    },
    not_applicable_reasons: notApplicableReasons,
    items,
  };
}

export function formatWafSuggestReport(report) {
  const lines = [
    '# Panoptes Temporary WAF Mitigation Suggestions',
    '',
    `> **Temporary Mitigation Only (Not a Remediation):** ${toAsciiSingleLine(report.mitigation_disclaimer, 800)}`,
    '',
    `- **Source:** \`${escapeWafMarkdownSpan(report.sourceFile)}\``,
    `- **Provider filter:** \`${escapeWafMarkdownSpan(report.provider)}\``,
    `- **Total findings:** ${report.summary.total_findings}`,
    `- **WAF-applicable findings:** ${report.summary.waf_applicable_count} (${report.summary.total_rules} temporary provider rule(s) generated)`,
    `- **Not Applicable (non-HTTP / unsuitable for WAF):** ${report.summary.not_applicable_count}`,
    `- **Mandatory Root-Cause Remediation Follow-Ups:** ${report.summary.followup_count} (100% of findings)`,
    '',
    '## Not Applicable Findings',
    '',
  ];

  if (report.not_applicable_reasons.length === 0) {
    lines.push('0 findings were classified as Not Applicable for HTTP WAF mitigation.');
  } else {
    lines.push(
      `${report.not_applicable_reasons.length} finding(s) cannot be safely mitigated with an HTTP WAF rule (zero fabricated rules emitted):`,
      ''
    );
    for (const item of report.not_applicable_reasons) {
      lines.push(
        `- \`${escapeWafMarkdownSpan(item.rule_id)}\` (\`${item.severity.toUpperCase()}\`) - ${toAsciiSingleLine(item.title, 200)}: ${toAsciiSingleLine(item.reason, 400)}`
      );
    }
  }

  if (report.items.length === 0) {
    lines.push(
      '',
      'No findings were present in the input. Zero temporary WAF rules or follow-ups were generated.'
    );
    return `${lines.join('\n')}\n`;
  }

  lines.push('', '## Finding Mitigations and Mandatory Root-Cause Remediation Follow-Ups');

  for (let i = 0; i < report.items.length; i += 1) {
    const entry = report.items[i];
    const { finding, suggestion } = entry;
    const statusLabel = suggestion.waf_applicable
      ? '[WAF APPLICABLE - TEMPORARY MITIGATION ONLY]'
      : '[NOT APPLICABLE FOR HTTP WAF]';

    lines.push(
      '',
      `### ${i + 1}. ${toAsciiSingleLine(finding.title, 240)}`,
      '',
      `- **Status:** \`${statusLabel}\``,
      `- **Rule ID:** \`${escapeWafMarkdownSpan(finding.rule_id)}\``,
      `- **Severity:** \`${suggestion.severity.toUpperCase()}\``,
      `- **Attack Class:** \`${suggestion.attack_class ?? 'not_applicable'}\``,
      `- **Bounded TTL:** ${suggestion.recommended_ttl_days} day(s) recommended (hard max ${suggestion.max_ttl_days} day(s))`,
      `- **Applicability:** ${toAsciiSingleLine(suggestion.applicability_reason, 400)}`
    );

    const ctx = suggestion.extracted_context;
    const ctxBits = [];
    if (ctx.hostname) ctxBits.push(`host=${ctx.hostname}`);
    if (ctx.http_method) ctxBits.push(`method=${ctx.http_method}`);
    if (ctx.route_path) ctxBits.push(`route=${ctx.route_path}`);
    if (ctx.parameter_name) ctxBits.push(`param=${ctx.parameter_name}`);
    if (ctx.header_name) ctxBits.push(`header=${ctx.header_name}`);
    if (ctx.cve_id) ctxBits.push(`cve=${ctx.cve_id}`);
    if (ctx.package_name) ctxBits.push(`package=${ctx.package_name}`);
    if (ctx.source_file) ctxBits.push(`source=${ctx.source_file}`);
    if (ctxBits.length > 0) {
      lines.push(`- **Extracted Context:** \`${escapeWafMarkdownSpan(ctxBits.join(', '), 320)}\``);
    }

    if (suggestion.waf_applicable && suggestion.rules.length > 0) {
      for (const rule of suggestion.rules) {
        const lang = codeFenceLangForWafProvider(rule.provider);
        lines.push(
          '',
          `#### ${toAsciiSingleLine(rule.provider_label, 120)} (\`${escapeWafMarkdownSpan(rule.provider)}\`)`,
          '',
          `- **Rule Name:** \`${escapeWafMarkdownSpan(rule.rule_name)}\``,
          `- **Mitigation Kind:** \`${escapeWafMarkdownSpan(rule.mitigation_kind)}\``,
          `- **Target Scope:** \`${escapeWafMarkdownSpan(rule.target_scope)}\``,
          `- **False-Positive Risk:** \`${rule.false_positive_risk.toUpperCase()}\``,
          `- **Bounded TTL:** ${rule.recommended_ttl_days} day(s)`,
          '',
          `**Audit-First Rule (\`${escapeWafMarkdownSpan(rule.audit_action)}\`):**`,
          '',
          `\`\`\`${lang}`,
          toAsciiMultiline(rule.audit_expression),
          '```',
          '',
          `**Enforce Rule (\`${escapeWafMarkdownSpan(rule.enforce_action)}\`):**`,
          '',
          `\`\`\`${lang}`,
          toAsciiMultiline(rule.enforce_expression),
          '```',
          '',
          '**False-Positive Notes:**',
          ...rule.false_positive_notes.map((n) => `- ${toAsciiSingleLine(n, 400)}`),
          '',
          '**Coverage Gaps:**',
          ...rule.coverage_gaps.map((g) => `- ${toAsciiSingleLine(g, 400)}`),
          '',
          '**Rollout Steps:**',
          ...rule.rollout_steps.map((s, idx) => `${idx + 1}. ${toAsciiSingleLine(s, 400)}`),
          '',
          `**Rollback Guidance:** ${toAsciiSingleLine(rule.rollback_guidance, 400)}`
        );
      }
    }

    const fu = suggestion.recommended_followup;
    lines.push(
      '',
      '#### Mandatory Root-Cause Remediation Follow-Up',
      '',
      `- **Title:** ${toAsciiSingleLine(fu.title, 300)}`,
      `- **Remediation Kind:** \`${escapeWafMarkdownSpan(fu.remediation_kind)}\``,
      `- **Priority:** \`${escapeWafMarkdownSpan(fu.priority)}\``,
      `- **Recommended Due Window:** ${fu.recommended_due_days} day(s)`,
      `- **WAF Cleanup Required After Fix:** ${fu.waf_cleanup_required ? 'yes' : 'no'}`,
      `- **Root Cause:** ${toAsciiSingleLine(fu.root_cause_summary, 600)}`,
      `- **Fix Plan:** ${toAsciiSingleLine(fu.fix_plan, 1000)}`,
      `- **Verification Criteria:** ${toAsciiSingleLine(fu.verification_criteria, 600)}`
    );

    if (typeof entry.ticket_markdown === 'string' && entry.ticket_markdown.length > 0) {
      lines.push(
        '',
        '#### Copyable Root-Cause Remediation Ticket Markdown',
        '',
        '```markdown',
        toAsciiMultiline(entry.ticket_markdown),
        '```'
      );
    }
  }

  return `${lines.join('\n')}\n`;
}

function parseWafSuggestArgs(argv) {
  const options = {
    help: false,
    sarif: '',
    jsonInput: '',
    format: 'markdown',
    formatExplicit: false,
    provider: 'all',
    ticket: false,
    tracker: 'generic',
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes waf-suggest".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--sarif':
        options.sarif = nextValue();
        break;
      case '--json': {
        if (inlineValue !== null) {
          options.jsonInput = inlineValue;
          break;
        }
        const peek = argv[i + 1];
        if (peek !== undefined && !peek.startsWith('-')) {
          i += 1;
          options.jsonInput = peek;
          break;
        }
        if (options.sarif) {
          if (options.formatExplicit && options.format !== 'json') {
            throw new CliUsageError(
              'Cannot combine --format markdown with shorthand --json output in "panoptes waf-suggest".'
            );
          }
          options.format = 'json';
          options.formatExplicit = true;
          break;
        }
        throw new CliUsageError('Missing value for --json in "panoptes waf-suggest".');
      }
      case '--format': {
        const rawFmt = nextValue().trim().toLowerCase();
        if (!SUPPORTED_WAF_SUGGEST_FORMATS.includes(rawFmt)) {
          throw new CliUsageError(
            `Unsupported --format "${rawFmt}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_SUGGEST_FORMATS.join(', ')}.`
          );
        }
        options.format = rawFmt;
        options.formatExplicit = true;
        break;
      }
      case '--provider': {
        const rawProvider = nextValue().trim().toLowerCase();
        if (!SUPPORTED_WAF_SUGGEST_PROVIDERS.includes(rawProvider)) {
          throw new CliUsageError(
            `Unsupported --provider "${rawProvider}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_SUGGEST_PROVIDERS.join(', ')}.`
          );
        }
        options.provider = rawProvider;
        break;
      }
      case '--ticket': {
        options.ticket = true;
        if (inlineValue !== null && inlineValue.trim().length > 0) {
          const rawTracker = inlineValue.trim().toLowerCase();
          if (!SUPPORTED_WAF_TICKET_TRACKERS.includes(rawTracker)) {
            throw new CliUsageError(
              `Unsupported --ticket tracker "${rawTracker}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_TICKET_TRACKERS.join(', ')}.`
            );
          }
          options.tracker = rawTracker;
        }
        break;
      }
      case '--tracker': {
        const rawTracker = nextValue().trim().toLowerCase();
        if (!SUPPORTED_WAF_TICKET_TRACKERS.includes(rawTracker)) {
          throw new CliUsageError(
            `Unsupported --tracker "${rawTracker}" for "panoptes waf-suggest". Choose one of: ${SUPPORTED_WAF_TICKET_TRACKERS.join(', ')}.`
          );
        }
        options.tracker = rawTracker;
        break;
      }
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token. "panoptes waf-suggest" runs strictly offline with zero network calls and never uses authentication tokens.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes waf-suggest". Run "panoptes --help" for usage.`
        );
    }
  }

  return options;
}

function isSarifDocument(parsed) {
  return isPlainRecord(parsed) && Array.isArray(parsed.runs);
}

export async function runWafSimulate(options = {}, deps = {}) {
  const version = deps.version ?? CLI_VERSION;
  const inputPath = typeof options.input === 'string' ? options.input.trim() : '';
  const sarifPath = typeof options.sarif === 'string' ? options.sarif.trim() : '';
  const jsonPath = typeof options.jsonInput === 'string' ? options.jsonInput.trim() : '';
  const rawProvider =
    typeof options.provider === 'string' && options.provider.trim()
      ? options.provider.trim().toLowerCase()
      : 'cloudflare';

  if (!SUPPORTED_WAF_SIMULATE_PROVIDERS.includes(rawProvider)) {
    throw new CliUsageError(
      `Unsupported --provider "${rawProvider}" for "panoptes waf-simulate". Choose one of: ${SUPPORTED_WAF_SIMULATE_PROVIDERS.join(', ')}.`
    );
  }

  const providedCount = [inputPath, sarifPath, jsonPath].filter(Boolean).length;
  if (providedCount === 0) {
    throw new CliUsageError(
      'Provide --input <file> (or --sarif <file> / --json <findings.json>) for "panoptes waf-simulate".'
    );
  }
  if (providedCount > 1) {
    throw new CliUsageError(
      'Specify only one of --input <file>, --sarif <file>, or --json <findings.json> for "panoptes waf-simulate".'
    );
  }

  const flagLabel = inputPath ? '--input' : sarifPath ? '--sarif' : '--json';
  const rawInputPath = inputPath || sarifPath || jsonPath;
  const sourceFile = resolve(deps.cwd ?? process.cwd(), rawInputPath);
  const parsed = readJsonInputFile(sourceFile, flagLabel);
  const inputFormat = sarifPath
    ? 'sarif'
    : jsonPath
      ? 'json'
      : isSarifDocument(parsed)
        ? 'sarif'
        : 'json';

  const [wafEngine, remediationEngine] = await Promise.all([
    loadWafMitigationEngine(),
    inputFormat === 'sarif' ? loadRemediationEngine() : Promise.resolve(null),
  ]);

  let extracted;
  try {
    extracted =
      inputFormat === 'sarif'
        ? extractWafFindingsFromSarif(parsed, remediationEngine)
        : extractWafFindingsFromJson(parsed);
  } catch (error) {
    const detail = error instanceof Error ? scrubBriefDetail(error.message) : 'invalid input';
    throw new CliUsageError(
      `Invalid ${inputFormat.toUpperCase()} input in "${rawInputPath}": ${detail}`
    );
  }

  const consolidation = wafEngine.consolidateWafSuggestions(
    extracted.map((entry) => entry.finding)
  );
  const items = [];
  let applicableCount = 0;
  let coverageSum = 0;
  let totalBenignFp = 0;
  let totalBenignSamples = 0;
  let totalBypassRisks = 0;

  for (const entry of extracted) {
    const suggestion = wafEngine.suggestWafMitigations(entry.finding);
    const simulation = wafEngine.simulateWafRule(suggestion, rawProvider);
    if (suggestion.waf_applicable) {
      applicableCount += 1;
      coverageSum += simulation.attack_coverage_pct;
      totalBenignFp += simulation.benign_false_positives;
      totalBenignSamples += simulation.benign_total;
      totalBypassRisks += simulation.bypass_risks.length;
    }
    items.push({
      finding: {
        id: entry.summary.id,
        rule_id: toAsciiSingleLine(entry.summary.rule_id, 200),
        title: toAsciiSingleLine(entry.summary.title, 300),
        severity: suggestion.severity,
        source: entry.summary.source ? toAsciiSingleLine(entry.summary.source, 120) : null,
        path: entry.summary.path ? toAsciiSingleLine(entry.summary.path, 300) : null,
      },
      suggestion,
      simulation,
    });
  }

  const avgCoveragePct = applicableCount > 0 ? Math.round(coverageSum / applicableCount) : 0;

  return {
    command: 'waf-simulate',
    version,
    classification: wafEngine.MITIGATION_CLASSIFICATION ?? 'temporary_mitigation',
    is_remediation: false,
    remediation_required: true,
    advisoryOnly: true,
    mitigation_disclaimer: wafEngine.MITIGATION_DISCLAIMER ?? DEFAULT_WAF_MITIGATION_DISCLAIMER,
    inputFormat,
    sourceFile,
    provider: rawProvider,
    summary: {
      total_findings: items.length,
      waf_applicable_count: applicableCount,
      not_applicable_count: items.length - applicableCount,
      consolidated_groups_count: consolidation.consolidated_groups_count,
      rules_saved_count: consolidation.rules_saved_count,
      estimated_wcu_before: consolidation.estimated_wcu_before,
      estimated_wcu_after: consolidation.estimated_wcu_after,
      estimated_wcu_saved: consolidation.estimated_wcu_saved,
      average_attack_coverage_pct: avgCoveragePct,
      total_benign_false_positives: totalBenignFp,
      total_benign_samples: totalBenignSamples,
      total_bypass_risks: totalBypassRisks,
    },
    consolidation,
    items,
  };
}

export function formatWafSimulateReport(report) {
  const lines = [
    '# Panoptes Offline WAF Rule Dry-Run Simulation & Consolidation Report',
    '',
    `> **Temporary Mitigation Only (Not a Remediation):** ${toAsciiSingleLine(report.mitigation_disclaimer, 800)}`,
    '',
    `- **Source:** \`${escapeWafMarkdownSpan(report.sourceFile)}\` (\`${report.inputFormat}\`)`,
    `- **Provider:** \`${escapeWafMarkdownSpan(report.provider)}\``,
    `- **Total Findings:** ${report.summary.total_findings} (${report.summary.waf_applicable_count} WAF-applicable, ${report.summary.not_applicable_count} Not Applicable)`,
    `- **Consolidated Rule Groups:** ${report.summary.consolidated_groups_count} (saves ${report.summary.rules_saved_count} duplicate rule(s); AWS WCU ${report.summary.estimated_wcu_before} -> ${report.summary.estimated_wcu_after}, saved ${report.summary.estimated_wcu_saved})`,
    `- **Average Inert Attack Coverage:** ${report.summary.average_attack_coverage_pct}%`,
    `- **Benign Corpus False Positives:** ${report.summary.total_benign_false_positives}/${report.summary.total_benign_samples}`,
    `- **Residual Bypass Risks Identified:** ${report.summary.total_bypass_risks}`,
    '',
    '## Per-Finding Dry-Run Simulation Results',
  ];

  if (report.items.length === 0) {
    lines.push('', 'No findings were present in the input. Zero simulations were executed.');
  } else {
    for (let i = 0; i < report.items.length; i += 1) {
      const entry = report.items[i];
      const { finding, suggestion, simulation } = entry;
      lines.push(
        '',
        `### ${i + 1}. ${toAsciiSingleLine(finding.title, 240)}`,
        '',
        `- **Rule ID:** \`${escapeWafMarkdownSpan(finding.rule_id)}\` | **Severity:** \`${suggestion.severity.toUpperCase()}\` | **WAF Applicable:** ${simulation.waf_applicable ? 'yes' : 'no'}`
      );
      if (!simulation.waf_applicable) {
        lines.push(`- **Summary:** ${toAsciiSingleLine(simulation.summary, 500)}`);
      } else {
        lines.push(
          `- **Attack Class:** \`${escapeWafMarkdownSpan(simulation.attack_class ?? 'unknown')}\` | **Rule Name:** \`${escapeWafMarkdownSpan(simulation.rule_name ?? 'n/a')}\``,
          `- **Inert Attack Coverage:** ${simulation.attack_detected_count}/${simulation.attack_total} (${simulation.attack_coverage_pct}%)`,
          `- **Benign False Positives:** ${simulation.benign_false_positives}/${simulation.benign_total} (${simulation.benign_false_positive_rate_pct}%)`
        );
        if (simulation.provider_budget) {
          lines.push(
            `- **Provider Budget:** ${simulation.provider_budget.estimated_usage}/${simulation.provider_budget.max_limit} ${escapeWafMarkdownSpan(simulation.provider_budget.budget_unit)} (${simulation.provider_budget.usage_pct}% - \`${simulation.provider_budget.status}\`)`
          );
        }
        if (simulation.bypass_risks.length > 0) {
          lines.push('', '**Residual Bypass Risks:**');
          for (const risk of simulation.bypass_risks) {
            lines.push(
              `- \`${escapeWafMarkdownSpan(risk.severity.toUpperCase())}\` \`${escapeWafMarkdownSpan(risk.technique)}\`: ${toAsciiSingleLine(risk.summary, 400)} (Hardening: ${toAsciiSingleLine(risk.hardening_recommendation, 300)})`
            );
          }
        }
      }
      lines.push(
        `- **Mandatory Root-Cause Follow-Up:** ${toAsciiSingleLine(suggestion.recommended_followup.title, 300)} (\`${suggestion.recommended_followup.priority}\`, due in ${suggestion.recommended_followup.recommended_due_days}d)`
      );
    }
  }

  const sprint = report.consolidation.remediation_sprint_plan;
  lines.push(
    '',
    '## Consolidated Paired Root-Cause Remediation Sprint Plan',
    '',
    `- **Headline:** ${toAsciiSingleLine(sprint.headline, 400)}`,
    `- **WAF Retirement Policy:** ${toAsciiSingleLine(sprint.waf_retirement_note, 500)}`
  );
  for (let i = 0; i < sprint.items.length; i += 1) {
    const item = sprint.items[i];
    lines.push(
      `${i + 1}. \`[${item.priority}]\` **${toAsciiSingleLine(item.title, 260)}** (${item.covered_finding_ids.length} finding(s), due ${item.recommended_due_days}d, WAF cleanup: ${item.waf_cleanup_required ? 'yes' : 'no'})`
    );
  }

  return `${lines.join('\n')}\n`;
}

function parseWafSimulateArgs(argv) {
  const options = {
    help: false,
    input: '',
    sarif: '',
    jsonInput: '',
    provider: 'cloudflare',
    format: 'markdown',
    formatExplicit: false,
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes waf-simulate".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--input':
      case '-i':
        options.input = nextValue();
        break;
      case '--sarif':
        options.sarif = nextValue();
        break;
      case '--json': {
        if (inlineValue !== null) {
          options.jsonInput = inlineValue;
          break;
        }
        const peek = argv[i + 1];
        if (peek !== undefined && !peek.startsWith('-')) {
          i += 1;
          options.jsonInput = peek;
          break;
        }
        if (options.input || options.sarif) {
          if (options.formatExplicit && options.format !== 'json') {
            throw new CliUsageError(
              'Cannot combine --format markdown with shorthand --json output in "panoptes waf-simulate".'
            );
          }
          options.format = 'json';
          options.formatExplicit = true;
          break;
        }
        throw new CliUsageError('Missing value for --json in "panoptes waf-simulate".');
      }
      case '--provider': {
        const rawProvider = nextValue().trim().toLowerCase();
        if (!SUPPORTED_WAF_SIMULATE_PROVIDERS.includes(rawProvider)) {
          throw new CliUsageError(
            `Unsupported --provider "${rawProvider}" for "panoptes waf-simulate". Choose one of: ${SUPPORTED_WAF_SIMULATE_PROVIDERS.join(', ')}.`
          );
        }
        options.provider = rawProvider;
        break;
      }
      case '--format': {
        const rawFmt = nextValue().trim().toLowerCase();
        if (!SUPPORTED_WAF_SIMULATE_FORMATS.includes(rawFmt)) {
          throw new CliUsageError(
            `Unsupported --format "${rawFmt}" for "panoptes waf-simulate". Choose one of: ${SUPPORTED_WAF_SIMULATE_FORMATS.join(', ')}.`
          );
        }
        options.format = rawFmt;
        options.formatExplicit = true;
        break;
      }
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token. "panoptes waf-simulate" runs strictly offline with zero network calls and never uses authentication tokens.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes waf-simulate". Run "panoptes --help" for usage.`
        );
    }
  }

  return options;
}

export async function runReplay(options = {}, deps = {}) {
  const version = deps.version ?? CLI_VERSION;
  const engine = await loadDetectionReplayEngine();
  const scenarioIds = Array.isArray(options.scenarioIds)
    ? options.scenarioIds.map((s) => String(s).trim()).filter(Boolean)
    : typeof options.scenario === 'string' && options.scenario.trim()
      ? options.scenario
          .split(',')
          .map((s) => s.trim())
          .filter(Boolean)
      : [];

  for (const id of scenarioIds) {
    if (!engine.PURPLE_TEAM_SCENARIO_IDS.includes(id)) {
      throw new CliUsageError(
        `Unknown --scenario "${id}" for "panoptes replay". Choose one of: ${engine.PURPLE_TEAM_SCENARIO_IDS.join(', ')}.`
      );
    }
  }

  const report = engine.runDetectionReplay(scenarioIds.length > 0 ? { scenarioIds } : {});
  return {
    command: 'replay',
    version,
    advisoryOnly: true,
    exitCode: report.overall_verdict === 'fail' ? 1 : 0,
    report,
  };
}

export async function formatReplayReport(cliReport) {
  const engine = await loadDetectionReplayEngine();
  return engine.formatDetectionReplayMarkdown(cliReport.report);
}

function parseReplayArgs(argv) {
  const options = {
    help: false,
    scenarioIds: [],
    format: 'markdown',
    formatExplicit: false,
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes replay".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--scenario': {
        const raw = nextValue();
        for (const part of raw.split(',')) {
          const clean = part.trim();
          if (clean) options.scenarioIds.push(clean);
        }
        break;
      }
      case '--format': {
        const rawFmt = nextValue().trim().toLowerCase();
        if (!SUPPORTED_REPLAY_FORMATS.includes(rawFmt)) {
          throw new CliUsageError(
            `Unsupported --format "${rawFmt}" for "panoptes replay". Choose one of: ${SUPPORTED_REPLAY_FORMATS.join(', ')}.`
          );
        }
        options.format = rawFmt;
        options.formatExplicit = true;
        break;
      }
      case '--json':
        if (options.formatExplicit && options.format !== 'json') {
          throw new CliUsageError(
            'Cannot combine --format markdown with --json in "panoptes replay".'
          );
        }
        options.format = 'json';
        options.formatExplicit = true;
        break;
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token. "panoptes replay" runs strictly offline with zero network calls and never uses authentication tokens.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes replay". Run "panoptes --help" for usage.`
        );
    }
  }

  return options;
}

const MAX_VEX_FILE_BYTES = 2 * 1024 * 1024;
let vexParserPromise = null;

async function loadVexParser() {
  if (vexParserPromise !== null) return vexParserPromise;
  const parserPath = resolve(REPO_ROOT, 'packages', 'core', 'src', 'vex-parser.ts');
  vexParserPromise = import(pathToFileURL(parserPath).href).catch((error) => {
    vexParserPromise = null;
    throw error;
  });
  return vexParserPromise;
}

function resolveVexCapabilityEndpoint(rawUrl, capabilityName, label = '--url') {
  const validated = validateHealthUrl(rawUrl, label);
  const parsed = new URL(validated);
  const basePath = parsed.pathname.replace(/\/+$/, '');
  parsed.pathname = `${basePath}/api/v1/capabilities/${capabilityName}`;
  parsed.search = '';
  parsed.hash = '';
  return parsed.toString();
}

function resolveApiBearerToken(options, env) {
  if (options.tokenFile) {
    return {
      token: readBearerTokenFile(options.tokenFile),
      source: 'token-file',
    };
  }
  const fromTokenEnv = typeof env.PANOPTES_TOKEN === 'string' ? env.PANOPTES_TOKEN.trim() : '';
  if (fromTokenEnv) {
    if (/[\r\n\0]/.test(fromTokenEnv)) {
      throw new CliUsageError('PANOPTES_TOKEN must be a single-line bearer token.');
    }
    return { token: fromTokenEnv, source: 'PANOPTES_TOKEN' };
  }
  const fromMcpEnv =
    typeof env.PANOPTES_MCP_TOKEN === 'string' ? env.PANOPTES_MCP_TOKEN.trim() : '';
  if (fromMcpEnv) {
    if (/[\r\n\0]/.test(fromMcpEnv)) {
      throw new CliUsageError('PANOPTES_MCP_TOKEN must be a single-line bearer token.');
    }
    return { token: fromMcpEnv, source: 'PANOPTES_MCP_TOKEN' };
  }
  throw new CliUsageError(
    'No bearer token supplied. Provide --token-file <path>, PANOPTES_TOKEN, or PANOPTES_MCP_TOKEN (never pass raw tokens via --token).'
  );
}

function readRawVexFile(filePath) {
  let fd;
  try {
    fd = openSync(filePath, 'r');
  } catch (error) {
    const code = error && typeof error === 'object' && 'code' in error ? String(error.code) : 'EIO';
    throw new CliUsageError(`Unable to open VEX file "${filePath}" (${code}).`);
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      throw new CliUsageError(`VEX file "${filePath}" must be a regular file.`);
    }
    if (st.size === 0) {
      throw new CliUsageError(`VEX file "${filePath}" must not be empty.`);
    }
    if (st.size > MAX_VEX_FILE_BYTES) {
      throw new CliUsageError(
        `VEX file "${filePath}" exceeds the ${MAX_VEX_FILE_BYTES} byte (2 MiB) limit.`
      );
    }
    const bytes = readFileSync(fd);
    try {
      return new globalThis.TextDecoder('utf-8', { fatal: true }).decode(bytes);
    } catch {
      throw new CliUsageError(`VEX file "${filePath}" is not valid UTF-8.`);
    }
  } finally {
    closeSync(fd);
  }
}

export async function runVexImport(options = {}, deps = {}) {
  const env = deps.env ?? process.env;
  const fetchFn = deps.fetch ?? fetch;
  const version = deps.version ?? CLI_VERSION;
  const rawFile = typeof options.file === 'string' ? options.file.trim() : '';
  if (!rawFile) {
    throw new CliUsageError('Provide a VEX JSON file path: panoptes vex import <file.json>.');
  }

  const sourceFile = resolve(deps.cwd ?? process.cwd(), rawFile);
  const rawJson = readRawVexFile(sourceFile);
  const parser = await loadVexParser();

  let parsed;
  try {
    parsed = parser.parseVexDocumentRaw(rawJson);
  } catch (error) {
    const detail =
      error instanceof Error ? scrubBriefDetail(error.message) : 'invalid VEX document';
    throw new CliUsageError(`Invalid VEX document in "${rawFile}": ${detail}`);
  }

  const statusCounts = {
    not_affected: 0,
    affected: 0,
    fixed: 0,
    under_investigation: 0,
  };
  for (const stmt of parsed.statements) {
    statusCounts[stmt.status] += 1;
  }

  const rawUrl =
    typeof options.url === 'string' && options.url.trim()
      ? options.url.trim()
      : typeof env.PANOPTES_URL === 'string' && env.PANOPTES_URL.trim()
        ? env.PANOPTES_URL.trim()
        : '';

  if (options.dryRun || !rawUrl) {
    return {
      command: 'vex import',
      version,
      mode: 'dry-run',
      ok: true,
      exitCode: 0,
      sourceFile,
      format: parsed.format,
      document_id: parsed.document_id,
      author: parsed.author,
      issued_at: parsed.issued_at.toISOString(),
      statement_count: parsed.statements.length,
      status_counts: statusCounts,
      advisory_note: parser.VEX_ADVISORY_NOTE,
    };
  }

  const endpoint = resolveVexCapabilityEndpoint(
    rawUrl,
    'vex.import',
    options.url ? '--url' : 'PANOPTES_URL'
  );
  const { token, source: tokenSource } = resolveApiBearerToken(options, env);
  const originSent = options.origin ? validateOriginHeader(options.origin, '--origin') : null;
  const timeoutMs =
    options.timeoutMs !== undefined && options.timeoutMs !== null
      ? Number(options.timeoutMs)
      : 15_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
    throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
  }

  let response;
  try {
    response = await fetchFn(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...(originSent ? { Origin: originSent } : {}),
      },
      body: JSON.stringify({ document: rawJson }),
      signal: globalThis.AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const reason = scrubMcpDetail(
      error instanceof Error ? error.message : 'connection failed',
      token
    );
    throw new Error(`Failed to upload VEX document to ${endpoint}: ${reason}`, { cause: error });
  }

  const rawBody = await response.text().catch(() => '');
  let body = null;
  try {
    body = JSON.parse(rawBody);
  } catch {
    // Non-JSON response falls through with body = null.
  }
  if (!response.ok) {
    const errMsg =
      body && body.error && typeof body.error.message === 'string'
        ? scrubMcpDetail(body.error.message, token)
        : scrubMcpDetail(rawBody, token);
    throw new Error(
      `vex.import failed with HTTP ${response.status}${errMsg ? `: ${errMsg}` : ''}.`
    );
  }
  const result = body && typeof body === 'object' ? body.result : null;
  if (!result || typeof result !== 'object') {
    throw new Error('vex.import returned an unexpected response payload.');
  }

  const docId =
    result.document_id && typeof result.document_id.text === 'string'
      ? result.document_id.text
      : parsed.document_id;

  return {
    command: 'vex import',
    version,
    mode: 'remote',
    ok: true,
    exitCode: 0,
    endpoint,
    tokenSource,
    sourceFile,
    format: result.format ?? parsed.format,
    document_id: docId,
    author: parsed.author,
    issued_at: parsed.issued_at.toISOString(),
    statement_count: parsed.statements.length,
    status_counts: statusCounts,
    imported: Number(result.imported ?? 0),
    skipped_duplicates: Number(result.skipped_duplicates ?? 0),
    matched_findings_count: Number(result.matched_findings_count ?? 0),
    matched_finding_ids: Array.isArray(result.matched_finding_ids)
      ? result.matched_finding_ids
      : [],
    advisory_note:
      typeof result.advisory_note === 'string' ? result.advisory_note : parser.VEX_ADVISORY_NOTE,
  };
}

export function formatVexImportReport(report) {
  const lines = [
    `Panoptes VEX import (v${report.version})`,
    `Mode:        ${report.mode === 'remote' ? 'remote upload' : 'offline validation (dry-run)'}`,
    `Source:      ${report.sourceFile}`,
    `Format:      ${report.format}`,
    `Document ID: ${report.document_id}`,
    `Author:      ${report.author}`,
    `Statements:  ${report.statement_count} (not_affected: ${report.status_counts.not_affected}, affected: ${report.status_counts.affected}, fixed: ${report.status_counts.fixed}, under_investigation: ${report.status_counts.under_investigation})`,
  ];
  if (report.mode === 'remote') {
    lines.push(
      `Endpoint:    ${report.endpoint}`,
      `Token:       ${report.tokenSource} (value never printed)`,
      `Imported:    ${report.imported} new, ${report.skipped_duplicates} duplicate(s) skipped`,
      `Correlated:  ${report.matched_findings_count} active finding(s)`
    );
  }
  lines.push(`Advisory:    ${report.advisory_note}`);
  return `${lines.join('\n')}\n`;
}

export async function runVexList(options = {}, deps = {}) {
  const env = deps.env ?? process.env;
  const fetchFn = deps.fetch ?? fetch;
  const version = deps.version ?? CLI_VERSION;
  const parser = await loadVexParser();

  const rawUrl =
    typeof options.url === 'string' && options.url.trim()
      ? options.url.trim()
      : typeof env.PANOPTES_URL === 'string' && env.PANOPTES_URL.trim()
        ? env.PANOPTES_URL.trim()
        : '';
  if (!rawUrl) {
    throw new CliUsageError('Specify --url <url> or set PANOPTES_URL for "panoptes vex list".');
  }

  const endpoint = resolveVexCapabilityEndpoint(
    rawUrl,
    'vex.list',
    options.url ? '--url' : 'PANOPTES_URL'
  );
  const { token, source: tokenSource } = resolveApiBearerToken(options, env);
  const originSent = options.origin ? validateOriginHeader(options.origin, '--origin') : null;
  const timeoutMs =
    options.timeoutMs !== undefined && options.timeoutMs !== null
      ? Number(options.timeoutMs)
      : 15_000;
  if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 100 || timeoutMs > 60_000) {
    throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
  }

  const payload = {
    ...(options.vulnId ? { vuln_id: options.vulnId } : {}),
    ...(options.status ? { status: options.status } : {}),
    ...(options.includeRevoked ? { include_revoked: true } : {}),
    ...(options.limit !== undefined && options.limit !== null ? { limit: options.limit } : {}),
  };

  let response;
  try {
    response = await fetchFn(endpoint, {
      method: 'POST',
      redirect: 'error',
      headers: {
        Authorization: `Bearer ${token}`,
        'Content-Type': 'application/json',
        Accept: 'application/json',
        ...(originSent ? { Origin: originSent } : {}),
      },
      body: JSON.stringify(payload),
      signal: globalThis.AbortSignal.timeout(timeoutMs),
    });
  } catch (error) {
    const reason = scrubMcpDetail(
      error instanceof Error ? error.message : 'connection failed',
      token
    );
    throw new Error(`Failed to fetch VEX statements from ${endpoint}: ${reason}`, { cause: error });
  }

  const rawBody = await response.text().catch(() => '');
  let body = null;
  try {
    body = JSON.parse(rawBody);
  } catch {
    // Non-JSON response falls through with body = null.
  }
  if (!response.ok) {
    const errMsg =
      body && body.error && typeof body.error.message === 'string'
        ? scrubMcpDetail(body.error.message, token)
        : scrubMcpDetail(rawBody, token);
    throw new Error(`vex.list failed with HTTP ${response.status}${errMsg ? `: ${errMsg}` : ''}.`);
  }
  const result = body && typeof body === 'object' ? body.result : null;
  if (!result || !Array.isArray(result.items)) {
    throw new Error('vex.list returned an unexpected response payload.');
  }

  return {
    command: 'vex list',
    version,
    ok: true,
    exitCode: 0,
    endpoint,
    tokenSource,
    count: result.items.length,
    next_cursor: typeof result.next_cursor === 'string' ? result.next_cursor : null,
    items: result.items,
    advisory_note: parser.VEX_ADVISORY_NOTE,
  };
}

export function formatVexListReport(report) {
  const lines = [
    `Panoptes VEX statements (v${report.version})`,
    `Endpoint: ${report.endpoint}`,
    `Token:    ${report.tokenSource} (value never printed)`,
    `Returned: ${report.count} statement(s)${report.next_cursor ? ' (more pages available)' : ''}`,
    `Advisory: ${report.advisory_note}`,
  ];
  if (report.items.length === 0) {
    lines.push('', 'No matching VEX statements.');
    return `${lines.join('\n')}\n`;
  }
  lines.push('');
  for (const item of report.items) {
    const authorText = item.author && typeof item.author.text === 'string' ? item.author.text : '';
    const productText =
      item.product_id && typeof item.product_id.text === 'string' ? item.product_id.text : '';
    const revokedTag = item.revoked_at ? ' [REVOKED]' : '';
    lines.push(
      `- ${item.vuln_id} | ${item.status}${revokedTag} | ${item.format} | active findings: ${item.matched_findings_count ?? 0} | author: ${scrubBriefDetail(authorText)} | product: ${scrubBriefDetail(productText)}`
    );
  }
  return `${lines.join('\n')}\n`;
}

function parseVexImportArgs(argv) {
  const options = {
    help: false,
    file: '',
    dryRun: false,
    url: '',
    tokenFile: '',
    origin: '',
    timeoutMs: null,
    json: false,
  };

  for (let i = 0; i < argv.length; i += 1) {
    const token = argv[i];
    if (!token) continue;
    if (!token.startsWith('-')) {
      if (options.file) {
        throw new CliUsageError(
          'Specify a single VEX file path in "panoptes vex import <file.json>".'
        );
      }
      options.file = token;
      continue;
    }
    const eqIndex = token.indexOf('=');
    const flag = eqIndex >= 0 ? token.slice(0, eqIndex) : token;
    const inlineValue = eqIndex >= 0 ? token.slice(eqIndex + 1) : null;
    const nextValue = () => {
      if (inlineValue !== null) return inlineValue;
      i += 1;
      const val = argv[i];
      if (val === undefined || val.startsWith('-')) {
        throw new CliUsageError(`Missing value for ${flag} in "panoptes vex import".`);
      }
      return val;
    };

    switch (flag) {
      case '--help':
      case '-h':
        options.help = true;
        break;
      case '--dry-run':
        options.dryRun = true;
        break;
      case '--json':
        options.json = true;
        break;
      case '--url':
        options.url = nextValue();
        break;
      case '--token-file':
        options.tokenFile = nextValue();
        break;
      case '--origin':
        options.origin = nextValue();
        break;
      case '--timeout-ms': {
        const rawTimeout = nextValue().trim();
        if (!/^[0-9]+$/.test(rawTimeout)) {
          throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
        }
        options.timeoutMs = Number.parseInt(rawTimeout, 10);
        break;
      }
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token because CLI arguments appear in process listings. Use --token-file <path>, PANOPTES_TOKEN, or PANOPTES_MCP_TOKEN instead.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes vex import". Run "panoptes --help" for usage.`
        );
    }
  }

  return options;
}

function parseVexListArgs(argv) {
  const options = {
    help: false,
    url: '',
    tokenFile: '',
    origin: '',
    vulnId: '',
    status: '',
    includeRevoked: false,
    limit: null,
    timeoutMs: null,
    json: false,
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
        throw new CliUsageError(`Missing value for ${flag} in "panoptes vex list".`);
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
      case '--url':
        options.url = nextValue();
        break;
      case '--token-file':
        options.tokenFile = nextValue();
        break;
      case '--origin':
        options.origin = nextValue();
        break;
      case '--vuln-id':
        options.vulnId = nextValue().trim();
        break;
      case '--status': {
        const rawStatus = nextValue().trim().toLowerCase();
        if (!SUPPORTED_VEX_STATUSES.includes(rawStatus)) {
          throw new CliUsageError(
            `Unsupported --status "${rawStatus}" for "panoptes vex list". Choose one of: ${SUPPORTED_VEX_STATUSES.join(', ')}.`
          );
        }
        options.status = rawStatus;
        break;
      }
      case '--include-revoked':
        options.includeRevoked = true;
        break;
      case '--limit': {
        const rawLimit = nextValue().trim();
        if (!/^[1-9][0-9]*$/.test(rawLimit)) {
          throw new CliUsageError('--limit must be an integer between 1 and 200.');
        }
        const parsedLimit = Number.parseInt(rawLimit, 10);
        if (parsedLimit < 1 || parsedLimit > 200) {
          throw new CliUsageError('--limit must be an integer between 1 and 200.');
        }
        options.limit = parsedLimit;
        break;
      }
      case '--timeout-ms': {
        const rawTimeout = nextValue().trim();
        if (!/^[0-9]+$/.test(rawTimeout)) {
          throw new CliUsageError('--timeout-ms must be an integer between 100 and 60000.');
        }
        options.timeoutMs = Number.parseInt(rawTimeout, 10);
        break;
      }
      case '--token':
        throw new CliUsageError(
          'Raw bearer tokens are not accepted on --token because CLI arguments appear in process listings. Use --token-file <path>, PANOPTES_TOKEN, or PANOPTES_MCP_TOKEN instead.'
        );
      default:
        throw new CliUsageError(
          `Unknown option "${flag}" for "panoptes vex list". Run "panoptes --help" for usage.`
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

    if (command === 'mcp') {
      const [sub, ...subRest] = rest;
      if (!sub || sub === '--help' || sub === '-h' || sub === 'help') {
        stdout.write(usageText() + '\n');
        return 0;
      }
      if (sub === 'test') {
        const options = parseMcpTestArgs(subRest);
        if (options.help) {
          stdout.write(usageText() + '\n');
          return 0;
        }
        const report = await runMcpTest(options, deps);
        if (options.json) {
          stdout.write(JSON.stringify(report, null, 2) + '\n');
        } else {
          stdout.write(formatMcpTestReport(report));
        }
        return report.exitCode;
      }
      if (sub === 'config') {
        const options = parseMcpConfigArgs(subRest, env);
        if (options.help) {
          stdout.write(usageText() + '\n');
          return 0;
        }
        stdout.write(renderMcpConfig(options));
        return 0;
      }
      throw new CliUsageError(
        `Unknown mcp subcommand "${sub}". Use "panoptes mcp test" or "panoptes mcp config".`
      );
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

    if (command === 'fix-preview') {
      const options = parseFixPreviewArgs(rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runFixPreview(options, deps);
      if (options.format === 'json') {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(await formatFixPreviewReport(report));
      }
      return 0;
    }

    if (command === 'waf-suggest') {
      const options = parseWafSuggestArgs(rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runWafSuggest(options, deps);
      if (options.format === 'json') {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(formatWafSuggestReport(report));
      }
      return 0;
    }

    if (command === 'waf-simulate') {
      const options = parseWafSimulateArgs(rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runWafSimulate(options, deps);
      if (options.format === 'json') {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(formatWafSimulateReport(report));
      }
      return 0;
    }

    if (command === 'replay') {
      const options = parseReplayArgs(rest);
      if (options.help) {
        stdout.write(usageText() + '\n');
        return 0;
      }
      const report = await runReplay(options, deps);
      if (options.format === 'json') {
        stdout.write(JSON.stringify(report, null, 2) + '\n');
      } else {
        stdout.write(await formatReplayReport(report));
      }
      return report.exitCode;
    }

    if (command === 'vex') {
      const [sub, ...subRest] = rest;
      if (!sub || sub === '--help' || sub === '-h' || sub === 'help') {
        stdout.write(usageText() + '\n');
        return 0;
      }
      if (sub === 'import') {
        const options = parseVexImportArgs(subRest);
        if (options.help) {
          stdout.write(usageText() + '\n');
          return 0;
        }
        const report = await runVexImport(options, deps);
        if (options.json) {
          stdout.write(JSON.stringify(report, null, 2) + '\n');
        } else {
          stdout.write(formatVexImportReport(report));
        }
        return report.exitCode;
      }
      if (sub === 'list') {
        const options = parseVexListArgs(subRest);
        if (options.help) {
          stdout.write(usageText() + '\n');
          return 0;
        }
        const report = await runVexList(options, deps);
        if (options.json) {
          stdout.write(JSON.stringify(report, null, 2) + '\n');
        } else {
          stdout.write(formatVexListReport(report));
        }
        return report.exitCode;
      }
      throw new CliUsageError(
        `Unknown vex subcommand "${sub}". Use "panoptes vex import <file.json>" or "panoptes vex list".`
      );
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
