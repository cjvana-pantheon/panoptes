#!/usr/bin/env node
// Interactive and non-interactive setup wizard for self-hosted Panoptes installations.
// Zero external dependencies; uses Node.js 24 built-ins only.
// Security contract:
// - Never write LLM API keys, the 32-byte AES-256-GCM host vault key, OIDC client secrets,
//   or the scanner GitHub token into .env.
// - Write secret material exclusively to mode 0400 files under secrets/ (mode 0700) and
//   mount them read-only into the minimal required container(s) via compose.local.yaml.
// - Invoke external binaries solely via execFileSync/spawnSync argv arrays (zero shell).
import { spawnSync } from 'node:child_process';
import { randomBytes, randomUUID } from 'node:crypto';
import {
  chmodSync,
  closeSync,
  existsSync,
  fchmodSync,
  fstatSync,
  fsyncSync,
  linkSync,
  lstatSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { isIP } from 'node:net';
import { isCommand } from './entrypoint.mjs';

export const REPO_URL = 'https://github.com/eventools-io/panoptes';
export const DESK_IMAGE_REPO = 'ghcr.io/eventools-io/panoptes/desk';
export const SCANNER_IMAGE_REPO = 'ghcr.io/eventools-io/panoptes/scanner';

export const DEFAULT_INSTALL_DIR = join(homedir(), '.local', 'share', 'panoptes');
export const DEFAULT_PORT = 8080;
export const DEFAULT_CLIENT_PORT = 8081;
export const DEFAULT_DB_PORT = 55432;
export const DEFAULT_PROJECT_NAME = 'panoptes';
export const DEFAULT_DB_NAME = 'panoptes';
export const DEFAULT_CHANNEL = 'latest';
export const DEFAULT_DAILY_CAP_USD = 10;
export const DEFAULT_MONTHLY_CAP_USD = 100;
export const DEFAULT_BACKUP_RETAIN_DAYS = 14;
export const DEFAULT_OLLAMA_URL = 'http://127.0.0.1:11434';

export const SUPPORTED_MODES = Object.freeze(['docker', 'podman', 'nerdctl', 'bare-metal']);
export const SUPPORTED_CHANNELS = Object.freeze(['latest', 'main', 'nightly']);
export const SUPPORTED_AI_PROVIDERS = Object.freeze([
  'none',
  'openrouter',
  'anthropic',
  'openai',
  'gemini',
  'ollama',
]);
export const SUPPORTED_ACCESS_MODES = Object.freeze([
  'localhost',
  'cloudflare-access',
  'oidc',
  'reverse-proxy',
]);
export const SUPPORTED_PROXY_TYPES = Object.freeze(['caddy', 'nginx', 'traefik']);

export const PROVIDER_KEY_FILE_ENV = Object.freeze({
  openrouter: 'PANOPTES_OPENROUTER_KEY_FILE',
  anthropic: 'PANOPTES_ANTHROPIC_KEY_FILE',
  openai: 'PANOPTES_OPENAI_KEY_FILE',
  gemini: 'PANOPTES_GEMINI_KEY_FILE',
  ollama: 'PANOPTES_OLLAMA_KEY_FILE',
});

export const PROVIDER_KEY_SHAPES = Object.freeze({
  openrouter: /^sk-or-v1-[!-~]{11,247}$/,
  anthropic: /^sk-ant-[A-Za-z0-9_-]{20,240}$/,
  openai: /^sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,240}$/,
  gemini: /^AIza[0-9A-Za-z_-]{30,60}$/,
  ollama: /^(?:local-no-auth|[!-~]{8,256})$/,
});

const CHANNEL_TAG_RE = /^(?:latest|main|nightly|v[0-9]+(?:\.[0-9]+){0,2}(?:-[A-Za-z0-9.-]+)?)$/;
const PROJECT_RE = /^[a-z0-9][a-z0-9_-]{0,62}$/;
const DB_NAME_RE = /^[a-z][a-z0-9_]{0,62}$/;
const HOST_ALLOWLIST_RE =
  /^(?:\*\.)?[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/;
const AWS_ACCOUNT_ID_RE = /^[0-9]{12}$/;
const AWS_REGION_RE = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const AWS_ACCOUNT_REGION_RE = /^[0-9]{12}:[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const AWS_ACCESS_KEY_RE = /^[A-Z0-9]{16,128}$/;
const GCP_PROJECT_RE = /^[a-z][a-z0-9-]{4,28}[a-z0-9]$/;
const UUID_RE = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const CLOUDFLARE_ACCOUNT_RE = /^[a-f0-9]{32}$/i;
const GITHUB_REPO_RE = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/i;
const GITLAB_PROJECT_RE = /^[a-z0-9][a-z0-9._-]{0,63}(?:\/[a-z0-9][a-z0-9._-]{0,100})+$/i;
const SUPABASE_REF_RE = /^[a-z0-9]{20}$/;
const VERCEL_PROJECT_RE = /^[a-z0-9][a-z0-9._-]{1,100}$/i;
const OKTA_ORG_RE = /^[a-z0-9][a-z0-9-]{0,62}\.(?:okta\.com|oktapreview\.com|okta-emea\.com)$/i;
const AUTH0_DOMAIN_RE = /^[a-z0-9][a-z0-9-]{0,62}\.(?:(?:us|eu|au|jp|uk)\.)?auth0\.com$/i;
const GWORKSPACE_CUSTOMER_RE = /^(?:my_customer|c[a-z0-9]{6,16})$/i;
const SENTRY_ORG_RE = /^[a-z0-9][a-z0-9_-]{0,62}(?:\/[a-z0-9][a-z0-9_-]{0,62})?$/i;
const DATADOG_SITE_RE =
  /^(?:datadoghq\.com|us3\.datadoghq\.com|us5\.datadoghq\.com|datadoghq\.eu|ap1\.datadoghq\.com|ddog-gov\.com)$/i;
const STRIPE_KEY_RE = /^rk_(?:test|live)_[a-zA-Z0-9]{8,300}$/;
const ACCESS_AUD_RE = /^[a-f0-9]{64}$/;
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
const TOKEN_RE = /^[!-~]{1,4096}$/;
const CONTROL_CHAR_RE = /[\r\n\0]/;

export class WizardError extends Error {
  constructor(code, message) {
    super(message);
    this.name = 'WizardError';
    this.code = code;
  }
}

export function generateUrlSafePassword(bytes = 24) {
  return randomBytes(bytes).toString('base64url');
}

export function generateVaultKeyHex() {
  return randomBytes(32).toString('hex');
}

function assertSingleLine(value, label) {
  if (typeof value !== 'string' || CONTROL_CHAR_RE.test(value)) {
    throw new WizardError('invalid_input', `${label} must not contain line breaks or null bytes.`);
  }
  return value.trim();
}

export function validatePort(raw, label) {
  const text = assertSingleLine(String(raw ?? ''), label);
  if (!/^[1-9][0-9]{0,4}$/.test(text)) {
    throw new WizardError('invalid_port', `Choose a port from 1 to 65535 for ${label}.`);
  }
  const num = Number.parseInt(text, 10);
  if (!Number.isSafeInteger(num) || num < 1 || num > 65535) {
    throw new WizardError('invalid_port', `Choose a port from 1 to 65535 for ${label}.`);
  }
  return num;
}

export function validatePublicUrl(raw, label = 'PANOPTES_PUBLIC_URL') {
  const text = assertSingleLine(String(raw ?? ''), label).replace(/\/+$/, '');
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    throw new WizardError('invalid_url', `${label} must be an http or https origin.`);
  }
  if (
    (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') ||
    parsed.username !== '' ||
    parsed.password !== '' ||
    (parsed.pathname !== '/' && parsed.pathname !== '') ||
    parsed.search !== '' ||
    parsed.hash !== ''
  ) {
    throw new WizardError(
      'invalid_url',
      `${label} must be an http or https origin with no credentials, path, query, or fragment.`
    );
  }
  return parsed.origin;
}

export function validateHttpsOrigin(raw, label) {
  const origin = validatePublicUrl(raw, label);
  if (!origin.startsWith('https://')) {
    throw new WizardError('invalid_url', `${label} must use https://.`);
  }
  return origin;
}

export function validateNucleiHosts(raw) {
  const text = assertSingleLine(String(raw ?? ''), 'PANOPTES_SCANNER_NUCLEI_HOSTS');
  if (!text) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      'Enter at least one owned public hostname for PANOPTES_SCANNER_NUCLEI_HOSTS.'
    );
  }
  const normalized = [];
  for (const part of text.split(',')) {
    const host = part.trim().toLowerCase().replace(/\.$/, '');
    if (!host) continue;
    const bare = host.startsWith('*.') ? host.slice(2) : host;
    if (
      !HOST_ALLOWLIST_RE.test(host) ||
      isIP(bare) !== 0 ||
      bare === 'localhost' ||
      bare.endsWith('.localhost') ||
      bare.endsWith('.local') ||
      bare.endsWith('.internal')
    ) {
      throw new WizardError(
        'invalid_nuclei_hosts',
        `Invalid host "${part.trim()}". List public hostnames or *.domain patterns only (no IPs or local names).`
      );
    }
    if (!normalized.includes(host)) normalized.push(host);
  }
  if (normalized.length === 0) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      'Enter at least one owned public hostname for PANOPTES_SCANNER_NUCLEI_HOSTS.'
    );
  }
  return normalized;
}

export function validateProviderKey(provider, value) {
  const pattern = PROVIDER_KEY_SHAPES[provider];
  if (!pattern) return false;
  if (typeof value !== 'string' || CONTROL_CHAR_RE.test(value)) return false;
  return pattern.test(value.trim());
}

export function maskSecretValue(value, provider = '') {
  const text = String(value ?? '').trim();
  if (!text) return '';
  if (provider === 'openrouter' && text.startsWith('sk-or-v1-')) {
    return `sk-or-v1-...${text.slice(-4)}`;
  }
  if (provider === 'anthropic' && text.startsWith('sk-ant-')) {
    return `sk-ant-...${text.slice(-4)}`;
  }
  if (provider === 'openai') {
    if (text.startsWith('sk-proj-')) return `sk-proj-...${text.slice(-4)}`;
    if (text.startsWith('sk-svcacct-')) return `sk-svcacct-...${text.slice(-4)}`;
    return `sk-...${text.slice(-4)}`;
  }
  if (provider === 'gemini' && text.startsWith('AIza')) {
    return `AIza...${text.slice(-4)}`;
  }
  if (provider === 'ollama') {
    return text === 'local-no-auth' ? 'local-no-auth' : `ollama-...${text.slice(-4)}`;
  }
  if (text.length >= 12) return `${text.slice(0, 4)}...${text.slice(-4)}`;
  return '****';
}

export function usageText() {
  return [
    'Usage: node scripts/install-wizard.mjs [options]',
    '',
    'Options:',
    '  --non-interactive              Run without interactive prompts',
    '  --yes, -y                      Accept defaults (implies --non-interactive)',
    '  --dry-run                      Generate and validate configs without pulling or starting services',
    '  --no-launch                    Write configs and validate compose without launching services',
    '  --no-service-enable            Write systemd/launchd unit files without enabling them',
    '  --demo                         Configure Interactive Demo Sandbox (skips API keys/providers)',
    '  --mode <runtime>               docker | podman | nerdctl | bare-metal',
    '  --dir <path>                   Installation directory (default: ~/.local/share/panoptes)',
    '  --host-dir <path>              Host path label when wizard runs inside a container',
    '  --port <1-65535>               Loopback browser console port (default: 8080)',
    '  --client-port <1-65535>        Private loopback MCP/CLI port (default: 8081)',
    '  --db-port <1-65535>            Loopback PostgreSQL port (default: 55432)',
    '  --public-url <url>             Public origin URL (default: http://127.0.0.1:<port>)',
    '  --project-name <name>          Compose project name (default: panoptes)',
    '  --db-name <name>               PostgreSQL database name (default: panoptes)',
    '  --channel <tag>                Image channel: latest | main | nightly | vX.Y.Z',
    '  --enable-scanner               Enable the 10-engine security scanner suite',
    '  --enable-nuclei-passive        Opt in to passive Nuclei checks (requires --nuclei-hosts)',
    '  --nuclei-hosts <hosts>         Comma-separated owned public hostnames for passive Nuclei',
    '  --access-mode <mode>           localhost | cloudflare-access | oidc | reverse-proxy',
    '  --proxy-type <type>            caddy | nginx | traefik (for reverse-proxy mode)',
    '  --cf-team <domain>             Cloudflare Access team domain or issuer URL',
    '  --cf-aud <hex64>               Cloudflare Access 64-hex application AUD tag',
    '  --cf-emails <emails>           Comma-separated approved Access emails',
    '  --oidc-issuer <url>            OIDC HTTPS issuer URL',
    '  --oidc-client-id <id>          OIDC client ID',
    '  --oidc-secret-file <path>      Host file containing OIDC client secret (never pass raw secret)',
    '  --oidc-allowed-domains <list>  Comma-separated email domains allowed for OIDC sign-in',
    '  --oidc-allowed-emails <list>   Comma-separated explicit emails allowed for OIDC sign-in',
    '  --oidc-label <label>           Optional OIDC sign-in button label (default: SSO)',
    '  --ai-provider <name>           none | openrouter | anthropic | openai | gemini | ollama',
    '  --ai-key-file <path>           Host file containing LLM provider key (copied to secrets/)',
    '  --ollama-url <url>             Local Ollama endpoint URL (default: http://127.0.0.1:11434)',
    '  --daily-cap <usd>              Optional daily AI spend cap preference (0-100)',
    '  --monthly-cap <usd>            Optional monthly AI spend cap preference (0-100)',
    '  --zdr / --no-zdr               Zero Data Retention routing preference (default: --zdr)',
    '  --autoupdate <mode>            latest | main | nightly | manual',
    '  --daily-backup / --no-daily-backup  Configure automated daily local backup timer',
    '  --mcp-config / --no-mcp-config Generate redacted mcp-quickstart.json snippet',
    '  --run-daily-backup             Execute one daily backup and prune old archives',
    '  --retain-days <days>           Daily backup retention days (default: 14)',
    '  --json                         Emit final summary as JSON',
    '  --help, -h                     Show this help text',
  ].join('\n');
}

export function parseWizardArgs(argv, env = process.env) {
  const defaultDir = env.PANOPTES_INSTALL_DIR
    ? resolve(env.PANOPTES_INSTALL_DIR)
    : DEFAULT_INSTALL_DIR;

  const opts = {
    help: false,
    nonInteractive: false,
    yes: false,
    dryRun: false,
    noLaunch: false,
    noServiceEnable: false,
    demo: false,
    json: false,
    runDailyBackup: false,
    retainDays: DEFAULT_BACKUP_RETAIN_DAYS,
    mode: '',
    installDir: defaultDir,
    hostDir: '',
    port: DEFAULT_PORT,
    clientPort: DEFAULT_CLIENT_PORT,
    dbPort: DEFAULT_DB_PORT,
    publicUrl: '',
    projectName: DEFAULT_PROJECT_NAME,
    dbName: DEFAULT_DB_NAME,
    channel: env.PANOPTES_CHANNEL || DEFAULT_CHANNEL,
    enableScanner: false,
    enableNucleiPassive: false,
    nucleiHosts: [],
    accessMode: 'localhost',
    proxyType: 'caddy',
    cfTeam: '',
    cfAud: '',
    cfEmails: '',
    oidcIssuer: '',
    oidcClientId: '',
    oidcSecretFile: '',
    oidcAllowedDomains: '',
    oidcAllowedEmails: '',
    oidcLabel: 'SSO',
    aiProvider: 'none',
    aiKeyFile: '',
    ollamaUrl: DEFAULT_OLLAMA_URL,
    dailyCapUsd: DEFAULT_DAILY_CAP_USD,
    monthlyCapUsd: DEFAULT_MONTHLY_CAP_USD,
    zdr: true,
    autoupdate: '',
    dailyBackup: null,
    mcpConfig: null,
    explicitFlags: new Set(),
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
        throw new WizardError('invalid_argument', `Missing value for ${flag}.`);
      }
      return value;
    };

    switch (flag) {
      case '--help':
      case '-h':
        opts.help = true;
        break;
      case '--non-interactive':
        opts.nonInteractive = true;
        break;
      case '--yes':
      case '-y':
        opts.yes = true;
        opts.nonInteractive = true;
        break;
      case '--dry-run':
        opts.dryRun = true;
        break;
      case '--no-launch':
        opts.noLaunch = true;
        break;
      case '--no-service-enable':
        opts.noServiceEnable = true;
        break;
      case '--demo':
        opts.demo = true;
        opts.explicitFlags.add('demo');
        break;
      case '--json':
        opts.json = true;
        break;
      case '--run-daily-backup':
        opts.runDailyBackup = true;
        break;
      case '--retain-days': {
        const days = Number.parseInt(nextValue(), 10);
        if (!Number.isSafeInteger(days) || days < 1 || days > 365) {
          throw new WizardError('invalid_argument', '--retain-days must be between 1 and 365.');
        }
        opts.retainDays = days;
        break;
      }
      case '--mode': {
        const mode = nextValue().trim().toLowerCase();
        if (!SUPPORTED_MODES.includes(mode)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --mode "${mode}". Choose one of: ${SUPPORTED_MODES.join(', ')}.`
          );
        }
        opts.mode = mode;
        opts.explicitFlags.add('mode');
        break;
      }
      case '--dir':
        opts.installDir = resolve(assertSingleLine(nextValue(), '--dir'));
        opts.explicitFlags.add('dir');
        break;
      case '--host-dir':
        opts.hostDir = resolve(assertSingleLine(nextValue(), '--host-dir'));
        break;
      case '--port':
        opts.port = validatePort(nextValue(), '--port');
        opts.explicitFlags.add('port');
        break;
      case '--client-port':
        opts.clientPort = validatePort(nextValue(), '--client-port');
        opts.explicitFlags.add('clientPort');
        break;
      case '--db-port':
        opts.dbPort = validatePort(nextValue(), '--db-port');
        opts.explicitFlags.add('dbPort');
        break;
      case '--public-url':
        opts.publicUrl = validatePublicUrl(nextValue(), '--public-url');
        opts.explicitFlags.add('publicUrl');
        break;
      case '--project-name': {
        const project = assertSingleLine(nextValue(), '--project-name');
        if (!PROJECT_RE.test(project)) {
          throw new WizardError(
            'invalid_argument',
            'Choose a lowercase --project-name using letters, numbers, underscores, or dashes.'
          );
        }
        opts.projectName = project;
        break;
      }
      case '--db-name': {
        const dbName = assertSingleLine(nextValue(), '--db-name');
        if (!DB_NAME_RE.test(dbName) || /^(?:pg_|postgres$|template[01]$)/.test(dbName)) {
          throw new WizardError(
            'invalid_argument',
            'Choose a lowercase --db-name using letters, numbers, and underscores.'
          );
        }
        opts.dbName = dbName;
        break;
      }
      case '--channel': {
        const channel = assertSingleLine(nextValue(), '--channel');
        if (!CHANNEL_TAG_RE.test(channel) || channel.includes('..')) {
          throw new WizardError(
            'invalid_argument',
            `Invalid --channel "${channel}". Use latest, main, nightly, or a release tag (vX.Y.Z).`
          );
        }
        opts.channel = channel;
        opts.explicitFlags.add('channel');
        break;
      }
      case '--enable-scanner':
      case '--scanner':
        opts.enableScanner = true;
        opts.explicitFlags.add('enableScanner');
        break;
      case '--enable-nuclei-passive':
        opts.enableNucleiPassive = true;
        opts.explicitFlags.add('enableNucleiPassive');
        break;
      case '--nuclei-hosts':
        opts.nucleiHosts = validateNucleiHosts(nextValue());
        opts.explicitFlags.add('nucleiHosts');
        break;
      case '--access-mode': {
        const accessMode = nextValue().trim().toLowerCase();
        if (!SUPPORTED_ACCESS_MODES.includes(accessMode)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --access-mode "${accessMode}". Choose: ${SUPPORTED_ACCESS_MODES.join(', ')}.`
          );
        }
        opts.accessMode = accessMode;
        opts.explicitFlags.add('accessMode');
        break;
      }
      case '--proxy-type': {
        const proxyType = nextValue().trim().toLowerCase();
        if (!SUPPORTED_PROXY_TYPES.includes(proxyType)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --proxy-type "${proxyType}". Choose: ${SUPPORTED_PROXY_TYPES.join(', ')}.`
          );
        }
        opts.proxyType = proxyType;
        break;
      }
      case '--cf-team':
        opts.cfTeam = assertSingleLine(nextValue(), '--cf-team');
        break;
      case '--cf-aud':
        opts.cfAud = assertSingleLine(nextValue(), '--cf-aud').toLowerCase();
        break;
      case '--cf-emails':
        opts.cfEmails = assertSingleLine(nextValue(), '--cf-emails');
        break;
      case '--oidc-issuer':
        opts.oidcIssuer = validateHttpsOrigin(nextValue(), '--oidc-issuer');
        break;
      case '--oidc-client-id':
        opts.oidcClientId = assertSingleLine(nextValue(), '--oidc-client-id');
        break;
      case '--oidc-secret-file':
        opts.oidcSecretFile = resolve(assertSingleLine(nextValue(), '--oidc-secret-file'));
        break;
      case '--oidc-allowed-domains':
        opts.oidcAllowedDomains = assertSingleLine(
          nextValue(),
          '--oidc-allowed-domains'
        ).toLowerCase();
        break;
      case '--oidc-allowed-emails':
        opts.oidcAllowedEmails = assertSingleLine(
          nextValue(),
          '--oidc-allowed-emails'
        ).toLowerCase();
        break;
      case '--oidc-label':
        opts.oidcLabel = assertSingleLine(nextValue(), '--oidc-label') || 'SSO';
        break;
      case '--ai-provider': {
        const aiProvider = nextValue().trim().toLowerCase();
        if (!SUPPORTED_AI_PROVIDERS.includes(aiProvider)) {
          throw new WizardError(
            'invalid_argument',
            `Unsupported --ai-provider "${aiProvider}". Choose: ${SUPPORTED_AI_PROVIDERS.join(', ')}.`
          );
        }
        opts.aiProvider = aiProvider;
        opts.explicitFlags.add('aiProvider');
        break;
      }
      case '--ai-key-file':
        opts.aiKeyFile = resolve(assertSingleLine(nextValue(), '--ai-key-file'));
        break;
      case '--ollama-url':
        opts.ollamaUrl = validatePublicUrl(nextValue(), '--ollama-url');
        break;
      case '--daily-cap': {
        const cap = Number(nextValue());
        if (!Number.isFinite(cap) || cap < 0 || cap > 100) {
          throw new WizardError('invalid_argument', '--daily-cap must be a number from 0 to 100.');
        }
        opts.dailyCapUsd = cap;
        break;
      }
      case '--monthly-cap': {
        const cap = Number(nextValue());
        if (!Number.isFinite(cap) || cap < 0 || cap > 100) {
          throw new WizardError(
            'invalid_argument',
            '--monthly-cap must be a number from 0 to 100.'
          );
        }
        opts.monthlyCapUsd = cap;
        break;
      }
      case '--zdr':
        opts.zdr = true;
        break;
      case '--no-zdr':
        opts.zdr = false;
        break;
      case '--autoupdate': {
        const mode = assertSingleLine(nextValue(), '--autoupdate').toLowerCase();
        if (mode !== 'manual' && (!CHANNEL_TAG_RE.test(mode) || mode.includes('..'))) {
          throw new WizardError(
            'invalid_argument',
            'Invalid --autoupdate value. Choose latest, main, nightly, or manual.'
          );
        }
        opts.autoupdate = mode;
        opts.explicitFlags.add('autoupdate');
        break;
      }
      case '--daily-backup':
        opts.dailyBackup = true;
        opts.explicitFlags.add('dailyBackup');
        break;
      case '--no-daily-backup':
        opts.dailyBackup = false;
        opts.explicitFlags.add('dailyBackup');
        break;
      case '--mcp-config':
        opts.mcpConfig = true;
        opts.explicitFlags.add('mcpConfig');
        break;
      case '--no-mcp-config':
        opts.mcpConfig = false;
        opts.explicitFlags.add('mcpConfig');
        break;
      default:
        throw new WizardError('invalid_argument', `Unknown argument: ${flag}.`);
    }
  }

  if (opts.help || opts.runDailyBackup) return opts;

  if (
    opts.port === opts.clientPort ||
    opts.port === opts.dbPort ||
    opts.clientPort === opts.dbPort
  ) {
    throw new WizardError(
      'invalid_port',
      'Browser port, private MCP/CLI port, and PostgreSQL port must be distinct.'
    );
  }
  if (opts.dailyCapUsd > opts.monthlyCapUsd) {
    throw new WizardError('invalid_argument', '--daily-cap cannot exceed --monthly-cap.');
  }
  if (opts.enableNucleiPassive && opts.nonInteractive && opts.nucleiHosts.length === 0) {
    throw new WizardError(
      'invalid_nuclei_hosts',
      '--enable-nuclei-passive requires --nuclei-hosts with at least one owned public hostname.'
    );
  }
  if (opts.enableNucleiPassive && !opts.enableScanner) {
    opts.enableScanner = true;
  }

  return opts;
}

function defaultExecSync(file, args, options = {}) {
  const result = spawnSync(file, args, {
    cwd: options.cwd,
    env: options.env,
    encoding: 'utf8',
    timeout: options.timeoutMs ?? 15_000,
    stdio: options.inheritStdio ? 'inherit' : ['ignore', 'pipe', 'pipe'],
  });
  return {
    status: result.status ?? (result.error ? 127 : 1),
    stdout: result.stdout ?? '',
    stderr: result.stderr ?? '',
    error: result.error,
  };
}

export function bareMetalInstallHints(platform = process.platform, osReleaseText = '') {
  if (platform === 'darwin') {
    return {
      os: 'macOS',
      command: 'brew install node@24 pnpm git postgresql@17',
    };
  }
  const lower = osReleaseText.toLowerCase();
  if (
    lower.includes('fedora') ||
    lower.includes('rhel') ||
    lower.includes('rocky') ||
    lower.includes('alma')
  ) {
    return {
      os: 'Fedora / RHEL',
      command: 'sudo dnf install -y nodejs pnpm git postgresql-server',
    };
  }
  return {
    os: 'Debian / Ubuntu',
    command:
      'sudo apt-get update && sudo apt-get install -y git postgresql-17 curl ca-certificates && corepack enable pnpm',
  };
}

export function detectBareMetalPrerequisites(deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const platform = deps.platform ?? process.platform;
  let osReleaseText = deps.osReleaseText ?? '';
  if (!osReleaseText && platform === 'linux') {
    try {
      osReleaseText = readFileSync('/etc/os-release', 'utf8');
    } catch {
      osReleaseText = '';
    }
  }

  const nodeRes = exec('node', ['--version']);
  const nodeVersion = nodeRes.status === 0 ? nodeRes.stdout.trim() : '';
  const nodeMajorMatch = /^v?([0-9]+)\./.exec(nodeVersion);
  const nodeMajor = nodeMajorMatch?.[1] ? Number.parseInt(nodeMajorMatch[1], 10) : 0;

  const pnpmRes = exec('pnpm', ['--version']);
  const gitRes = exec('git', ['--version']);
  const psqlRes = exec('psql', ['--version']);
  const pgReadyRes = exec('pg_isready', ['--version']);

  const checks = {
    node24: {
      ok: nodeRes.status === 0 && nodeMajor >= 24,
      version: nodeVersion || null,
    },
    pnpm: {
      ok: pnpmRes.status === 0,
      version: pnpmRes.status === 0 ? pnpmRes.stdout.trim() : null,
    },
    git: {
      ok: gitRes.status === 0,
      version: gitRes.status === 0 ? gitRes.stdout.trim() : null,
    },
    postgres: {
      ok: psqlRes.status === 0 || pgReadyRes.status === 0,
      version:
        psqlRes.status === 0
          ? psqlRes.stdout.trim()
          : pgReadyRes.status === 0
            ? pgReadyRes.stdout.trim()
            : null,
    },
  };

  const missing = Object.entries(checks)
    .filter(([, entry]) => !entry.ok)
    .map(([name]) => name);

  return {
    checks,
    missing,
    installHint: bareMetalInstallHints(platform, osReleaseText),
  };
}

/**
 * Auto-detects container runtime in strict priority order:
 *   1. docker + docker compose (verifies daemon reachable via `docker info`)
 *   2. podman + (podman compose | podman-compose) (rootless-ready)
 *   3. nerdctl + nerdctl compose
 *   4. bare-metal fallback
 */
export function detectRuntime(deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const diagnostics = [];

  // 1. Docker + Docker Compose v2
  const dockerVersion = exec('docker', ['--version']);
  if (dockerVersion.status === 0) {
    const dockerCompose = exec('docker', ['compose', 'version']);
    if (dockerCompose.status === 0) {
      const dockerInfo = exec('docker', ['info', '--format', '{{.ServerVersion}}']);
      if (dockerInfo.status === 0) {
        const rootless = /rootless/i.test(dockerInfo.stdout + dockerInfo.stderr);
        return {
          mode: 'docker',
          binary: 'docker',
          composeBinary: 'docker',
          composeArgs: ['compose'],
          rootless,
          version: dockerVersion.stdout.trim(),
          composeVersion: dockerCompose.stdout.trim(),
          diagnostics,
        };
      }
      diagnostics.push({
        runtime: 'docker',
        status: 'warn',
        detail: 'Docker CLI and Compose found, but the Docker daemon is not reachable.',
      });
    } else {
      diagnostics.push({
        runtime: 'docker',
        status: 'warn',
        detail: 'Docker CLI found, but docker compose v2 plugin is unavailable.',
      });
    }
  }

  // 2. Podman + (podman compose | podman-compose)
  const podmanVersion = exec('podman', ['--version']);
  if (podmanVersion.status === 0) {
    const podmanInfo = exec('podman', ['info']);
    if (podmanInfo.status === 0) {
      const rootless = /rootless:\s*true/i.test(podmanInfo.stdout) || process.getuid?.() !== 0;
      const podmanCompose = exec('podman', ['compose', 'version']);
      if (podmanCompose.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman',
          composeArgs: ['compose'],
          rootless,
          version: podmanVersion.stdout.trim(),
          composeVersion: podmanCompose.stdout.trim(),
          diagnostics,
        };
      }
      const standalonePodmanCompose = exec('podman-compose', ['--version']);
      if (standalonePodmanCompose.status === 0) {
        return {
          mode: 'podman',
          binary: 'podman',
          composeBinary: 'podman-compose',
          composeArgs: [],
          rootless,
          version: podmanVersion.stdout.trim(),
          composeVersion: standalonePodmanCompose.stdout.trim(),
          diagnostics,
        };
      }
      diagnostics.push({
        runtime: 'podman',
        status: 'warn',
        detail: 'Podman is reachable, but neither podman compose nor podman-compose is available.',
      });
    } else {
      diagnostics.push({
        runtime: 'podman',
        status: 'warn',
        detail: 'Podman CLI found, but podman info failed (machine may be stopped).',
      });
    }
  }

  // 3. nerdctl + nerdctl compose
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
        version: nerdctlVersion.stdout.trim(),
        composeVersion: nerdctlCompose.stdout.trim(),
        diagnostics,
      };
    }
    diagnostics.push({
      runtime: 'nerdctl',
      status: 'warn',
      detail: 'nerdctl found, but containerd or nerdctl compose is not reachable.',
    });
  }

  // 4. Bare-metal fallback
  const bareMetal = detectBareMetalPrerequisites(deps);
  return {
    mode: 'bare-metal',
    binary: null,
    composeBinary: null,
    composeArgs: [],
    rootless: true,
    version: bareMetal.checks.node24.version || '',
    composeVersion: '',
    diagnostics,
    bareMetal,
  };
}

export function runtimeSpecForMode(mode, detected, deps = {}) {
  if (mode === detected.mode) return detected;
  if (mode === 'bare-metal') {
    return {
      mode: 'bare-metal',
      binary: null,
      composeBinary: null,
      composeArgs: [],
      rootless: true,
      version: '',
      composeVersion: '',
      diagnostics: detected.diagnostics,
      bareMetal: detectBareMetalPrerequisites(deps),
    };
  }
  const exec = deps.exec ?? defaultExecSync;
  if (mode === 'podman') {
    const podmanCompose = exec('podman', ['compose', 'version']);
    if (podmanCompose.status !== 0 && exec('podman-compose', ['--version']).status === 0) {
      return {
        mode: 'podman',
        binary: 'podman',
        composeBinary: 'podman-compose',
        composeArgs: [],
        rootless: true,
        version: '',
        composeVersion: '',
        diagnostics: detected.diagnostics,
      };
    }
  }
  return {
    mode,
    binary: mode,
    composeBinary: mode,
    composeArgs: ['compose'],
    rootless: mode !== 'docker',
    version: '',
    composeVersion: '',
    diagnostics: detected.diagnostics,
  };
}

function createFormatter(stdout, env = process.env) {
  const useColor =
    !env.NO_COLOR &&
    env.TERM !== 'dumb' &&
    Boolean(stdout && typeof stdout.isTTY === 'boolean' && stdout.isTTY);
  const wrap = (code, text) => (useColor ? `\x1b[${code}m${text}\x1b[0m` : text);
  return {
    useColor,
    bold: (t) => wrap('1', t),
    dim: (t) => wrap('2', t),
    signal: (t) => (useColor ? `\x1b[38;5;209m${t}\x1b[0m` : t),
    pass: (t) => wrap('32', t),
    warn: (t) => wrap('33', t),
    fail: (t) => wrap('31', t),
    pill(status, label) {
      const text = `[${label ?? status}]`;
      if (status === 'pass') return this.pass(text);
      if (status === 'warn') return this.warn(text);
      if (status === 'fail') return this.fail(text);
      return this.dim(text);
    },
  };
}

/**
 * Creates a clean line/secret prompt reader supporting both real TTYs (with raw-mode
 * masked input for secrets that NEVER echoes plaintext) and scripted streams in tests.
 */
export function createPrompter(input, output) {
  const isTTY = Boolean(input && input.isTTY);
  let buffer = '';
  let closed = false;
  const waiters = [];

  const flush = () => {
    while (waiters.length > 0) {
      const newlineIdx = buffer.indexOf('\n');
      if (newlineIdx >= 0) {
        const line = buffer.slice(0, newlineIdx).replace(/\r$/, '');
        buffer = buffer.slice(newlineIdx + 1);
        const resolveWaiter = waiters.shift();
        resolveWaiter(line);
      } else if (closed) {
        const line = buffer.replace(/\r$/, '');
        buffer = '';
        const resolveWaiter = waiters.shift();
        resolveWaiter(line);
      } else {
        break;
      }
    }
  };

  let rawSecretMode = false;
  const onData = (chunk) => {
    if (rawSecretMode) return;
    buffer += typeof chunk === 'string' ? chunk : chunk.toString('utf8');
    flush();
  };
  const onEnd = () => {
    closed = true;
    flush();
  };

  if (input && !isTTY) {
    input.setEncoding?.('utf8');
    input.on('data', onData);
    input.on('end', onEnd);
    input.resume?.();
  }

  async function readLineRaw() {
    if (!input) return '';
    if (!isTTY) {
      return new Promise((resolvePromise) => {
        waiters.push(resolvePromise);
        flush();
      });
    }
    return new Promise((resolvePromise, rejectPromise) => {
      let line = '';
      const cleanup = () => {
        input.off('data', handleChunk);
        input.off('end', handleEnd);
        input.pause?.();
      };
      const handleEnd = () => {
        cleanup();
        resolvePromise(line.replace(/\r$/, ''));
      };
      const handleChunk = (chunk) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        if (text.includes('\x03')) {
          cleanup();
          rejectPromise(new WizardError('cancelled', 'Setup cancelled by user.'));
          return;
        }
        line += text;
        const idx = line.indexOf('\n');
        if (idx >= 0) {
          cleanup();
          resolvePromise(line.slice(0, idx).replace(/\r$/, ''));
        }
      };
      input.on('data', handleChunk);
      input.on('end', handleEnd);
      input.resume?.();
    });
  }

  async function ask(question, defaultValue = '') {
    const suffix = defaultValue !== '' ? ` [${defaultValue}]` : '';
    output.write(`${question}${suffix}: `);
    const answer = (await readLineRaw()).trim();
    return answer === '' ? defaultValue : answer;
  }

  async function confirm(question, defaultYes = false) {
    const hint = defaultYes ? '[Y/n]' : '[y/N]';
    for (;;) {
      output.write(`${question} ${hint}: `);
      const raw = (await readLineRaw()).trim().toLowerCase();
      if (raw === '') return defaultYes;
      if (raw === 'y' || raw === 'yes') return true;
      if (raw === 'n' || raw === 'no') return false;
      output.write('  Enter y or n.\n');
    }
  }

  async function askSecret(question) {
    output.write(`${question} (hidden input): `);
    if (!input) return '';
    if (!isTTY || typeof input.setRawMode !== 'function') {
      const line = (await readLineRaw()).trim();
      output.write(line ? '[entered]\n' : '[skipped]\n');
      return line;
    }

    rawSecretMode = true;
    input.setRawMode(true);
    input.resume?.();
    return new Promise((resolvePromise, rejectPromise) => {
      let value = '';
      const cleanup = () => {
        input.off('data', handleRaw);
        try {
          input.setRawMode(false);
        } catch {
          // Ignore terminal teardown errors.
        }
        input.pause?.();
        rawSecretMode = false;
      };
      const handleRaw = (chunk) => {
        const text = typeof chunk === 'string' ? chunk : chunk.toString('utf8');
        for (const ch of text) {
          if (ch === '\x03') {
            cleanup();
            output.write('\n');
            rejectPromise(new WizardError('cancelled', 'Setup cancelled by user.'));
            return;
          }
          if (ch === '\r' || ch === '\n') {
            cleanup();
            output.write('\n');
            resolvePromise(value.trim());
            return;
          }
          if (ch === '\x7f' || ch === '\b') {
            if (value.length > 0) {
              value = value.slice(0, -1);
              output.write('\b \b');
            }
            continue;
          }
          if (ch >= ' ' && ch <= '~') {
            value += ch;
            output.write('*');
          }
        }
      };
      input.on('data', handleRaw);
    });
  }

  function close() {
    if (input && !isTTY) {
      input.off('data', onData);
      input.off('end', onEnd);
    }
  }

  return { ask, confirm, askSecret, close };
}

/**
 * Atomically creates a new file with strict permissions without following symlinks
 * and without ever overwriting an existing file. Returns 'created' or 'preserved'.
 */
export function writeProtectedFileOnce(filePath, content, mode) {
  const existing = lstatSync(filePath, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isFile()) {
      throw new WizardError(
        'unsafe_path',
        `Existing path ${filePath} is not a regular file. Refusing to modify it.`
      );
    }
    return 'preserved';
  }
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(filePath)}.${randomUUID()}.tmp`);
  const createMode = mode === 0o400 ? 0o600 : mode;
  const fd = openSync(tempPath, 'wx', createMode);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(fd, createMode);
      writeFileSync(fd, content, 'utf8');
      if (process.platform !== 'win32' && mode !== createMode) fchmodSync(fd, mode);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    try {
      linkSync(tempPath, filePath);
      return 'created';
    } catch (error) {
      if (error?.code === 'EEXIST') return 'preserved';
      throw error;
    }
  } finally {
    try {
      unlinkSync(tempPath);
    } catch {
      // Temp file cleanup best-effort.
    }
  }
}

export function writeFileAtomic(filePath, content, mode = 0o600) {
  const existing = lstatSync(filePath, { throwIfNoEntry: false });
  if (existing && !existing.isFile()) {
    throw new WizardError(
      'unsafe_path',
      `Existing path ${filePath} is not a regular file. Refusing to modify it.`
    );
  }
  const dir = dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(filePath)}.${randomUUID()}.tmp`);
  const createMode = mode === 0o400 ? 0o600 : mode;
  const fd = openSync(tempPath, 'wx', createMode);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(fd, createMode);
      writeFileSync(fd, content, 'utf8');
      if (process.platform !== 'win32' && mode !== createMode) fchmodSync(fd, mode);
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tempPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tempPath);
    } catch {
      // Ignore cleanup failure.
    }
    throw error;
  }
}

function copySecretFileOnce(sourcePath, destPath) {
  const existing = lstatSync(destPath, { throwIfNoEntry: false });
  if (existing) {
    if (!existing.isFile()) {
      throw new WizardError('unsafe_path', `Existing path ${destPath} is not a regular file.`);
    }
    return 'preserved';
  }
  let rawBytes;
  let srcFd = -1;
  try {
    srcFd = openSync(sourcePath, 'r');
    const srcStat = fstatSync(srcFd);
    if (!srcStat.isFile() || srcStat.size === 0 || srcStat.size > 64 * 1024) {
      throw new WizardError(
        'invalid_secret_file',
        `Secret file ${sourcePath} is missing, empty, or larger than 64 KiB.`
      );
    }
    rawBytes = readFileSync(srcFd);
  } catch (error) {
    if (error instanceof WizardError) throw error;
    throw new WizardError(
      'invalid_secret_file',
      `Secret file ${sourcePath} is missing, unreadable, or larger than 64 KiB.`
    );
  } finally {
    if (srcFd >= 0) closeSync(srcFd);
  }
  const dir = dirname(destPath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tempPath = join(dir, `.${basename(destPath)}.${randomUUID()}.tmp`);
  const dstFd = openSync(tempPath, 'wx', 0o600);
  try {
    try {
      if (process.platform !== 'win32') fchmodSync(dstFd, 0o600);
      writeFileSync(dstFd, rawBytes);
      if (process.platform !== 'win32') fchmodSync(dstFd, 0o400);
      fsyncSync(dstFd);
    } finally {
      closeSync(dstFd);
    }
    linkSync(tempPath, destPath);
    return 'created';
  } catch (error) {
    if (error?.code === 'EEXIST') return 'preserved';
    throw error;
  } finally {
    rawBytes.fill(0);
    try {
      unlinkSync(tempPath);
    } catch {
      // Ignore cleanup failure.
    }
  }
}

function yamlQuote(value) {
  return JSON.stringify(String(value));
}

function envLine(key, value) {
  const safe = assertSingleLine(String(value ?? ''), key);
  return `${key}=${safe}`;
}

export function normalizeCloudflareTeamIssuer(raw) {
  const trimmed = assertSingleLine(raw, 'Cloudflare Access team').replace(/\/+$/, '');
  if (!trimmed) {
    throw new WizardError('invalid_access', 'Enter your Cloudflare Access team domain.');
  }
  if (/^https:\/\//i.test(trimmed)) {
    return validateHttpsOrigin(trimmed, 'PANOPTES_ACCESS_ISSUER');
  }
  const domain = trimmed.includes('.') ? trimmed : `${trimmed}.cloudflareaccess.com`;
  return validateHttpsOrigin(`https://${domain}`, 'PANOPTES_ACCESS_ISSUER');
}

export function renderDotEnv(plan) {
  const composeFiles = ['docker-compose.yml'];
  if (plan.access.mode === 'cloudflare-access') composeFiles.push('compose.access.yaml');
  composeFiles.push('compose.local.yaml');

  const lines = [
    '# Generated by Panoptes setup wizard. Keep this file private (mode 0600).',
    '# Never place LLM API keys, host vault encryption keys, or OIDC client secrets here.',
    envLine('COMPOSE_PROJECT_NAME', plan.projectName),
    envLine('COMPOSE_FILE', composeFiles.join(':')),
  ];
  if (plan.scanner.enabled) {
    lines.push(envLine('COMPOSE_PROFILES', 'scanner'));
  }
  lines.push(
    envLine('PANOPTES_IMAGE_TAG', plan.channel),
    envLine('PANOPTES_PORT', String(plan.port)),
    envLine('PANOPTES_CLIENT_PORT', String(plan.clientPort)),
    envLine('PANOPTES_DB_PORT', String(plan.dbPort)),
    envLine('PANOPTES_DB_NAME', plan.dbName),
    envLine('POSTGRES_PASSWORD', plan.secrets.postgresPassword),
    envLine('PANOPTES_APP_DB_PASSWORD', plan.secrets.appDbPassword),
    envLine('PANOPTES_SCANNER_DB_PASSWORD', plan.secrets.scannerDbPassword),
    '',
    '# Loopback URLs for host CLI tools and bare-metal processes.',
    envLine(
      'DATABASE_URL',
      `postgresql://postgres:${plan.secrets.postgresPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine(
      'PANOPTES_APP_DATABASE_URL',
      `postgresql://panoptes_app:${plan.secrets.appDbPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine(
      'PANOPTES_SCANNER_DATABASE_URL',
      `postgresql://panoptes_scanner:${plan.secrets.scannerDbPassword}@127.0.0.1:${plan.dbPort}/${plan.dbName}`
    ),
    envLine('PANOPTES_PUBLIC_URL', plan.publicUrl),
    envLine('PANOPTES_INVESTIGATOR_ORIGIN', plan.publicUrl),
    '',
    '# Product usage sharing starts off by default.',
    'PANOPTES_USAGE_ENABLED=false',
    'PANOPTES_POSTHOG_HOST=',
    'PANOPTES_POSTHOG_KEY=',
    'PANOPTES_POSTHOG_FINGERPRINT=',
    envLine('PANOPTES_USAGE_SECRET', plan.secrets.usageSecret)
  );

  if (plan.demo) {
    lines.push('', '# Interactive Demo Sandbox synthetic seed flag.', 'PANOPTES_DEMO_SEED=true');
  }

  if (plan.access.mode === 'cloudflare-access') {
    lines.push(
      '',
      '# Cloudflare Access Zero Trust settings (used with compose.access.yaml).',
      envLine('PANOPTES_ACCESS_ORIGIN', plan.publicUrl),
      envLine('PANOPTES_ACCESS_ISSUER', plan.access.cfIssuer),
      envLine('PANOPTES_ACCESS_AUDIENCE', plan.access.cfAud),
      envLine('PANOPTES_ACCESS_EMAILS', plan.access.cfEmails),
      envLine('PANOPTES_CLOUDFLARE_ACCESS_TEAM', plan.access.cfTeam),
      envLine('PANOPTES_CLOUDFLARE_ACCESS_AUD', plan.access.cfAud)
    );
  } else if (plan.access.mode === 'oidc') {
    lines.push(
      '',
      '# Standard OIDC SSO settings (client secret stored strictly in secrets/oidc-client-secret.private).',
      'PANOPTES_OIDC_ENABLED=true',
      envLine('PANOPTES_OIDC_ISSUER', plan.access.oidcIssuer),
      envLine('PANOPTES_OIDC_CLIENT_ID', plan.access.oidcClientId),
      envLine('PANOPTES_OIDC_LABEL', plan.access.oidcLabel || 'SSO')
    );
    if (plan.access.oidcAllowedDomains) {
      lines.push(envLine('PANOPTES_OIDC_ALLOWED_DOMAINS', plan.access.oidcAllowedDomains));
    }
    if (plan.access.oidcAllowedEmails) {
      lines.push(envLine('PANOPTES_OIDC_ALLOWED_EMAILS', plan.access.oidcAllowedEmails));
    }
    if (plan.mode === 'bare-metal') {
      lines.push(
        envLine(
          'PANOPTES_OIDC_CLIENT_SECRET_FILE',
          join(plan.installDir, 'secrets', 'oidc-client-secret.private')
        )
      );
    }
  }

  if (plan.mode === 'bare-metal') {
    lines.push(
      '',
      '# Bare-metal file paths to 0400 secret files (never raw key material).',
      envLine(
        'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE',
        join(plan.installDir, 'secrets', 'model-key-encryption.private')
      )
    );
    if (plan.ai.provider !== 'none' && plan.ai.provider !== 'ollama' && plan.ai.hasKeyFile) {
      lines.push(
        envLine(
          PROVIDER_KEY_FILE_ENV[plan.ai.provider],
          join(plan.installDir, 'secrets', `${plan.ai.provider}.key`)
        )
      );
    }
    if (plan.ai.provider === 'ollama') {
      lines.push(envLine('PANOPTES_OLLAMA_BASE_URL', plan.ai.ollamaUrl));
      if (plan.ai.hasKeyFile) {
        lines.push(
          envLine('PANOPTES_OLLAMA_KEY_FILE', join(plan.installDir, 'secrets', 'ollama.key'))
        );
      }
    }
  } else {
    lines.push(
      '',
      '# Server-side secret file paths are mounted via compose.local.yaml under /run/secrets/.',
      'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE='
    );
  }

  lines.push('');
  return lines.join('\n');
}

export function renderScannerEnv(plan) {
  const nucleiEnabled = Boolean(plan.scanner.nucleiPassive && plan.scanner.nucleiHosts.length > 0);
  const lines = [
    '# Generated by Panoptes setup wizard (mode 0600).',
    '# Full 10-engine defensive scanner settings. Passive Nuclei stays off unless explicitly opted in.',
    'PANOPTES_SCANNER_INVENTORY_ENABLED=true',
    'PANOPTES_SCANNER_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_INTEL_ENABLED=true',
    'PANOPTES_SCANNER_SUPPLY_ENABLED=true',
    'PANOPTES_SCANNER_IMAGES_ENABLED=true',
    'PANOPTES_SCANNER_CODE_ENABLED=true',
    'PANOPTES_SCANNER_TRIVY_ENABLED=true',
    'PANOPTES_SCANNER_KINGFISHER_ENABLED=true',
    'PANOPTES_SCANNER_SYFT_ENABLED=true',
    'PANOPTES_SCANNER_OSV_ENABLED=true',
    'PANOPTES_SCANNER_ZIZMOR_ENABLED=true',
    'PANOPTES_SCANNER_ACTIONLINT_ENABLED=true',
    'PANOPTES_SCANNER_PQC_ENABLED=true',
    'PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_K8S_POSTURE_ENABLED=true',
    'PANOPTES_SCANNER_HOST_CIS_ENABLED=true',
    `PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED=${nucleiEnabled ? 'true' : 'false'}`,
    envLine(
      'PANOPTES_SCANNER_NUCLEI_HOSTS',
      nucleiEnabled ? plan.scanner.nucleiHosts.join(',') : ''
    ),
  ];

  const driftHosts = plan.providers.hostedDriftHosts ?? [];
  if (driftHosts.length > 0) {
    lines.push(
      'PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED=true',
      envLine('PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS', driftHosts.join(','))
    );
  }

  if (plan.mode === 'bare-metal') {
    if (plan.providers.githubTokenFile) {
      lines.push(
        envLine(
          'PANOPTES_SCANNER_GITHUB_TOKEN_FILE',
          join(plan.installDir, 'secrets', 'scanner-github-token.private')
        )
      );
    }
    if (plan.providers.awsCredsFile) {
      lines.push(
        envLine('PANOPTES_AWS_CREDS_FILE', join(plan.installDir, 'secrets', 'aws-creds.json'))
      );
    }
    if (plan.providers.gcpSaFile) {
      lines.push(envLine('PANOPTES_GCP_SA_FILE', join(plan.installDir, 'secrets', 'gcp-sa.json')));
    }
    if (plan.providers.azureCredsFile) {
      lines.push(
        envLine('PANOPTES_AZURE_CREDS_FILE', join(plan.installDir, 'secrets', 'azure-creds.json'))
      );
    }
  }

  lines.push('');
  return lines.join('\n');
}

export function renderWorkerEnv(plan) {
  const entries = Object.entries(plan.providers.workerEnv);
  if (entries.length === 0) return '';
  const lines = [
    '# Generated by Panoptes setup wizard (mode 0600).',
    '# Worker-only read-only provider collectors and optional alert webhook settings.',
  ];
  for (const [key, value] of entries) {
    lines.push(envLine(key, value));
  }
  lines.push('');
  return lines.join('\n');
}

export function renderComposeLocalYaml(plan) {
  const secretsBlock = {
    model_key_encryption_key: './secrets/model-key-encryption.private',
  };

  const apiEnv = {
    PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
  };
  const apiSecrets = [
    { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
  ];

  if (plan.demo) {
    apiEnv.PANOPTES_DEMO_SEED = 'true';
  }
  if (plan.access.mode === 'oidc') {
    apiEnv.PANOPTES_OIDC_ENABLED = 'true';
    apiEnv.PANOPTES_OIDC_ISSUER = plan.access.oidcIssuer;
    apiEnv.PANOPTES_OIDC_CLIENT_ID = plan.access.oidcClientId;
    apiEnv.PANOPTES_OIDC_LABEL = plan.access.oidcLabel || 'SSO';
    if (plan.access.oidcAllowedDomains) {
      apiEnv.PANOPTES_OIDC_ALLOWED_DOMAINS = plan.access.oidcAllowedDomains;
    }
    if (plan.access.oidcAllowedEmails) {
      apiEnv.PANOPTES_OIDC_ALLOWED_EMAILS = plan.access.oidcAllowedEmails;
    }
    if (plan.access.hasOidcSecret) {
      secretsBlock.oidc_client_secret = './secrets/oidc-client-secret.private';
      apiEnv.PANOPTES_OIDC_CLIENT_SECRET_FILE = '/run/secrets/oidc_client_secret';
      apiSecrets.push({ source: 'oidc_client_secret', target: '/run/secrets/oidc_client_secret' });
    }
  }

  const workerEnv = {
    PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
  };
  const workerSecrets = [
    { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
  ];

  if (plan.ai.provider !== 'none') {
    if (plan.ai.provider === 'ollama') {
      workerEnv.PANOPTES_OLLAMA_BASE_URL = plan.ai.ollamaUrl;
    }
    if (plan.ai.hasKeyFile) {
      const secretKey = `${plan.ai.provider}_key`;
      secretsBlock[secretKey] = `./secrets/${plan.ai.provider}.key`;
      workerEnv[PROVIDER_KEY_FILE_ENV[plan.ai.provider]] = `/run/secrets/${secretKey}`;
      workerSecrets.push({ source: secretKey, target: `/run/secrets/${secretKey}` });
    }
  }

  if (plan.providers.gcpSaFile) {
    secretsBlock.gcp_sa = './secrets/gcp-sa.json';
    workerSecrets.push({ source: 'gcp_sa', target: '/run/secrets/gcp_sa' });
  }
  if (plan.providers.googleWorkspaceSaFile) {
    secretsBlock.google_workspace_sa = './secrets/google-workspace-sa.json';
    workerSecrets.push({
      source: 'google_workspace_sa',
      target: '/run/secrets/google_workspace_sa',
    });
  }

  const lines = [
    '# Host-local Panoptes overlay generated by scripts/install-wizard.mjs (mode 0600).',
    '# Preserved across updates by scripts/autoupdate.mjs.',
    'services:',
    '  migrate:',
    '    environment:',
    '      PANOPTES_SCANNER_DB_PASSWORD: ${PANOPTES_SCANNER_DB_PASSWORD:-}',
    '  api:',
    '    environment:',
  ];
  for (const [key, value] of Object.entries(apiEnv)) {
    lines.push(`      ${key}: ${yamlQuote(value)}`);
  }
  lines.push('    secrets:');
  for (const sec of apiSecrets) {
    lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
  }

  lines.push('  worker:', '    environment:');
  for (const [key, value] of Object.entries(workerEnv)) {
    lines.push(`      ${key}: ${yamlQuote(value)}`);
  }
  if (plan.providers.hasWorkerEnv) {
    lines.push('    env_file:', '      - ./worker.env');
  }
  lines.push('    secrets:');
  for (const sec of workerSecrets) {
    lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
  }

  if (plan.scanner.enabled) {
    const scannerEnv = {
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
    };
    const scannerSecrets = [
      { source: 'model_key_encryption_key', target: '/run/secrets/model_key_encryption_key' },
    ];
    if (plan.ai.provider === 'openrouter' && plan.ai.hasKeyFile) {
      scannerEnv.PANOPTES_OPENROUTER_KEY_FILE = '/run/secrets/openrouter_key';
      scannerSecrets.push({ source: 'openrouter_key', target: '/run/secrets/openrouter_key' });
    }
    if (plan.providers.githubTokenFile) {
      secretsBlock.scanner_github_token = './secrets/scanner-github-token.private';
      scannerEnv.PANOPTES_SCANNER_GITHUB_TOKEN_FILE = '/run/secrets/scanner_github_token';
      scannerSecrets.push({
        source: 'scanner_github_token',
        target: '/run/secrets/scanner_github_token',
      });
    }
    if (plan.providers.awsCredsFile) {
      secretsBlock.aws_creds = './secrets/aws-creds.json';
      scannerEnv.PANOPTES_AWS_CREDS_FILE = '/run/secrets/aws_creds';
      scannerSecrets.push({ source: 'aws_creds', target: '/run/secrets/aws_creds' });
    }
    if (plan.providers.gcpSaFile) {
      secretsBlock.gcp_sa = './secrets/gcp-sa.json';
      scannerEnv.PANOPTES_GCP_SA_FILE = '/run/secrets/gcp_sa';
      scannerSecrets.push({ source: 'gcp_sa', target: '/run/secrets/gcp_sa' });
    }
    if (plan.providers.azureCredsFile) {
      secretsBlock.azure_creds = './secrets/azure-creds.json';
      scannerEnv.PANOPTES_AZURE_CREDS_FILE = '/run/secrets/azure_creds';
      scannerSecrets.push({ source: 'azure_creds', target: '/run/secrets/azure_creds' });
    }

    lines.push('  scanner:', '    environment:');
    lines.push(
      '      PANOPTES_SCANNER_DATABASE_URL: postgresql://panoptes_scanner:${PANOPTES_SCANNER_DB_PASSWORD}@db:5432/${PANOPTES_DB_NAME:-panoptes}'
    );
    for (const [key, value] of Object.entries(scannerEnv)) {
      lines.push(`      ${key}: ${yamlQuote(value)}`);
    }
    lines.push('    env_file:', '      - ./scanner.env');
    lines.push('    secrets:');
    for (const sec of scannerSecrets) {
      lines.push(`      - source: ${sec.source}`, `        target: ${sec.target}`);
    }
  }

  lines.push('secrets:');
  for (const [name, filePath] of Object.entries(secretsBlock)) {
    lines.push(`  ${name}:`, `    file: ${yamlQuote(filePath)}`);
  }
  lines.push('');
  return lines.join('\n');
}

function xmlEscape(value) {
  return String(value)
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&apos;');
}

export function renderLinuxAutoupdateUnits({
  installDir,
  channel,
  port,
  nodePath = '/usr/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeChannel = assertSingleLine(channel, 'channel');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const service = [
    '[Unit]',
    'Description=Panoptes verified GHCR container auto-updater',
    `Documentation=${REPO_URL}/blob/main/docs/auto-updates.md`,
    'After=network-online.target',
    'Wants=network-online.target',
    '',
    '[Service]',
    'Type=oneshot',
    `WorkingDirectory=${safeDir}`,
    `Environment=PANOPTES_AUTOUPDATE_CHANNEL=${safeChannel}`,
    `Environment=PANOPTES_AUTOUPDATE_STATE_DIR=${safeDir}/backups/autoupdate`,
    `Environment=PANOPTES_AUTOUPDATE_BACKUP_DIR=${safeDir}/backups/autoupdate`,
    `Environment=PANOPTES_AUTOUPDATE_LOCK_FILE=${safeDir}/backups/autoupdate/panoptes-autoupdate.lock`,
    `Environment=PANOPTES_AUTOUPDATE_HEALTH_URL=http://127.0.0.1:${port}/healthz`,
    `EnvironmentFile=-${safeDir}/.env`,
    `EnvironmentFile=-${safeDir}/autoupdate.env`,
    `ExecStart=${safeNode} ${safeDir}/scripts/autoupdate.mjs --compose-dir ${safeDir} --channel ${safeChannel} --health-url http://127.0.0.1:${port}/healthz --json`,
    'TimeoutStartSec=600',
    'UMask=0077',
    'NoNewPrivileges=yes',
    'PrivateTmp=yes',
    'StandardOutput=journal',
    'StandardError=journal',
    'SyslogIdentifier=panoptes-autoupdate',
    '',
  ].join('\n');

  const timer = [
    '[Unit]',
    'Description=Check for verified Panoptes updates every 15 minutes',
    `Documentation=${REPO_URL}/blob/main/docs/auto-updates.md`,
    '',
    '[Timer]',
    'OnBootSec=3min',
    'OnUnitActiveSec=15min',
    'RandomizedDelaySec=120',
    'AccuracySec=30s',
    'Persistent=true',
    'Unit=panoptes-autoupdate.service',
    '',
    '[Install]',
    'WantedBy=timers.target',
    '',
  ].join('\n');

  return { service, timer };
}

export function renderLinuxBackupUnits({
  installDir,
  retainDays = DEFAULT_BACKUP_RETAIN_DAYS,
  nodePath = '/usr/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const service = [
    '[Unit]',
    'Description=Panoptes daily verified local database backup',
    `Documentation=${REPO_URL}/blob/main/docs/recovery.md`,
    '',
    '[Service]',
    'Type=oneshot',
    `WorkingDirectory=${safeDir}`,
    `EnvironmentFile=-${safeDir}/.env`,
    `ExecStart=${safeNode} ${safeDir}/scripts/install-wizard.mjs --run-daily-backup --dir ${safeDir} --retain-days ${retainDays}`,
    'TimeoutStartSec=300',
    'UMask=0077',
    'NoNewPrivileges=yes',
    'PrivateTmp=yes',
    'StandardOutput=journal',
    'StandardError=journal',
    'SyslogIdentifier=panoptes-backup',
    '',
  ].join('\n');

  const timer = [
    '[Unit]',
    'Description=Run Panoptes daily local database backup',
    `Documentation=${REPO_URL}/blob/main/docs/recovery.md`,
    '',
    '[Timer]',
    'OnCalendar=daily',
    'RandomizedDelaySec=600',
    'Persistent=true',
    'Unit=panoptes-backup.service',
    '',
    '[Install]',
    'WantedBy=timers.target',
    '',
  ].join('\n');

  return { service, timer };
}

export function renderMacLaunchAgentAutoupdate({
  installDir,
  channel,
  port,
  nodePath = '/opt/homebrew/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeChannel = assertSingleLine(channel, 'channel');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  const healthUrl = `http://127.0.0.1:${port}/healthz`;
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    '  <string>io.eventools.panoptes.autoupdate</string>',
    '  <key>WorkingDirectory</key>',
    `  <string>${xmlEscape(safeDir)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(safeNode)}</string>`,
    `    <string>${xmlEscape(join(safeDir, 'scripts', 'autoupdate.mjs'))}</string>`,
    '    <string>--compose-dir</string>',
    `    <string>${xmlEscape(safeDir)}</string>`,
    '    <string>--channel</string>',
    `    <string>${xmlEscape(safeChannel)}</string>`,
    '    <string>--health-url</string>',
    `    <string>${xmlEscape(healthUrl)}</string>`,
    '    <string>--json</string>',
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    '    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>',
    '    <key>PANOPTES_AUTOUPDATE_CHANNEL</key>',
    `    <string>${xmlEscape(safeChannel)}</string>`,
    '  </dict>',
    '  <key>StartInterval</key>',
    '  <integer>900</integer>',
    '  <key>RunAtLoad</key>',
    '  <false/>',
    '  <key>Umask</key>',
    '  <integer>63</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'autoupdate.log'))}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'autoupdate.err.log'))}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

export function renderMacLaunchAgentBackup({
  installDir,
  retainDays = DEFAULT_BACKUP_RETAIN_DAYS,
  nodePath = '/opt/homebrew/bin/node',
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
    '<plist version="1.0">',
    '<dict>',
    '  <key>Label</key>',
    '  <string>io.eventools.panoptes.backup</string>',
    '  <key>WorkingDirectory</key>',
    `  <string>${xmlEscape(safeDir)}</string>`,
    '  <key>ProgramArguments</key>',
    '  <array>',
    `    <string>${xmlEscape(safeNode)}</string>`,
    `    <string>${xmlEscape(join(safeDir, 'scripts', 'install-wizard.mjs'))}</string>`,
    '    <string>--run-daily-backup</string>',
    '    <string>--dir</string>',
    `    <string>${xmlEscape(safeDir)}</string>`,
    '    <string>--retain-days</string>',
    `    <string>${xmlEscape(String(retainDays))}</string>`,
    '  </array>',
    '  <key>EnvironmentVariables</key>',
    '  <dict>',
    '    <key>PATH</key>',
    '    <string>/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin</string>',
    '  </dict>',
    '  <key>StartCalendarInterval</key>',
    '  <dict>',
    '    <key>Hour</key>',
    '    <integer>3</integer>',
    '    <key>Minute</key>',
    '    <integer>15</integer>',
    '  </dict>',
    '  <key>Umask</key>',
    '  <integer>63</integer>',
    '  <key>StandardOutPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'backup.log'))}</string>`,
    '  <key>StandardErrorPath</key>',
    `  <string>${xmlEscape(join(safeDir, 'logs', 'backup.err.log'))}</string>`,
    '</dict>',
    '</plist>',
    '',
  ].join('\n');
}

export function renderBareMetalServiceTemplates({
  installDir,
  platform = process.platform,
  nodePath = process.execPath,
  includeScanner = false,
}) {
  const safeDir = assertSingleLine(installDir, 'installDir');
  const safeNode = assertSingleLine(nodePath, 'nodePath');
  if (platform === 'darwin') {
    const plist = (role, label, entryRel, extraEnv = {}) => {
      const envEntries = Object.entries({
        PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin',
        NODE_ENV: 'production',
        ...extraEnv,
      })
        .map(([k, v]) => `    <key>${xmlEscape(k)}</key>\n    <string>${xmlEscape(v)}</string>`)
        .join('\n');
      return [
        '<?xml version="1.0" encoding="UTF-8"?>',
        '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">',
        '<plist version="1.0">',
        '<dict>',
        '  <key>Label</key>',
        `  <string>${xmlEscape(label)}</string>`,
        '  <key>WorkingDirectory</key>',
        `  <string>${xmlEscape(safeDir)}</string>`,
        '  <key>ProgramArguments</key>',
        '  <array>',
        `    <string>${xmlEscape(safeNode)}</string>`,
        `    <string>--env-file=${xmlEscape(join(safeDir, '.env'))}</string>`,
        `    <string>${xmlEscape(join(safeDir, entryRel))}</string>`,
        '  </array>',
        '  <key>EnvironmentVariables</key>',
        '  <dict>',
        envEntries,
        '  </dict>',
        '  <key>KeepAlive</key>',
        '  <true/>',
        '  <key>RunAtLoad</key>',
        '  <true/>',
        '  <key>Umask</key>',
        '  <integer>63</integer>',
        '  <key>StandardOutPath</key>',
        `  <string>${xmlEscape(join(safeDir, 'logs', `${role}.log`))}</string>`,
        '  <key>StandardErrorPath</key>',
        `  <string>${xmlEscape(join(safeDir, 'logs', `${role}.err.log`))}</string>`,
        '</dict>',
        '</plist>',
        '',
      ].join('\n');
    };
    const templates = {
      'io.eventools.panoptes.api.plist': plist(
        'api',
        'io.eventools.panoptes.api',
        'apps/api/dist/bin/main.js',
        { PANOPTES_SITE_DIR: join(safeDir, 'apps/site/dist'), PANOPTES_BIND: '127.0.0.1' }
      ),
      'io.eventools.panoptes.worker.plist': plist(
        'worker',
        'io.eventools.panoptes.worker',
        'apps/worker/dist/bin/main.js'
      ),
    };
    if (includeScanner) {
      templates['io.eventools.panoptes.scanner.plist'] = plist(
        'scanner',
        'io.eventools.panoptes.scanner',
        'apps/scanner/dist/bin/main.js'
      );
    }
    return templates;
  }

  const unit = (desc, entryRel, extraLines = []) =>
    [
      '[Unit]',
      `Description=${desc}`,
      'After=network-online.target postgresql.service',
      'Wants=network-online.target',
      '',
      '[Service]',
      'Type=simple',
      `WorkingDirectory=${safeDir}`,
      'Environment=NODE_ENV=production',
      `EnvironmentFile=${safeDir}/.env`,
      ...extraLines,
      `ExecStart=${safeNode} ${safeDir}/${entryRel}`,
      'Restart=on-failure',
      'RestartSec=5',
      'UMask=0077',
      'NoNewPrivileges=yes',
      'PrivateTmp=yes',
      '',
      '[Install]',
      'WantedBy=default.target',
      '',
    ].join('\n');

  const templates = {
    'panoptes-api.service': unit(
      'Panoptes API and web console (bare-metal)',
      'apps/api/dist/bin/main.js',
      [
        'Environment=PANOPTES_BIND=127.0.0.1',
        `Environment=PANOPTES_SITE_DIR=${safeDir}/apps/site/dist`,
      ]
    ),
    'panoptes-worker.service': unit(
      'Panoptes background worker (bare-metal)',
      'apps/worker/dist/bin/main.js',
      [`EnvironmentFile=-${safeDir}/worker.env`]
    ),
  };
  if (includeScanner) {
    templates['panoptes-scanner.service'] = unit(
      'Panoptes read-only scanner (bare-metal)',
      'apps/scanner/dist/bin/main.js',
      [`EnvironmentFile=-${safeDir}/scanner.env`]
    );
  }
  return templates;
}

export function renderReverseProxySnippet({ proxyType, publicUrl, port }) {
  const host = new URL(publicUrl).host;
  if (proxyType === 'nginx') {
    return [
      '# Nginx reverse proxy for Panoptes browser listener only (keep MCP/CLI port on loopback).',
      'server {',
      '    listen 443 ssl http2;',
      `    server_name ${host};`,
      '',
      '    location / {',
      `        proxy_pass http://127.0.0.1:${port};`,
      '        proxy_http_version 1.1;',
      '        proxy_set_header Host $host;',
      '        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;',
      '        proxy_set_header X-Forwarded-Proto $scheme;',
      '    }',
      '}',
    ].join('\n');
  }
  if (proxyType === 'traefik') {
    return [
      '# Traefik dynamic file provider snippet for Panoptes browser listener only.',
      'http:',
      '  routers:',
      '    panoptes:',
      `      rule: "Host(\`${host}\`)"`,
      '      entryPoints: [websecure]',
      '      tls: {}',
      '      service: panoptes-api',
      '  services:',
      '    panoptes-api:',
      '      loadBalancer:',
      '        servers:',
      `          - url: "http://127.0.0.1:${port}"`,
    ].join('\n');
  }
  return [
    '# Caddyfile snippet for Panoptes browser listener only (keep MCP/CLI port on loopback).',
    `${host} {`,
    `    reverse_proxy 127.0.0.1:${port}`,
    '}',
  ].join('\n');
}

export function renderMcpQuickstartConfig({ mcpUrl }) {
  const placeholder = '<PASTE_TOKEN_FROM_/tokens>';
  const payload = {
    note: 'Generate a least-privilege bearer token in Panoptes under /tokens and replace the placeholder below. Keep this file private (mode 0600).',
    endpoint: mcpUrl,
    claudeCode: {
      command: `claude mcp add --transport http panoptes ${mcpUrl} --header "Authorization: Bearer ${placeholder}"`,
      mcpServers: {
        panoptes: {
          type: 'http',
          url: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
    codex: {
      mcp_servers: {
        panoptes: {
          url: mcpUrl,
          bearer_token_env_var: 'PANOPTES_MCP_TOKEN',
        },
      },
    },
    cursor: {
      mcpServers: {
        panoptes: {
          url: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
    antigravity: {
      mcpServers: {
        panoptes: {
          serverUrl: mcpUrl,
          headers: {
            Authorization: `Bearer ${placeholder}`,
          },
        },
      },
    },
  };
  return JSON.stringify(payload, null, 2) + '\n';
}

export function runDailyBackup({ installDir, retainDays = DEFAULT_BACKUP_RETAIN_DAYS }, deps = {}) {
  const exec = deps.exec ?? defaultExecSync;
  const now = deps.now ?? (() => new Date());
  const backupScript = deps.backupScript ?? join(installDir, 'scripts', 'backup.mjs');
  const backupDir = join(installDir, 'backups', 'daily');
  mkdirSync(backupDir, { recursive: true, mode: 0o700 });

  const stamp = now()
    .toISOString()
    .replaceAll(':', '-')
    .replace(/\.[0-9]+Z$/, 'Z');
  const archivePath = join(backupDir, `panoptes-daily-${stamp}.desk.gz`);
  const result = exec(process.execPath, [backupScript, archivePath], {
    cwd: installDir,
    timeoutMs: 300_000,
  });
  if (result.status !== 0) {
    throw new WizardError(
      'backup_failed',
      `Daily backup failed: ${(result.stderr || result.stdout || 'unknown error').trim()}`
    );
  }

  const cutoffMs = now().getTime() - retainDays * 24 * 60 * 60 * 1000;
  const entries = readdirSync(backupDir)
    .filter((name) => name.startsWith('panoptes-daily-') && name.endsWith('.desk.gz'))
    .map((name) => {
      const fullPath = join(backupDir, name);
      const info = statSync(fullPath);
      return { name, fullPath, mtimeMs: info.mtimeMs };
    })
    .sort((a, b) => b.mtimeMs - a.mtimeMs);

  const pruned = [];
  // Always keep at least the single newest archive.
  for (let idx = 1; idx < entries.length; idx += 1) {
    const entry = entries[idx];
    if (entry && entry.mtimeMs < cutoffMs) {
      unlinkSync(entry.fullPath);
      pruned.push(entry.fullPath);
    }
  }
  return { archivePath, pruned };
}

async function promptProviderMenu(prompter, output, fmt, mode, scannerEnabled) {
  const workerEnv = {};
  const secretWrites = [];
  const configured = [];
  let hostedDriftHosts = [];
  let githubTokenFile = false;
  let awsCredsFile = false;
  let gcpSaFile = false;
  let azureCredsFile = false;
  let googleWorkspaceSaFile = false;

  const askOptionalSaOrToken = async (label, secretFileName, containerPath) => {
    output.write(
      `  [1] Service Account JSON file path (copied to secrets/${secretFileName}, 0400)\n`
    );
    output.write('  [2] OAuth / access token (masked input -> worker.env, 0600)\n');
    const authChoice = await prompter.ask(`  ${label} authentication [1-2]`, '1');
    if (authChoice === '1') {
      const srcPath = await prompter.ask(`  Path to ${label} Service Account JSON file`);
      if (!srcPath) return null;
      const resolvedSrc = resolve(srcPath);
      if (!existsSync(resolvedSrc)) {
        output.write(`  ${fmt.pill('warn', 'warn')} File not found: ${resolvedSrc}. Skipped.\n`);
        return null;
      }
      secretWrites.push({
        type: 'copy',
        source: resolvedSrc,
        destRel: join('secrets', secretFileName),
      });
      return {
        type: 'file',
        envValue: mode === 'bare-metal' ? null : containerPath,
        destRel: join('secrets', secretFileName),
      };
    }
    const token = await prompter.askSecret(`  ${label} read-only token`);
    if (!token || !TOKEN_RE.test(token)) {
      output.write(`  ${fmt.pill('warn', 'warn')} Token empty or invalid. Skipped.\n`);
      return null;
    }
    return { type: 'token', value: token };
  };

  for (;;) {
    output.write(
      '\n  Optional read-only providers and alert sinks (all stay off unless configured):\n'
    );
    output.write('    [1] AWS (IAM, CloudTrail, S3, EC2, Security Hub)\n');
    output.write('    [2] GCP (Cloud Audit, IAM, GCS, Compute)\n');
    output.write('    [3] Azure / Entra ID (Tenant, Subscription, Directory Audit)\n');
    output.write('    [4] Cloudflare (Account Audit Logs)\n');
    output.write('    [5] GitHub (Deployments, Repositories & Scanner Token)\n');
    output.write('    [6] Netlify (Site Deploys & Optional Hosted Drift Hosts)\n');
    output.write(
      '    [7] More SaaS & Identity (Supabase, Vercel, GitLab, Okta, Auth0, Google Workspace, Stripe, Sentry, Datadog)\n'
    );
    output.write('    [8] Alert Sinks (Discord webhook / encrypted UI sinks at /providers)\n');
    output.write('    [0] Done / skip\n');
    if (configured.length > 0) {
      output.write(`  Configured so far: ${configured.join(', ')}\n`);
    }

    const choice = (await prompter.ask('  Select provider to configure', '0')).trim();
    if (choice === '0' || choice.toLowerCase() === 'done' || choice.toLowerCase() === 'skip') {
      break;
    }

    if (choice === '1') {
      output.write('  AWS read-only collector (leave blank to cancel):\n');
      const accountId = await prompter.ask('    12-digit AWS account ID (e.g. 123456789012)');
      if (!accountId) continue;
      const region = await prompter.ask('    AWS region', 'us-east-1');
      const accountEntry = AWS_ACCOUNT_REGION_RE.test(accountId)
        ? accountId
        : `${accountId}:${region}`;
      if (
        !AWS_ACCOUNT_REGION_RE.test(accountEntry) &&
        !(AWS_ACCOUNT_ID_RE.test(accountId) && AWS_REGION_RE.test(region))
      ) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Enter a 12-digit account ID and valid region (e.g. 123456789012 and us-east-1).\n`
        );
        continue;
      }
      const accessKeyId = await prompter.ask('    Read-only IAM Access Key ID');
      if (!AWS_ACCESS_KEY_RE.test(accessKeyId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Access Key ID must be 16-128 uppercase letters or digits.\n`
        );
        continue;
      }
      const secretAccessKey = await prompter.askSecret('    Read-only IAM Secret Access Key');
      if (!secretAccessKey || !TOKEN_RE.test(secretAccessKey)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Secret Access Key is required.\n`);
        continue;
      }
      const s3Buckets = await prompter.ask('    Optional S3 bucket names (comma-separated)', '');
      workerEnv.PANOPTES_PROVIDER_AWS_ACCOUNTS = accountEntry;
      workerEnv.PANOPTES_PROVIDER_AWS_ACCESS_KEY_ID = accessKeyId;
      workerEnv.PANOPTES_PROVIDER_AWS_SECRET_ACCESS_KEY = secretAccessKey;
      if (s3Buckets) workerEnv.PANOPTES_PROVIDER_AWS_S3_BUCKETS = s3Buckets;
      if (scannerEnabled) {
        secretWrites.push({
          type: 'content',
          destRel: join('secrets', 'aws-creds.json'),
          content: JSON.stringify({ accessKeyId, secretAccessKey }, null, 2) + '\n',
        });
        awsCredsFile = true;
      }
      configured.push(`aws (${accountEntry})`);
      output.write(
        `  ${fmt.pill('pass', 'pass')} AWS configured (${maskSecretValue(accessKeyId)}).\n`
      );
    } else if (choice === '2') {
      output.write('  GCP read-only collector (leave blank to cancel):\n');
      const projectId = (
        await prompter.ask('    GCP project ID (e.g. acme-prod-123)')
      ).toLowerCase();
      if (!projectId) continue;
      if (!GCP_PROJECT_RE.test(projectId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Project ID must be 6-30 lowercase letters, digits, or dashes.\n`
        );
        continue;
      }
      const auth = await askOptionalSaOrToken('GCP', 'gcp-sa.json', '/run/secrets/gcp_sa');
      if (!auth) continue;
      workerEnv.PANOPTES_PROVIDER_GCP_PROJECTS = projectId;
      if (auth.type === 'file') {
        workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE = auth.envValue ?? '__BARE_METAL_GCP_SA__';
        gcpSaFile = true;
      } else {
        workerEnv.PANOPTES_PROVIDER_GCP_TOKEN = auth.value;
      }
      configured.push(`gcp (${projectId})`);
      output.write(`  ${fmt.pill('pass', 'pass')} GCP configured (${projectId}).\n`);
    } else if (choice === '3') {
      output.write('  Azure / Entra ID read-only collector (leave blank to cancel):\n');
      const tenantId = (await prompter.ask('    Entra tenant ID (UUID)')).toLowerCase();
      if (!tenantId) continue;
      if (!UUID_RE.test(tenantId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Tenant ID must be a valid UUID.\n`);
        continue;
      }
      const subId = (await prompter.ask('    Optional subscription ID (UUID)', '')).toLowerCase();
      if (subId && !UUID_RE.test(subId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Subscription ID must be a valid UUID.\n`);
        continue;
      }
      const clientId = (await prompter.ask('    App registration Client ID (UUID)')).toLowerCase();
      if (!UUID_RE.test(clientId)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Client ID must be a valid UUID.\n`);
        continue;
      }
      const clientSecret = await prompter.askSecret('    Client Secret');
      if (!clientSecret || !TOKEN_RE.test(clientSecret)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Client Secret is required.\n`);
        continue;
      }
      const tenantEntry = subId ? `${tenantId}:${subId}` : tenantId;
      workerEnv.PANOPTES_PROVIDER_AZURE_TENANTS = tenantEntry;
      workerEnv.PANOPTES_PROVIDER_AZURE_CLIENT_ID = clientId;
      workerEnv.PANOPTES_PROVIDER_AZURE_CLIENT_SECRET = clientSecret;
      if (scannerEnabled) {
        secretWrites.push({
          type: 'content',
          destRel: join('secrets', 'azure-creds.json'),
          content:
            JSON.stringify(
              {
                tenantId,
                ...(subId ? { subscriptionId: subId } : {}),
                clientId,
                clientSecret,
              },
              null,
              2
            ) + '\n',
        });
        azureCredsFile = true;
      }
      configured.push('azure');
      output.write(`  ${fmt.pill('pass', 'pass')} Azure / Entra ID configured.\n`);
    } else if (choice === '4') {
      output.write('  Cloudflare read-only audit collector (leave blank to cancel):\n');
      const accountId = (
        await prompter.ask('    Cloudflare Account ID (32 hex chars)')
      ).toLowerCase();
      if (!accountId) continue;
      if (!CLOUDFLARE_ACCOUNT_RE.test(accountId)) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Account ID must be 32 hexadecimal characters.\n`
        );
        continue;
      }
      const token = await prompter.askSecret('    Cloudflare read-only API token');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      workerEnv.PANOPTES_PROVIDER_CLOUDFLARE_ACCOUNT = accountId;
      workerEnv.PANOPTES_PROVIDER_CLOUDFLARE_TOKEN = token;
      configured.push('cloudflare');
      output.write(`  ${fmt.pill('pass', 'pass')} Cloudflare configured.\n`);
    } else if (choice === '5') {
      output.write('  GitHub read-only collector and scanner token (leave blank to cancel):\n');
      const repos = await prompter.ask(
        '    Repositories (comma-separated owner/repo, optional for scanner-only token)',
        ''
      );
      if (repos) {
        const repoList = repos.split(',').map((r) => r.trim());
        if (repoList.some((r) => !GITHUB_REPO_RE.test(r))) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Use owner/repo format (e.g. demo/api-service).\n`
          );
          continue;
        }
      }
      const token = await prompter.askSecret('    Read-only GitHub token');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      secretWrites.push({
        type: 'content',
        destRel: join('secrets', 'scanner-github-token.private'),
        content: `${token}\n`,
      });
      githubTokenFile = true;
      if (repos) {
        workerEnv.PANOPTES_PROVIDER_GITHUB_REPOS = repos;
        workerEnv.PANOPTES_PROVIDER_GITHUB_TOKEN = token;
      }
      configured.push('github');
      output.write(
        `  ${fmt.pill('pass', 'pass')} GitHub token staged (${maskSecretValue(token)} -> secrets/scanner-github-token.private, 0400).\n`
      );
    } else if (choice === '6') {
      output.write(
        '  Netlify read-only collector and optional hosted drift check (leave blank to cancel):\n'
      );
      const sitesRaw = (
        await prompter.ask('    Netlify site UUIDs (comma-separated, optional Label=uuid)')
      ).trim();
      if (!sitesRaw) continue;
      const siteEntries = sitesRaw.split(',').map((s) => s.trim());
      const validSites = siteEntries.every((entry) => {
        const parts = entry.split('=');
        const id = (parts.length === 2 ? parts[1] : parts[0])?.toLowerCase() ?? '';
        return parts.length <= 2 && UUID_RE.test(id);
      });
      if (!validSites) {
        output.write(
          `  ${fmt.pill('warn', 'warn')} Enter valid Netlify site UUIDs (e.g. 11111111-2222-4333-8444-555555555555).\n`
        );
        continue;
      }
      const token = await prompter.askSecret('    Netlify Personal Access Token (read-only)');
      if (!token || !TOKEN_RE.test(token)) {
        output.write(`  ${fmt.pill('warn', 'warn')} Token is required.\n`);
        continue;
      }
      workerEnv.PANOPTES_PROVIDER_NETLIFY_SITES = sitesRaw;
      workerEnv.PANOPTES_PROVIDER_NETLIFY_TOKEN = token;
      if (scannerEnabled) {
        const driftRaw = (
          await prompter.ask(
            '    Optional Netlify hosted drift hostnames (comma-separated, e.g. app.example.com)',
            ''
          )
        ).trim();
        if (driftRaw) {
          try {
            hostedDriftHosts = validateNucleiHosts(driftRaw);
          } catch (err) {
            output.write(
              `  ${fmt.pill('warn', 'warn')} ${err instanceof Error ? err.message : 'Invalid host list.'} Hosted drift skipped.\n`
            );
          }
        }
      }
      configured.push('netlify');
      output.write(`  ${fmt.pill('pass', 'pass')} Netlify configured.\n`);
    } else if (choice === '7') {
      output.write('  Additional SaaS & Identity providers:\n');
      output.write('    [1] Supabase    [2] Vercel   [3] GitLab   [4] Okta    [5] Auth0\n');
      output.write('    [6] Google Workspace  [7] Stripe  [8] Sentry  [9] Datadog\n');
      output.write('    [0] Back\n');
      const sub = (await prompter.ask('    Choose provider', '0')).trim();
      if (sub === '1') {
        const refs = (
          await prompter.ask('    Supabase project refs (comma-separated, 20 chars)')
        ).toLowerCase();
        if (!refs || refs.split(',').some((r) => !SUPABASE_REF_RE.test(r.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter 20-character lowercase refs.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Supabase Management API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_SUPABASE_REFS = refs;
        workerEnv.PANOPTES_PROVIDER_SUPABASE_TOKEN = token;
        configured.push('supabase');
      } else if (sub === '2') {
        const projects = await prompter.ask('    Vercel project IDs/names (comma-separated)');
        if (!projects || projects.split(',').some((p) => !VERCEL_PROJECT_RE.test(p.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter valid Vercel project names.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Vercel read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        const teamId = await prompter.ask('    Optional Vercel Team ID', '');
        workerEnv.PANOPTES_PROVIDER_VERCEL_PROJECTS = projects;
        workerEnv.PANOPTES_PROVIDER_VERCEL_TOKEN = token;
        if (teamId) workerEnv.PANOPTES_PROVIDER_VERCEL_TEAM_ID = teamId;
        configured.push('vercel');
      } else if (sub === '3') {
        const projects = await prompter.ask('    GitLab projects (comma-separated group/project)');
        if (!projects || projects.split(',').some((p) => !GITLAB_PROJECT_RE.test(p.trim()))) {
          output.write(`  ${fmt.pill('warn', 'warn')} Use group/project format.\n`);
          continue;
        }
        const token = await prompter.askSecret('    GitLab read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        const origin = await prompter.ask('    GitLab HTTPS origin', 'https://gitlab.com');
        workerEnv.PANOPTES_PROVIDER_GITLAB_PROJECTS = projects;
        workerEnv.PANOPTES_PROVIDER_GITLAB_TOKEN = token;
        if (origin && origin !== 'https://gitlab.com') {
          workerEnv.PANOPTES_PROVIDER_GITLAB_ORIGIN = validateHttpsOrigin(
            origin,
            'PANOPTES_PROVIDER_GITLAB_ORIGIN'
          );
        }
        configured.push('gitlab');
      } else if (sub === '4') {
        const org = (await prompter.ask('    Okta domain (e.g. acme.okta.com)')).toLowerCase();
        if (!OKTA_ORG_RE.test(org)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Enter a *.okta.com, *.oktapreview.com, or *.okta-emea.com domain.\n`
          );
          continue;
        }
        const token = await prompter.askSecret('    Okta read-only API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_OKTA_ORG = org;
        workerEnv.PANOPTES_PROVIDER_OKTA_TOKEN = token;
        configured.push('okta');
      } else if (sub === '5') {
        const domain = (
          await prompter.ask('    Auth0 tenant domain (e.g. acme.us.auth0.com)')
        ).toLowerCase();
        if (!AUTH0_DOMAIN_RE.test(domain)) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter a valid *.auth0.com domain.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Auth0 read-only Management API token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_AUTH0_DOMAIN = domain;
        workerEnv.PANOPTES_PROVIDER_AUTH0_TOKEN = token;
        configured.push('auth0');
      } else if (sub === '6') {
        const customer = await prompter.ask('    Google Workspace customer ID', 'my_customer');
        if (!GWORKSPACE_CUSTOMER_RE.test(customer)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Use my_customer or a C-prefixed customer ID.\n`
          );
          continue;
        }
        const auth = await askOptionalSaOrToken(
          'Google Workspace',
          'google-workspace-sa.json',
          '/run/secrets/google_workspace_sa'
        );
        if (!auth) continue;
        const subject = await prompter.ask('    Optional delegated admin email', '');
        workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_CUSTOMER = customer;
        if (auth.type === 'file') {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE =
            auth.envValue ?? '__BARE_METAL_GWS_SA__';
          googleWorkspaceSaFile = true;
        } else {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_TOKEN = auth.value;
        }
        if (subject && EMAIL_RE.test(subject)) {
          workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SUBJECT = subject;
        }
        configured.push('google_workspace');
      } else if (sub === '7') {
        const key = await prompter.askSecret(
          '    Stripe restricted Events key (rk_live_... or rk_test_...)'
        );
        if (!STRIPE_KEY_RE.test(key)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Stripe key must start with rk_live_ or rk_test_.\n`
          );
          continue;
        }
        const scope = await prompter.ask('    Optional Stripe scope label', '');
        workerEnv.PANOPTES_PROVIDER_STRIPE_KEY = key;
        if (scope) workerEnv.PANOPTES_PROVIDER_STRIPE_SCOPE = scope;
        configured.push('stripe');
      } else if (sub === '8') {
        const org = await prompter.ask('    Sentry org slug (or org/project)');
        if (!SENTRY_ORG_RE.test(org)) {
          output.write(`  ${fmt.pill('warn', 'warn')} Enter a valid Sentry org slug.\n`);
          continue;
        }
        const token = await prompter.askSecret('    Sentry read-only token');
        if (!token || !TOKEN_RE.test(token)) continue;
        workerEnv.PANOPTES_PROVIDER_SENTRY_ORG = org;
        workerEnv.PANOPTES_PROVIDER_SENTRY_TOKEN = token;
        configured.push('sentry');
      } else if (sub === '9') {
        const site = (await prompter.ask('    Datadog site', 'datadoghq.com')).toLowerCase();
        if (!DATADOG_SITE_RE.test(site)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Choose a supported Datadog site (e.g. datadoghq.com, datadoghq.eu).\n`
          );
          continue;
        }
        const apiKey = await prompter.askSecret('    Datadog API key');
        const appKey = await prompter.askSecret('    Datadog Application key (read-only)');
        if (!apiKey || !appKey || !TOKEN_RE.test(apiKey) || !TOKEN_RE.test(appKey)) continue;
        workerEnv.PANOPTES_PROVIDER_DATADOG_SITE = site;
        workerEnv.PANOPTES_PROVIDER_DATADOG_API_KEY = apiKey;
        workerEnv.PANOPTES_PROVIDER_DATADOG_APP_KEY = appKey;
        configured.push('datadog');
      }
    } else if (choice === '8') {
      output.write(
        '  Alert sinks: Slack, PagerDuty, Linear, Jira, and HMAC-SHA256 webhooks can be added\n' +
          '  encrypted-at-rest (AES-256-GCM) in the web console under /providers right after sign-in.\n'
      );
      const addDiscord = await prompter.confirm(
        '  Configure an optional Discord webhook URL now?',
        false
      );
      if (addDiscord) {
        const webhook = await prompter.askSecret(
          '    Discord webhook URL (https://discord.com/api/webhooks/...)'
        );
        if (!/^https:\/\/discord\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_-]+$/.test(webhook)) {
          output.write(
            `  ${fmt.pill('warn', 'warn')} Webhook must start with https://discord.com/api/webhooks/.\n`
          );
          continue;
        }
        workerEnv.PANOPTES_DISCORD_WEBHOOK_URL = webhook;
        configured.push('discord-webhook');
        output.write(
          `  ${fmt.pill('pass', 'pass')} Discord webhook staged in worker.env (0600).\n`
        );
      }
    }
  }

  return {
    workerEnv,
    secretWrites,
    configured,
    hostedDriftHosts,
    hasWorkerEnv: Object.keys(workerEnv).length > 0,
    githubTokenFile,
    awsCredsFile,
    gcpSaFile,
    azureCredsFile,
    googleWorkspaceSaFile,
  };
}

async function waitForHealth(healthUrl, timeoutSec, deps = {}) {
  const fetchFn = deps.fetch ?? fetch;
  const sleepFn = deps.sleep ?? delay;
  const nowMs = deps.nowMs ?? (() => Date.now());
  const deadline = nowMs() + timeoutSec * 1000;
  let lastReason = 'Health endpoint did not respond before timeout.';

  while (nowMs() <= deadline) {
    try {
      const response = await fetchFn(healthUrl, {
        signal: globalThis.AbortSignal.timeout(4000),
      });
      if (response.ok) {
        const body = await response.json();
        if (
          body &&
          body.ok === true &&
          Array.isArray(body.migrations) &&
          body.migrations.length > 0
        ) {
          return { ok: true, migrations: body.migrations.length };
        }
        lastReason = 'Health endpoint returned ok !== true or empty migrations.';
      } else {
        lastReason = `GET ${healthUrl} returned HTTP ${response.status}.`;
      }
    } catch (error) {
      lastReason = error instanceof Error ? error.message : String(error);
    }
    if (nowMs() >= deadline) break;
    await sleepFn(2000);
  }
  return { ok: false, reason: lastReason };
}

export function renderSummaryCard(result, fmt) {
  const displayDir = result.hostDir || result.installDir;
  const lines = [
    '',
    fmt.bold('======================================================================'),
    fmt.bold('  Panoptes Post-Install Doctor Summary'),
    fmt.bold('======================================================================'),
    `  Mode:             ${result.mode}${result.demo ? ' (Interactive Demo Sandbox)' : ''}`,
    `  Install dir:      ${displayDir}`,
    `  Image channel:    ${result.channel}`,
    `  Console URL:      ${result.publicUrl}`,
    `  MCP endpoint:     ${result.mcpUrl}`,
    `  Access mode:      ${result.accessMode}`,
    `  Scanner suite:    ${result.scannerEnabled ? `${fmt.pill('pass', 'enabled')} (10 engines; passive Nuclei: ${result.nucleiPassive ? 'on' : 'off'})` : `${fmt.pill('not_run', 'off')} (Standard Desk)`}`,
    `  AI model setup:   ${result.aiProvider === 'none' ? 'Deterministic-only (configure later in Settings -> Models & budget)' : `${result.aiProvider} (key file 0400; caps $${result.dailyCapUsd}/day, $${result.monthlyCapUsd}/mo, ZDR=${result.zdr ? 'on' : 'off'})`}`,
    `  Vault master key: ${fmt.pill('pass', '0400')} ${join(displayDir, 'secrets', 'model-key-encryption.private')} (never in .env)`,
  ];

  if (result.providersConfigured.length > 0) {
    lines.push(`  Providers:        ${result.providersConfigured.join(', ')} (worker.env 0600)`);
  } else {
    lines.push('  Providers:        None configured (add anytime in worker.env or /providers)');
  }

  lines.push(
    `  Compose check:    ${fmt.pill(result.doctor.composeConfig, result.doctor.composeConfig)}`,
    `  Health (/healthz):${' '}${fmt.pill(result.doctor.health, result.doctor.health)}${result.doctor.healthDetail ? ` (${result.doctor.healthDetail})` : ''}`,
    `  Auto-updates:     ${result.autoupdate === 'manual' ? `${fmt.pill('not_run', 'manual')}` : `${fmt.pill(result.doctor.autoupdate, result.autoupdate)} (${result.autoupdateUnits.join(', ') || 'configured'})`}`,
    `  Daily backups:    ${result.dailyBackup ? `${fmt.pill(result.doctor.dailyBackup, 'daily 14d')} (${result.backupUnits.join(', ') || 'configured'})` : fmt.pill('not_run', 'off')}`
  );

  if (result.mcpQuickstartPath) {
    lines.push(`  MCP quickstart:   ${result.mcpQuickstartPath} (redacted placeholder)`);
  }

  lines.push('', fmt.bold('  Next steps:'));
  if (result.mode === 'bare-metal') {
    lines.push(
      `  1. Create the PostgreSQL 17 database "${result.dbName}" and install dependencies:`,
      `     cd ${displayDir} && pnpm install --frozen-lockfile && pnpm build`,
      `  2. Run database migrations (initializes panoptes_app and panoptes_scanner roles):`,
      `     node --env-file=.env apps/api/dist/bin/migrate-main.js`,
      `  3. Start services using generated templates in ${join(displayDir, 'services')}:`,
      '     Review panoptes-api / panoptes-worker unit files and start them.',
      '  4. Bootstrap your first administrator account (one-time link valid 15 minutes):',
      '     pnpm admin:create --email owner@example.com --name "Desk owner" --out "$HOME/first.signin"'
    );
  } else {
    if (result.dryRun || result.noLaunch) {
      const profileFlag = result.scannerEnabled ? ' --profile scanner' : '';
      const composePrefix =
        result.composeBinary === 'podman-compose'
          ? 'podman-compose'
          : `${result.composeBinary || 'docker'} compose`;
      lines.push(
        `  1. Launch Panoptes when ready (dry-run skipped pull and start):`,
        `     cd ${displayDir} && ${composePrefix}${profileFlag} up -d --wait`
      );
    }
    lines.push(
      `  - Open the console at ${result.publicUrl}`,
      '  - Create the first administrator account from a checkout with .env pointing to this host:',
      '    pnpm admin:create --email owner@example.com --name "Desk owner" --out "$HOME/first.signin"',
      '  - Mint least-privilege MCP/CLI bearer tokens in the web console under /tokens.'
    );
  }

  if (result.demo) {
    lines.push(
      '',
      fmt.bold('  Interactive Demo Sandbox:'),
      '  - PANOPTES_DEMO_SEED=true is set with zero external credentials.',
      '  - Preview synthetic findings immediately with examples/checkout.issues.json or scripts/demo-seed.mjs when present.'
    );
  }

  if (result.reverseProxySnippet) {
    lines.push('', fmt.bold('  Reverse proxy configuration snippet:'), result.reverseProxySnippet);
  }

  if (result.serviceCommands.length > 0) {
    lines.push('', fmt.bold('  Timer / LaunchAgent management:'));
    for (const cmd of result.serviceCommands) {
      lines.push(`    ${cmd}`);
    }
  }

  lines.push(
    '',
    fmt.bold('  Backup, restore, and uninstall:'),
    `  - Manual backup:  node ${join(displayDir, 'scripts', 'backup.mjs')}`,
    `  - Restore:        node ${join(displayDir, 'scripts', 'restore.mjs')} <backup.desk.gz> <new_db>`,
    result.mode === 'bare-metal'
      ? `  - Uninstall:      Stop services and remove ${displayDir}`
      : `  - Uninstall:      cd ${displayDir} && ${result.composeBinary === 'podman-compose' ? 'podman-compose' : `${result.composeBinary || 'docker'} compose`} down -v && rm -rf ${displayDir}`,
    fmt.bold('======================================================================'),
    ''
  );
  return lines.join('\n');
}

export async function runWizard(rawOptions, deps = {}) {
  const options =
    rawOptions && typeof rawOptions === 'object' && 'explicitFlags' in rawOptions
      ? rawOptions
      : parseWizardArgs([], deps.env ?? process.env);

  const input = deps.input ?? process.stdin;
  const output = deps.output ?? process.stdout;
  const env = deps.env ?? process.env;
  const platform = deps.platform ?? process.platform;
  const homeDir = deps.homeDir ?? homedir();
  const exec = deps.exec ?? defaultExecSync;
  const nodePath = deps.nodePath ?? process.execPath;
  const fmt = createFormatter(output, env);

  if (options.help) {
    output.write(usageText() + '\n');
    return { exitCode: 0, help: true };
  }

  if (options.runDailyBackup) {
    const backupOutcome = runDailyBackup(
      { installDir: options.installDir, retainDays: options.retainDays },
      deps
    );
    if (options.json) {
      output.write(JSON.stringify({ ok: true, ...backupOutcome }) + '\n');
    } else {
      output.write(`Daily backup saved to ${backupOutcome.archivePath}\n`);
    }
    return { exitCode: 0, ...backupOutcome };
  }

  const interactive = !options.nonInteractive;
  const prompter = createPrompter(input, output);

  try {
    const detected = detectRuntime({ exec, platform, osReleaseText: deps.osReleaseText });

    if (!options.json) {
      output.write('\n' + fmt.bold('Panoptes Setup Wizard') + '\n');
      output.write(
        fmt.dim(
          'Self-hosted security operations desk. All scanners, providers, and AI start off unless enabled.'
        ) + '\n\n'
      );
      for (const diag of detected.diagnostics) {
        output.write(`  ${fmt.pill(diag.status, diag.status)} ${diag.detail}\n`);
      }
    }

    // --- Step 1: Deployment Profile, Runtime & Location ---
    let demo = options.demo;
    let mode = options.mode || detected.mode;
    let installDir = options.installDir;
    let port = options.port;
    let clientPort = options.clientPort;
    let dbPort = options.dbPort;
    let publicUrl = options.publicUrl || `http://127.0.0.1:${port}`;

    if (interactive) {
      output.write(fmt.bold('Step 1 of 6: Runtime and Location') + '\n');
      if (!options.explicitFlags.has('demo')) {
        output.write('  [1] Production / Self-Hosted (default)\n');
        output.write(
          '  [2] Interactive Demo Sandbox (synthetic data, skips API keys and providers)\n'
        );
        const profileChoice = await prompter.ask('  Installation profile [1-2]', demo ? '2' : '1');
        demo = profileChoice === '2';
      }

      output.write(`  Detected runtime: ${fmt.signal(detected.mode)}\n`);
      output.write('  [1] docker   [2] podman   [3] nerdctl   [4] bare-metal\n');
      const modeIndexDefault = String(SUPPORTED_MODES.indexOf(mode) + 1 || 1);
      const chosenModeRaw = (
        await prompter.ask('  Runtime mode [1-4 or name]', modeIndexDefault)
      ).toLowerCase();
      if (['1', '2', '3', '4'].includes(chosenModeRaw)) {
        mode = SUPPORTED_MODES[Number.parseInt(chosenModeRaw, 10) - 1] ?? mode;
      } else if (SUPPORTED_MODES.includes(chosenModeRaw)) {
        mode = chosenModeRaw;
      } else {
        throw new WizardError('invalid_argument', `Unsupported runtime "${chosenModeRaw}".`);
      }

      const dirInput = await prompter.ask('  Install directory', installDir);
      installDir = resolve(assertSingleLine(dirInput, 'Install directory'));
      port = validatePort(
        await prompter.ask('  Browser console loopback port (127.0.0.1)', String(port)),
        'PANOPTES_PORT'
      );
      clientPort = validatePort(
        await prompter.ask('  Private MCP/CLI loopback port (127.0.0.1)', String(clientPort)),
        'PANOPTES_CLIENT_PORT'
      );
      dbPort = validatePort(
        await prompter.ask('  PostgreSQL loopback port (127.0.0.1)', String(dbPort)),
        'PANOPTES_DB_PORT'
      );
      if (port === clientPort || port === dbPort || clientPort === dbPort) {
        throw new WizardError(
          'invalid_port',
          'Browser port, private MCP/CLI port, and PostgreSQL port must be distinct.'
        );
      }
      publicUrl = `http://127.0.0.1:${port}`;
    }

    const runtime = runtimeSpecForMode(mode, detected, { exec, platform });

    // --- Step 2: Scanner Suite + Access / SSO / Reverse Proxy ---
    let scannerEnabled = options.enableScanner;
    let nucleiPassive = options.enableNucleiPassive;
    let nucleiHosts = [...options.nucleiHosts];

    let accessMode = options.accessMode;
    let proxyType = options.proxyType;
    let cfTeam = options.cfTeam;
    let cfIssuer = '';
    let cfAud = options.cfAud;
    let cfEmails = options.cfEmails;
    let oidcIssuer = options.oidcIssuer;
    let oidcClientId = options.oidcClientId;
    let oidcSecretValue = '';
    let oidcSecretSourceFile = options.oidcSecretFile;
    let oidcAllowedDomains = options.oidcAllowedDomains;
    let oidcAllowedEmails = options.oidcAllowedEmails;
    let oidcLabel = options.oidcLabel;

    if (interactive) {
      output.write('\n' + fmt.bold('Step 2 of 6: Scanner Suite and Access Mode') + '\n');
      output.write('  [1] Standard Desk (API + Worker + PostgreSQL 17, zero outbound scanners)\n');
      output.write(
        '  [2] Full 10-Engine Security Suite (OpenGrep, Gitleaks, Kingfisher, Trivy, Syft, OSV-Scanner, Zizmor, Actionlint, PQC, Cloud/K8s/Host CIS)\n'
      );
      const scannerChoice = await prompter.ask(
        '  Select scanner suite [1-2]',
        scannerEnabled ? '2' : '1'
      );
      scannerEnabled = scannerChoice === '2';

      if (scannerEnabled) {
        nucleiPassive = await prompter.confirm(
          '  Enable optional passive Nuclei checks (safe headers/TLS/DNS/misconfig templates only, non-intrusive)?',
          false
        );
        if (nucleiPassive) {
          const rawHosts = await prompter.ask(
            '  Owned public hostnames for passive Nuclei (comma-separated, e.g. app.example.com,*.example.com)'
          );
          nucleiHosts = validateNucleiHosts(rawHosts);
        } else {
          nucleiHosts = [];
        }
      } else {
        nucleiPassive = false;
        nucleiHosts = [];
      }

      output.write('\n  How will operators access Panoptes?\n');
      output.write(`  [1] Localhost only (http://127.0.0.1:${port})\n`);
      output.write('  [2] Cloudflare Access Zero Trust (attaches compose.access.yaml)\n');
      output.write(
        '  [3] Standard OIDC SSO (Okta, Entra ID, Google, Authentik, Keycloak, Pocket ID)\n'
      );
      output.write('  [4] Behind Reverse Proxy (Caddy, Nginx, or Traefik)\n');
      const accessChoice = await prompter.ask('  Access mode [1-4]', '1');
      if (accessChoice === '2') {
        accessMode = 'cloudflare-access';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_ACCESS_ORIGIN'
        );
        cfTeam = assertSingleLine(
          await prompter.ask(
            '  Cloudflare Access team domain (e.g. acme-team.cloudflareaccess.com)'
          ),
          'Cloudflare Access team'
        );
        cfIssuer = normalizeCloudflareTeamIssuer(cfTeam);
        cfAud = assertSingleLine(
          await prompter.ask('  Cloudflare Access application AUD tag (64 lowercase hex chars)'),
          'PANOPTES_ACCESS_AUDIENCE'
        ).toLowerCase();
        if (!ACCESS_AUD_RE.test(cfAud)) {
          throw new WizardError(
            'invalid_access',
            'PANOPTES_ACCESS_AUDIENCE must be 64 lowercase hexadecimal characters.'
          );
        }
        cfEmails = assertSingleLine(
          await prompter.ask('  Approved administrator/member emails (comma-separated)'),
          'PANOPTES_ACCESS_EMAILS'
        );
        if (!cfEmails || cfEmails.split(',').some((e) => !EMAIL_RE.test(e.trim()))) {
          throw new WizardError('invalid_access', 'Enter one or more valid email addresses.');
        }
      } else if (accessChoice === '3') {
        accessMode = 'oidc';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_PUBLIC_URL'
        );
        oidcIssuer = validateHttpsOrigin(
          await prompter.ask('  OIDC Issuer HTTPS URL (e.g. https://id.example.com)'),
          'PANOPTES_OIDC_ISSUER'
        );
        oidcClientId = assertSingleLine(
          await prompter.ask('  OIDC Client ID'),
          'PANOPTES_OIDC_CLIENT_ID'
        );
        if (!oidcClientId) {
          throw new WizardError('invalid_access', 'OIDC Client ID is required.');
        }
        oidcSecretValue = await prompter.askSecret(
          '  OIDC Client Secret (stored in 0400 secrets/oidc-client-secret.private)'
        );
        if (!oidcSecretValue || !TOKEN_RE.test(oidcSecretValue)) {
          throw new WizardError('invalid_access', 'OIDC Client Secret is required.');
        }
        oidcAllowedDomains = assertSingleLine(
          await prompter.ask('  Allowed email domains for OIDC sign-in (e.g. example.com)', ''),
          'PANOPTES_OIDC_ALLOWED_DOMAINS'
        ).toLowerCase();
        oidcLabel =
          assertSingleLine(
            await prompter.ask('  OIDC sign-in button label', oidcLabel || 'SSO'),
            'PANOPTES_OIDC_LABEL'
          ) || 'SSO';
      } else if (accessChoice === '4') {
        accessMode = 'reverse-proxy';
        publicUrl = validateHttpsOrigin(
          await prompter.ask('  Public HTTPS origin (e.g. https://desk.example.com)'),
          'PANOPTES_PUBLIC_URL'
        );
        const proxyChoice = (
          await prompter.ask('  Reverse proxy type (caddy/nginx/traefik)', 'caddy')
        )
          .trim()
          .toLowerCase();
        if (!SUPPORTED_PROXY_TYPES.includes(proxyChoice)) {
          throw new WizardError('invalid_argument', 'Choose caddy, nginx, or traefik.');
        }
        proxyType = proxyChoice;
      } else {
        accessMode = 'localhost';
        publicUrl = `http://127.0.0.1:${port}`;
      }
    } else {
      // Non-interactive access validation
      if (accessMode === 'cloudflare-access') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_ACCESS_ORIGIN');
        cfIssuer = normalizeCloudflareTeamIssuer(cfTeam);
        if (!ACCESS_AUD_RE.test(cfAud)) {
          throw new WizardError(
            'invalid_access',
            '--cf-aud must be 64 lowercase hexadecimal characters for cloudflare-access mode.'
          );
        }
        if (!cfEmails || cfEmails.split(',').some((e) => !EMAIL_RE.test(e.trim()))) {
          throw new WizardError(
            'invalid_access',
            '--cf-emails must list one or more valid email addresses.'
          );
        }
      } else if (accessMode === 'oidc') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
        if (!oidcIssuer || !oidcClientId) {
          throw new WizardError(
            'invalid_access',
            'OIDC mode requires --oidc-issuer and --oidc-client-id.'
          );
        }
      } else if (accessMode === 'reverse-proxy') {
        publicUrl = validateHttpsOrigin(publicUrl, 'PANOPTES_PUBLIC_URL');
      }
    }

    // --- Step 3: Agent & AI Model Keys ---
    let aiProvider = demo ? 'none' : options.aiProvider;
    let aiKeyValue = '';
    let aiKeySourceFile = demo ? '' : options.aiKeyFile;
    let ollamaUrl = options.ollamaUrl;
    let dailyCapUsd = options.dailyCapUsd;
    let monthlyCapUsd = options.monthlyCapUsd;
    let zdr = options.zdr;

    if (interactive && !demo) {
      output.write('\n' + fmt.bold('Step 3 of 6: Agent and AI Model Keys (Optional)') + '\n');
      output.write(
        '  A 32-byte host vault key (secrets/model-key-encryption.private, mode 0400) is created\n' +
          '  automatically so administrators can store encrypted keys in Settings -> Models & budget.\n' +
          '  All AI features stay draft-only and off until an administrator enables them.\n'
      );
      output.write('  [1] Deterministic-only / configure later in UI (default)\n');
      output.write('  [2] OpenRouter (multi-model with ZDR routing)\n');
      output.write('  [3] Anthropic\n');
      output.write('  [4] OpenAI\n');
      output.write('  [5] Google Gemini\n');
      output.write('  [6] Local Ollama (loopback inference, zero external calls)\n');
      const aiChoice = await prompter.ask('  Choose AI model provider [1-6]', '1');
      const aiIdx = Number.parseInt(aiChoice, 10) - 1;
      if (aiIdx >= 0 && aiIdx < SUPPORTED_AI_PROVIDERS.length) {
        aiProvider = SUPPORTED_AI_PROVIDERS[aiIdx] ?? 'none';
      }

      if (aiProvider === 'ollama') {
        ollamaUrl = validatePublicUrl(
          await prompter.ask('  Local Ollama endpoint URL', DEFAULT_OLLAMA_URL),
          'PANOPTES_OLLAMA_BASE_URL'
        );
        const token = await prompter.askSecret(
          '  Optional Ollama bearer token (press Enter for local-no-auth)'
        );
        aiKeyValue = token || 'local-no-auth';
      } else if (aiProvider !== 'none') {
        output.write(
          `  Disclosure: When enabled by an administrator, redacted case or audit evidence leaves\n` +
            `  this host to ${aiProvider} under your daily/monthly spend caps. Key is saved to\n` +
            `  secrets/${aiProvider}.key (mode 0400) and never written to .env.\n`
        );
        const keyInput = await prompter.askSecret(`  ${aiProvider} API key`);
        if (keyInput) {
          if (!validateProviderKey(aiProvider, keyInput)) {
            throw new WizardError(
              'invalid_api_key',
              `The ${aiProvider} API key format did not match the expected provider pattern.`
            );
          }
          aiKeyValue = keyInput;
          const dailyRaw = await prompter.ask(
            '  Preferred daily spend cap in USD (0-100, enforced in Settings -> Models & budget)',
            String(dailyCapUsd)
          );
          const monthlyRaw = await prompter.ask(
            '  Preferred monthly spend cap in USD (0-100)',
            String(monthlyCapUsd)
          );
          dailyCapUsd = Number(dailyRaw);
          monthlyCapUsd = Number(monthlyRaw);
          if (
            !Number.isFinite(dailyCapUsd) ||
            !Number.isFinite(monthlyCapUsd) ||
            dailyCapUsd < 0 ||
            monthlyCapUsd < 0 ||
            monthlyCapUsd > 100 ||
            dailyCapUsd > monthlyCapUsd
          ) {
            throw new WizardError(
              'invalid_argument',
              'Spend caps must be between 0 and 100 USD, with daily cap <= monthly cap.'
            );
          }
          zdr = await prompter.confirm('  Require Zero Data Retention (ZDR) endpoints?', true);
          output.write(
            `  ${fmt.pill('pass', 'pass')} ${aiProvider} key validated (${maskSecretValue(aiKeyValue, aiProvider)}).\n`
          );
        } else {
          aiProvider = 'none';
        }
      }
    } else if (aiKeySourceFile && aiProvider !== 'none') {
      const rawKey = readFileSync(aiKeySourceFile, 'utf8').trim();
      if (!validateProviderKey(aiProvider, rawKey)) {
        throw new WizardError(
          'invalid_api_key',
          `Key in ${aiKeySourceFile} did not match expected format for ${aiProvider}.`
        );
      }
      aiKeyValue = rawKey;
    }

    // --- Step 4: Optional Cloud / SCM / Identity / Alert Providers ---
    let providers = {
      workerEnv: {},
      secretWrites: [],
      configured: [],
      hostedDriftHosts: [],
      hasWorkerEnv: false,
      githubTokenFile: false,
      awsCredsFile: false,
      gcpSaFile: false,
      azureCredsFile: false,
      googleWorkspaceSaFile: false,
    };

    if (interactive && !demo) {
      output.write(
        '\n' + fmt.bold('Step 4 of 6: Cloud, SCM, Identity, and Alert Integrations') + '\n'
      );
      providers = await promptProviderMenu(prompter, output, fmt, mode, scannerEnabled);
      // Resolve bare-metal SA path placeholders if selected.
      if (providers.workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE === '__BARE_METAL_GCP_SA__') {
        providers.workerEnv.PANOPTES_PROVIDER_GCP_SA_FILE = join(
          installDir,
          'secrets',
          'gcp-sa.json'
        );
      }
      if (
        providers.workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE === '__BARE_METAL_GWS_SA__'
      ) {
        providers.workerEnv.PANOPTES_PROVIDER_GOOGLE_WORKSPACE_SA_FILE = join(
          installDir,
          'secrets',
          'google-workspace-sa.json'
        );
      }
    }

    // --- Step 5: Automatic Updates, Daily Backups & MCP Quick-Config ---
    let autoupdate = options.autoupdate || (interactive ? 'latest' : 'manual');
    let dailyBackup = options.dailyBackup ?? (interactive ? true : false);
    let mcpConfig = options.mcpConfig ?? (interactive ? true : false);
    let channel = options.channel;

    if (interactive) {
      output.write(
        '\n' + fmt.bold('Step 5 of 6: Automatic Updates, Backups, and MCP Config') + '\n'
      );
      if (mode !== 'bare-metal') {
        output.write(
          '  Automatic verified updates (15-minute check with pre-update backup and rollback):\n'
        );
        output.write('    [1] Stable (latest) -- reviewed tagged releases (default)\n');
        output.write('    [2] Main (main) -- continuous verified main builds\n');
        output.write(
          '    [3] Nightly (nightly) -- daily verified builds with latest upstream scanners\n'
        );
        output.write('    [4] Manual only (off)\n');
        const auChoice = await prompter.ask('  Update channel [1-4]', '1');
        if (auChoice === '2') {
          autoupdate = 'main';
          channel = 'main';
        } else if (auChoice === '3') {
          autoupdate = 'nightly';
          channel = 'nightly';
        } else if (auChoice === '4') {
          autoupdate = 'manual';
        } else {
          autoupdate = 'latest';
          channel = 'latest';
        }
      } else {
        autoupdate = 'manual';
      }

      dailyBackup = await prompter.confirm(
        `  Enable automated daily local backups (retains ${DEFAULT_BACKUP_RETAIN_DAYS} days in ${join(installDir, 'backups', 'daily')})?`,
        true
      );
      mcpConfig = await prompter.confirm(
        '  Generate ready-to-paste MCP configs for Claude Code, Codex, Cursor, and Antigravity?',
        true
      );
    } else if (autoupdate !== 'manual' && !options.explicitFlags.has('channel')) {
      channel = autoupdate;
    }

    // --- Step 6: Generate Hardened Configs & Launch ---
    if (!options.json) {
      output.write(
        '\n' + fmt.bold('Step 6 of 6: Generate Hardened Configuration and Verify') + '\n'
      );
    }

    mkdirSync(installDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') chmodSync(installDir, 0o700);
    const secretsDir = join(installDir, 'secrets');
    mkdirSync(secretsDir, { recursive: true, mode: 0o700 });
    if (process.platform !== 'win32') chmodSync(secretsDir, 0o700);
    mkdirSync(join(installDir, 'logs'), { recursive: true, mode: 0o700 });

    const filesReport = {};

    // 1. Always generate 32-byte host vault key (0400, idempotent!)
    const vaultKeyPath = join(secretsDir, 'model-key-encryption.private');
    filesReport['secrets/model-key-encryption.private'] = writeProtectedFileOnce(
      vaultKeyPath,
      `${generateVaultKeyHex()}\n`,
      0o400
    );

    // 2. Optional AI provider key file (0400, idempotent!)
    let hasAiKeyFile = false;
    if (aiProvider !== 'none' && aiKeyValue) {
      const keyRel = join('secrets', `${aiProvider}.key`);
      filesReport[keyRel] = writeProtectedFileOnce(
        join(installDir, keyRel),
        `${aiKeyValue}\n`,
        0o400
      );
      hasAiKeyFile = true;
    }

    // 3. Optional OIDC client secret file (0400, idempotent!)
    let hasOidcSecret = false;
    if (accessMode === 'oidc') {
      const oidcRel = join('secrets', 'oidc-client-secret.private');
      if (oidcSecretValue) {
        filesReport[oidcRel] = writeProtectedFileOnce(
          join(installDir, oidcRel),
          `${oidcSecretValue}\n`,
          0o400
        );
        hasOidcSecret = true;
      } else if (oidcSecretSourceFile) {
        filesReport[oidcRel] = copySecretFileOnce(oidcSecretSourceFile, join(installDir, oidcRel));
        hasOidcSecret = true;
      } else if (existsSync(join(installDir, oidcRel))) {
        filesReport[oidcRel] = 'preserved';
        hasOidcSecret = true;
      }
    }

    // 4. Optional provider secret files (0400, idempotent!)
    for (const item of providers.secretWrites) {
      const destPath = join(installDir, item.destRel);
      if (item.type === 'copy') {
        filesReport[item.destRel] = copySecretFileOnce(item.source, destPath);
      } else {
        filesReport[item.destRel] = writeProtectedFileOnce(destPath, item.content, 0o400);
      }
    }

    const plan = {
      mode,
      demo,
      installDir,
      hostDir: options.hostDir || installDir,
      projectName: options.projectName,
      dbName: options.dbName,
      port,
      clientPort,
      dbPort,
      publicUrl,
      channel,
      secrets: {
        postgresPassword: generateUrlSafePassword(24),
        appDbPassword: generateUrlSafePassword(24),
        scannerDbPassword: generateUrlSafePassword(24),
        usageSecret: randomBytes(32).toString('hex'),
      },
      scanner: {
        enabled: scannerEnabled,
        nucleiPassive,
        nucleiHosts,
      },
      access: {
        mode: accessMode,
        proxyType,
        cfTeam,
        cfIssuer,
        cfAud,
        cfEmails,
        oidcIssuer,
        oidcClientId,
        oidcAllowedDomains,
        oidcAllowedEmails,
        oidcLabel,
        hasOidcSecret,
      },
      ai: {
        provider: aiProvider,
        hasKeyFile: hasAiKeyFile,
        ollamaUrl,
        dailyCapUsd,
        monthlyCapUsd,
        zdr,
      },
      providers,
    };

    // 5. Write .env (0600, idempotent!)
    filesReport['.env'] = writeProtectedFileOnce(
      join(installDir, '.env'),
      renderDotEnv(plan),
      0o600
    );

    // 6. Write worker.env (0600, idempotent!) when providers configured
    if (providers.hasWorkerEnv) {
      filesReport['worker.env'] = writeProtectedFileOnce(
        join(installDir, 'worker.env'),
        renderWorkerEnv(plan),
        0o600
      );
    }

    // 7. Write scanner.env (0600, idempotent!) when scanner enabled
    if (scannerEnabled) {
      filesReport['scanner.env'] = writeProtectedFileOnce(
        join(installDir, 'scanner.env'),
        renderScannerEnv(plan),
        0o600
      );
    }

    // 8. Write compose.local.yaml (0600, idempotent!) for container modes
    if (mode !== 'bare-metal') {
      filesReport['compose.local.yaml'] = writeProtectedFileOnce(
        join(installDir, 'compose.local.yaml'),
        renderComposeLocalYaml(plan),
        0o600
      );
    }

    // 9. MCP quickstart snippet (0600, redacted placeholder only)
    const mcpUrl =
      accessMode === 'cloudflare-access'
        ? `http://127.0.0.1:${clientPort}/mcp`
        : `http://127.0.0.1:${port}/mcp`;
    let mcpQuickstartPath = '';
    if (mcpConfig) {
      mcpQuickstartPath = join(installDir, 'mcp-quickstart.json');
      writeFileAtomic(mcpQuickstartPath, renderMcpQuickstartConfig({ mcpUrl }), 0o600);
      filesReport['mcp-quickstart.json'] = 'created';
    }

    // 10. Auto-update, Daily backup & Bare-metal service unit generation
    const autoupdateUnits = [];
    const backupUnits = [];
    const serviceCommands = [];
    let autoupdateDoctor = autoupdate === 'manual' ? 'not_run' : 'pass';
    let dailyBackupDoctor = dailyBackup ? 'pass' : 'not_run';

    const canEnableServices = !options.dryRun && !options.noServiceEnable && !options.noLaunch;

    if (mode === 'bare-metal') {
      const svcDir = join(installDir, 'services');
      mkdirSync(svcDir, { recursive: true, mode: 0o700 });
      const templates = renderBareMetalServiceTemplates({
        installDir: plan.hostDir,
        platform,
        nodePath,
        includeScanner: scannerEnabled,
      });
      for (const [filename, content] of Object.entries(templates)) {
        const dest = join(svcDir, filename);
        writeFileAtomic(dest, content, 0o600);
        filesReport[join('services', filename)] = 'created';
      }
    }

    if (autoupdate !== 'manual' && mode !== 'bare-metal') {
      filesReport['autoupdate.env'] = writeProtectedFileOnce(
        join(installDir, 'autoupdate.env'),
        `${envLine('PANOPTES_AUTOUPDATE_CHANNEL', autoupdate)}\n`,
        0o600
      );
      if (platform === 'linux') {
        const systemdDir = join(homeDir, '.config', 'systemd', 'user');
        const targetDir = canEnableServices ? systemdDir : join(installDir, 'systemd');
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        const units = renderLinuxAutoupdateUnits({
          installDir: plan.hostDir,
          channel: autoupdate,
          port,
          nodePath,
        });
        const svcFile = join(targetDir, 'panoptes-autoupdate.service');
        const tmrFile = join(targetDir, 'panoptes-autoupdate.timer');
        writeFileAtomic(svcFile, units.service, 0o644);
        writeFileAtomic(tmrFile, units.timer, 0o644);
        autoupdateUnits.push(svcFile, tmrFile);
        if (canEnableServices) {
          const reload = exec('systemctl', ['--user', 'daemon-reload']);
          const enable =
            reload.status === 0
              ? exec('systemctl', ['--user', 'enable', '--now', 'panoptes-autoupdate.timer'])
              : reload;
          if (enable.status !== 0) {
            autoupdateDoctor = 'warn';
            serviceCommands.push(
              'systemctl --user daemon-reload && systemctl --user enable --now panoptes-autoupdate.timer'
            );
          }
        } else {
          serviceCommands.push(
            `cp ${svcFile} ${tmrFile} ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now panoptes-autoupdate.timer`
          );
        }
      } else if (platform === 'darwin') {
        const launchDir = canEnableServices
          ? join(homeDir, 'Library', 'LaunchAgents')
          : join(installDir, 'launchd');
        mkdirSync(launchDir, { recursive: true, mode: 0o755 });
        const plistFile = join(launchDir, 'io.eventools.panoptes.autoupdate.plist');
        writeFileAtomic(
          plistFile,
          renderMacLaunchAgentAutoupdate({
            installDir: plan.hostDir,
            channel: autoupdate,
            port,
            nodePath,
          }),
          0o644
        );
        autoupdateUnits.push(plistFile);
        serviceCommands.push(`launchctl load -w ${plistFile}`);
      }
    }

    if (dailyBackup) {
      if (platform === 'linux') {
        const targetDir = canEnableServices
          ? join(homeDir, '.config', 'systemd', 'user')
          : join(installDir, 'systemd');
        mkdirSync(targetDir, { recursive: true, mode: 0o700 });
        const units = renderLinuxBackupUnits({
          installDir: plan.hostDir,
          retainDays: options.retainDays,
          nodePath,
        });
        const svcFile = join(targetDir, 'panoptes-backup.service');
        const tmrFile = join(targetDir, 'panoptes-backup.timer');
        writeFileAtomic(svcFile, units.service, 0o644);
        writeFileAtomic(tmrFile, units.timer, 0o644);
        backupUnits.push(svcFile, tmrFile);
        if (canEnableServices) {
          const reload = exec('systemctl', ['--user', 'daemon-reload']);
          const enable =
            reload.status === 0
              ? exec('systemctl', ['--user', 'enable', '--now', 'panoptes-backup.timer'])
              : reload;
          if (enable.status !== 0) {
            dailyBackupDoctor = 'warn';
            serviceCommands.push(
              'systemctl --user daemon-reload && systemctl --user enable --now panoptes-backup.timer'
            );
          }
        } else {
          serviceCommands.push(
            `cp ${svcFile} ${tmrFile} ~/.config/systemd/user/ && systemctl --user daemon-reload && systemctl --user enable --now panoptes-backup.timer`
          );
        }
      } else if (platform === 'darwin') {
        const launchDir = canEnableServices
          ? join(homeDir, 'Library', 'LaunchAgents')
          : join(installDir, 'launchd');
        mkdirSync(launchDir, { recursive: true, mode: 0o755 });
        const plistFile = join(launchDir, 'io.eventools.panoptes.backup.plist');
        writeFileAtomic(
          plistFile,
          renderMacLaunchAgentBackup({
            installDir: plan.hostDir,
            retainDays: options.retainDays,
            nodePath,
          }),
          0o644
        );
        backupUnits.push(plistFile);
        serviceCommands.push(`launchctl load -w ${plistFile}`);
      }
    }

    // 11. Compose config validation + pull/migrate/up + /healthz wait
    const doctor = {
      composeConfig: 'not_run',
      health: 'not_run',
      healthDetail: '',
      autoupdate: autoupdateDoctor,
      dailyBackup: dailyBackupDoctor,
    };

    const composeBaseFiles = ['docker-compose.yml'];
    if (accessMode === 'cloudflare-access') composeBaseFiles.push('compose.access.yaml');
    composeBaseFiles.push('compose.local.yaml');

    const allComposeFilesPresent =
      mode !== 'bare-metal' && composeBaseFiles.every((file) => existsSync(join(installDir, file)));

    if (mode !== 'bare-metal' && allComposeFilesPresent && runtime.composeBinary) {
      const composeArgs = [
        ...runtime.composeArgs,
        ...composeBaseFiles.flatMap((file) => ['-f', file]),
        ...(scannerEnabled ? ['--profile', 'scanner'] : []),
      ];
      const checkRes = exec(runtime.composeBinary, [...composeArgs, 'config', '-q'], {
        cwd: installDir,
        timeoutMs: 20_000,
      });
      if (checkRes.status !== 0) {
        doctor.composeConfig = 'fail';
        throw new WizardError(
          'compose_invalid',
          `Compose configuration validation failed: ${(checkRes.stderr || checkRes.stdout).trim()}`
        );
      }
      doctor.composeConfig = 'pass';

      if (!options.dryRun && !options.noLaunch) {
        if (!options.json) {
          output.write(`  Pulling Panoptes images (${channel})...\n`);
        }
        const pullRes = exec(runtime.composeBinary, [...composeArgs, 'pull'], {
          cwd: installDir,
          timeoutMs: 300_000,
          inheritStdio: !options.json,
        });
        if (pullRes.status !== 0) {
          throw new WizardError(
            'pull_failed',
            `Image pull failed: ${(pullRes.stderr || pullRes.stdout).trim()}`
          );
        }

        if (!options.json) {
          output.write('  Starting PostgreSQL, running migrations, and launching services...\n');
        }
        const upRes = exec(runtime.composeBinary, [...composeArgs, 'up', '-d', '--wait'], {
          cwd: installDir,
          timeoutMs: 300_000,
          inheritStdio: !options.json,
        });
        if (upRes.status !== 0) {
          throw new WizardError(
            'launch_failed',
            `Service startup failed: ${(upRes.stderr || upRes.stdout).trim()}`
          );
        }

        const healthUrl = `http://127.0.0.1:${port}/healthz`;
        const health = await waitForHealth(healthUrl, 60, deps);
        if (health.ok) {
          doctor.health = 'pass';
          doctor.healthDetail = `${health.migrations} migrations applied`;
        } else {
          doctor.health = 'fail';
          doctor.healthDetail = health.reason;
        }

        if (demo && existsSync(join(installDir, 'scripts', 'demo-seed.mjs'))) {
          exec(nodePath, [join(installDir, 'scripts', 'demo-seed.mjs')], {
            cwd: installDir,
            timeoutMs: 60_000,
          });
        }
      } else {
        doctor.healthDetail = options.dryRun ? 'dry-run skipped launch' : 'launch deferred to host';
      }
    } else if (mode === 'bare-metal') {
      doctor.healthDetail = 'build and start bare-metal services to verify';
    }

    const result = {
      exitCode: doctor.health === 'fail' ? 1 : 0,
      mode,
      demo,
      dryRun: options.dryRun,
      noLaunch: options.noLaunch,
      installDir,
      hostDir: plan.hostDir,
      composeBinary: runtime.composeBinary,
      port,
      clientPort,
      dbPort,
      dbName: options.dbName,
      publicUrl,
      mcpUrl,
      channel,
      accessMode,
      scannerEnabled,
      nucleiPassive,
      nucleiHosts,
      aiProvider,
      dailyCapUsd,
      monthlyCapUsd,
      zdr,
      providersConfigured: providers.configured,
      autoupdate,
      dailyBackup,
      autoupdateUnits,
      backupUnits,
      serviceCommands,
      mcpQuickstartPath,
      reverseProxySnippet:
        accessMode === 'reverse-proxy'
          ? renderReverseProxySnippet({ proxyType, publicUrl, port })
          : '',
      files: filesReport,
      doctor,
    };

    if (options.json) {
      output.write(JSON.stringify(result, null, 2) + '\n');
    } else {
      output.write(renderSummaryCard(result, fmt));
    }
    return result;
  } finally {
    prompter.close();
  }
}

if (isCommand(import.meta)) {
  try {
    const parsed = parseWizardArgs(process.argv.slice(2), process.env);
    const outcome = await runWizard(parsed);
    process.exitCode = outcome.exitCode ?? 0;
  } catch (error) {
    process.stderr.write(
      `install-wizard: ${error instanceof Error ? error.message : 'Setup failed.'}\n`
    );
    process.exitCode = 1;
  }
}
