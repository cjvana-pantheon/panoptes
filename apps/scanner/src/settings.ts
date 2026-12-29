// The scanner's settings, read once from the environment at start. Nothing in the API or the site
// can set a host, a path or a credential here. Every engine is off unless its setting is exactly
// `true`, so a scanner started with no settings reads nothing and sends nothing.

import { isIP } from 'node:net';
import { tmpdir } from 'node:os';
import path from 'node:path';
import type { AddressSource, ExploitSource, MonitorConfig } from '@panoptes/core';
import { EMPTY_MONITOR_CONFIG } from '@panoptes/core';
import { LITELLM_SETTINGS, type Environment as ModelEnvironment } from '@panoptes/models';
import { type CatalogTie, catalogTie } from './monitor/catalog.js';
import {
  type MonitorSettings,
  catalogTiesForSources,
  readMonitorConfig,
  readMonitorSettings,
  readMonitorSources,
} from './monitor/settings.js';
import { type ImageSettings, readImageSettings } from './images/settings.js';
import { readAddressUrls } from './intel/addresses.js';
import { DEFAULT_EOL_URL } from './intel/eol.js';
import { exploitRefreshOn, readExploitUrls } from './intel/exploits.js';
import { DEFAULT_FEED_URLS, type FeedUrls } from './intel/feeds.js';
import { parseHostAllowlist } from './parity/net.js';
import { readReviewerLogin } from './pulls/settings.js';
import type { Engines } from './schedule.js';
import { type SupplySettings, readSupplySettings } from './supply/settings.js';

export const DEFAULT_GITHUB_API_URL = 'https://api.github.com';
/** The mark the container health check reads. */
export const HEALTH_FILE = '/tmp/desk-scanner-ready';

export interface OutboundAllowlists {
  probeHosts: string[];
  hostedDriftHosts: string[];
  crawlHosts: string[];
  livenessHosts: string[];
  nucleiHosts: string[];
  pqcTlsHosts: string[];
  hostCisHosts: string[];
}

export interface IntentDriftSettings {
  readonly enabled: boolean;
  readonly allowedRegistryHosts: readonly string[];
  readonly trustedActionOwners: readonly string[];
  readonly typosquatAllowlist: readonly string[];
}

export interface Settings {
  databaseUrl: string;
  engines: Required<Engines>;
  allowlists: OutboundAllowlists;
  /** Where fetched branches are held while they are read. Emptied of leftovers at start. */
  scratchDir: string;
  /** The most one fetched branch may hold on the scratch volume before its fetch is stopped. */
  checkoutMaxBytes: number;
  /** The file that holds the read-only GitHub token. Read at each use, never kept here. */
  tokenFile: string | undefined;
  /** The GitHub REST API base, without a trailing slash. */
  githubApiUrl: string;
  /** Advisory and priority signal feed addresses (OSV, CISA KEV + mirror, EPSS). */
  feeds: FeedUrls;
  /** endoflife.date product API base, without a trailing slash. */
  eolUrl: string;
  /** Open exploit collection settings (off unless intel is enabled and exploits not disabled). */
  exploits: { on: boolean; urls: Record<ExploitSource, string> };
  /** Free address intelligence source URLs (used only when addresses engine is enabled). */
  addresses: { urls: Record<AddressSource, string> };
  /** Package registry supply-chain check settings (off by default). */
  supply: SupplySettings;
  /** Offline PR supply-chain intent-drift settings (active with pulls unless disabled). */
  intentDrift: IntentDriftSettings;
  /** Container image scan settings (off by default). */
  images: ImageSettings;
  /** Absolute path of the pinned opengrep binary, when installed. */
  opengrepBin: string | undefined;
  /** Absolute path of the platform's opengrep rules directory, when installed. */
  opengrepRulesDir: string | undefined;
  /** Absolute path of the pinned gitleaks binary, when installed. */
  gitleaksBin: string | undefined;
  /** Absolute paths of the additional pinned scanner binaries, when installed. */
  kingfisherBin: string | undefined;
  trivyBin: string | undefined;
  trivyDbUpdate: boolean;
  syftBin: string | undefined;
  osvBin: string | undefined;
  zizmorBin: string | undefined;
  actionlintBin: string | undefined;
  nucleiBin: string | undefined;
  /** Read-only posture credential/kubeconfig/SSH key file paths (server-side only). */
  awsCredsFile: string | undefined;
  gcpSaFile: string | undefined;
  azureCredsFile: string | undefined;
  k8sKubeconfigFile: string | undefined;
  hostCisSshKeyFile: string | undefined;
  /** Optional GitHub reviewer login whose pull request comments pulls.scan reads. */
  prReviewerLogin: string | undefined;
  /** Optional explicit DNS server IP addresses for host discovery resolution. */
  dnsServers: readonly string[] | undefined;
  /** Read-only monitor collector source settings (first configured or unconfigured fallback). */
  monitor: MonitorSettings;
  /** All configured monitor collector sources (supports concurrent staging + production). */
  monitorSources: readonly MonitorSettings[];
  /** Optional config-driven extra security_monitor views and base tables. */
  monitorConfig: MonitorConfig;
  /** Repository and branch tied to the primary monitor live catalog, or null. */
  monitorCatalogTie: CatalogTie | null;
  /** Per-source catalog ties mapping source name (e.g. monitor-staging) to repo@branch. */
  monitorCatalogTies: ReadonlyMap<string, CatalogTie | null>;
  /** Optional override path to the vendored cloudflare/security-audit-skill directory. */
  auditSkillDir: string | undefined;
  /** Environment subset forwarded to multi-LLM providers (key file paths, loopback overrides, ZDR). */
  modelEnv: ModelEnvironment;
  healthFile: string | undefined;
}

type Env = Readonly<Record<string, string | undefined>>;

function setting(env: Env, name: string): string | undefined {
  const value = env[name];
  return value === undefined || value === '' ? undefined : value;
}

function refuse(name: string, why: string): never {
  // The value is never quoted: a mistyped setting can hold a credential.
  throw new Error(`${name} ${why}`);
}

function absolutePath(env: Env, name: string): string | undefined {
  const value = setting(env, name);
  if (value !== undefined && (!path.isAbsolute(value) || value.includes('\0')))
    refuse(name, 'must be an absolute path');
  return value;
}

/**
 * Validates a service or feed URL: an https URL with no credentials, query or fragment. Plain
 * http is accepted only for the loopback and for a single-label host, which names a stand-in on a
 * private container network and can never be a public server.
 */
function serviceUrl(env: Env, name: string, fallback: string): string {
  const value = setting(env, name);
  if (value === undefined) return fallback;
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return refuse(name, 'must be an https URL');
  }
  const local =
    url.hostname === 'localhost' || url.hostname === '127.0.0.1' || !url.hostname.includes('.');
  if (
    (url.protocol !== 'https:' && !(url.protocol === 'http:' && local)) ||
    url.username !== '' ||
    url.password !== '' ||
    url.search !== '' ||
    url.hash !== ''
  )
    refuse(name, 'must be an https URL with no credentials, query or fragment');
  return (url.origin + url.pathname).replace(/\/+$/, '');
}

export const DEFAULT_CHECKOUT_MAX_MB = 2048;

/** Whole megabytes from 16 to 65536; 2048 unless set. */
function checkoutLimit(env: Env): number {
  const name = 'PANOPTES_SCANNER_CHECKOUT_MAX_MB';
  const value = setting(env, name);
  if (value === undefined) return DEFAULT_CHECKOUT_MAX_MB;
  const megabytes = /^[0-9]{1,5}$/.test(value) ? Number(value) : Number.NaN;
  if (!(megabytes >= 16 && megabytes <= 65_536))
    refuse(name, 'must be a whole number of megabytes from 16 to 65536');
  return megabytes;
}

/** Comma-separated IPv4 or IPv6 addresses for DNS resolution, or undefined when blank. */
function dnsServersOf(env: Env): readonly string[] | undefined {
  const name = 'PANOPTES_SCANNER_DNS_SERVERS';
  const raw = setting(env, name);
  if (raw === undefined) return undefined;
  const servers = raw
    .split(',')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (servers.length === 0) return undefined;
  if (servers.some((entry) => isIP(entry) === 0))
    refuse(name, 'must be comma-separated IP addresses');
  return servers;
}

const REGISTRY_HOST_RE =
  /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
const GITHUB_OWNER_RE = /^[a-z0-9](?:[a-z0-9-]{0,38})$/i;
const PACKAGE_ALLOWLIST_RE = /^[@a-z0-9._/-]{1,214}$/i;

function readCsvList(
  env: Env,
  name: string,
  pattern: RegExp,
  why: string,
  lowercase = true
): readonly string[] {
  const raw = setting(env, name);
  if (raw === undefined) return [];
  const items = raw
    .split(',')
    .map((entry) => (lowercase ? entry.trim().toLowerCase() : entry.trim()))
    .filter((entry) => entry.length > 0);
  if (items.length > 200) refuse(name, 'must list at most 200 entries');
  for (const item of items) {
    if (!pattern.test(item)) refuse(name, why);
  }
  return [...new Set(items)];
}

export function readSettings(env: Env): Settings {
  const databaseUrl =
    setting(env, 'PANOPTES_SCANNER_DATABASE_URL') ?? setting(env, 'PANOPTES_APP_DATABASE_URL');
  if (databaseUrl === undefined) throw new Error('PANOPTES_APP_DATABASE_URL is not set');
  const engines: Required<Engines> = {
    inventory: env.PANOPTES_SCANNER_INVENTORY_ENABLED === 'true',
    posture: env.PANOPTES_SCANNER_POSTURE_ENABLED === 'true',
    intel: env.PANOPTES_SCANNER_INTEL_ENABLED === 'true',
    supply: env.PANOPTES_SCANNER_SUPPLY_ENABLED === 'true',
    images: env.PANOPTES_SCANNER_IMAGES_ENABLED === 'true',
    addresses: env.PANOPTES_SCANNER_ADDRESSES_ENABLED === 'true',
    code: env.PANOPTES_SCANNER_CODE_ENABLED === 'true',
    pulls: env.PANOPTES_SCANNER_PULLS_ENABLED === 'true',
    surface: env.PANOPTES_SCANNER_SURFACE_ENABLED === 'true',
    hosts: env.PANOPTES_SCANNER_HOSTS_ENABLED === 'true',
    discovery: env.PANOPTES_SCANNER_DISCOVERY_ENABLED === 'true',
    monitor: env.PANOPTES_SCANNER_MONITOR_ENABLED === 'true',
    deepAudit: env.PANOPTES_SCANNER_DEEP_AUDIT_ENABLED === 'true',
    redteam: env.PANOPTES_SCANNER_REDTEAM_ENABLED === 'true',
    ciem: env.PANOPTES_SCANNER_CIEM_ENABLED === 'true',
    dspm: env.PANOPTES_SCANNER_DSPM_ENABLED === 'true',
    probe: env.PANOPTES_SCANNER_PROBE_ENABLED === 'true',
    hostedDrift: env.PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED === 'true',
    crawl: env.PANOPTES_SCANNER_CRAWL_ENABLED === 'true',
    liveness: env.PANOPTES_SCANNER_LIVENESS_ENABLED === 'true',
    desktopIntegrity:
      env.PANOPTES_DESKTOP_INTEGRITY_ENABLED === 'true' ||
      env.PANOPTES_SCANNER_DESKTOP_INTEGRITY_ENABLED === 'true',
    trivy: env.PANOPTES_SCANNER_TRIVY_ENABLED === 'true',
    kingfisher: env.PANOPTES_SCANNER_KINGFISHER_ENABLED === 'true',
    syft: env.PANOPTES_SCANNER_SYFT_ENABLED === 'true',
    osv: env.PANOPTES_SCANNER_OSV_ENABLED === 'true',
    zizmor: env.PANOPTES_SCANNER_ZIZMOR_ENABLED === 'true',
    actionlint: env.PANOPTES_SCANNER_ACTIONLINT_ENABLED === 'true',
    nucleiPassive: env.PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED === 'true',
    pqc: env.PANOPTES_SCANNER_PQC_ENABLED === 'true',
    cloudPosture: env.PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED === 'true',
    k8sPosture: env.PANOPTES_SCANNER_K8S_POSTURE_ENABLED === 'true',
    hostCis: env.PANOPTES_SCANNER_HOST_CIS_ENABLED === 'true',
  };
  const monitorSources: readonly MonitorSettings[] = engines.monitor ? readMonitorSources(env) : [];
  const monitor: MonitorSettings = engines.monitor
    ? (monitorSources[0] ?? readMonitorSettings(env))
    : { configured: false, label: null, source: 'monitor' };
  const monitorConfig: MonitorConfig = engines.monitor
    ? readMonitorConfig(env)
    : EMPTY_MONITOR_CONFIG;
  const monitorCatalogTies = engines.monitor
    ? catalogTiesForSources(env, monitorSources)
    : new Map<string, CatalogTie | null>();
  const monitorCatalogTie = engines.monitor
    ? (monitorCatalogTies.get(monitor.source) ?? catalogTie(env, monitor.label))
    : null;
  return {
    databaseUrl,
    engines,
    allowlists: {
      probeHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_PROBE_HOSTS,
        'PANOPTES_SCANNER_PROBE_HOSTS'
      ),
      hostedDriftHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS,
        'PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS'
      ),
      crawlHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_CRAWL_HOSTS,
        'PANOPTES_SCANNER_CRAWL_HOSTS'
      ),
      livenessHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_LIVENESS_HOSTS,
        'PANOPTES_SCANNER_LIVENESS_HOSTS'
      ),
      nucleiHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_NUCLEI_HOSTS,
        'PANOPTES_SCANNER_NUCLEI_HOSTS'
      ),
      pqcTlsHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_PQC_TLS_HOSTS,
        'PANOPTES_SCANNER_PQC_TLS_HOSTS'
      ),
      hostCisHosts: parseHostAllowlist(
        env.PANOPTES_SCANNER_HOST_CIS_HOSTS,
        'PANOPTES_SCANNER_HOST_CIS_HOSTS'
      ),
    },
    scratchDir:
      absolutePath(env, 'PANOPTES_SCANNER_SCRATCH_DIR') ?? path.join(tmpdir(), 'panoptes-scratch'),
    checkoutMaxBytes: checkoutLimit(env) * 1024 * 1024,
    tokenFile: absolutePath(env, 'PANOPTES_SCANNER_GITHUB_TOKEN_FILE'),
    githubApiUrl: serviceUrl(env, 'PANOPTES_SCANNER_GITHUB_API_URL', DEFAULT_GITHUB_API_URL),
    feeds: {
      osv: serviceUrl(env, 'PANOPTES_SCANNER_OSV_URL', DEFAULT_FEED_URLS.osv),
      kev: serviceUrl(env, 'PANOPTES_SCANNER_KEV_URL', DEFAULT_FEED_URLS.kev),
      kevMirror: serviceUrl(env, 'PANOPTES_SCANNER_KEV_MIRROR_URL', DEFAULT_FEED_URLS.kevMirror),
      epss: serviceUrl(env, 'PANOPTES_SCANNER_EPSS_URL', DEFAULT_FEED_URLS.epss),
    },
    eolUrl: serviceUrl(env, 'PANOPTES_SCANNER_EOL_URL', DEFAULT_EOL_URL),
    exploits: {
      on: exploitRefreshOn(env),
      urls: readExploitUrls(env),
    },
    addresses: {
      urls: readAddressUrls(env),
    },
    supply: readSupplySettings({
      ...env,
      PANOPTES_SCANNER_SUPPLY_ENABLED: engines.supply ? 'true' : 'false',
    }),
    intentDrift: {
      enabled: engines.pulls && env.PANOPTES_SCANNER_INTENT_DRIFT_ENABLED !== 'false',
      allowedRegistryHosts: readCsvList(
        env,
        'PANOPTES_SCANNER_INTENT_DRIFT_ALLOWED_REGISTRY_HOSTS',
        REGISTRY_HOST_RE,
        'must be comma-separated registry hostnames'
      ),
      trustedActionOwners: readCsvList(
        env,
        'PANOPTES_SCANNER_INTENT_DRIFT_TRUSTED_ACTION_OWNERS',
        GITHUB_OWNER_RE,
        'must be comma-separated GitHub owner logins'
      ),
      typosquatAllowlist: readCsvList(
        env,
        'PANOPTES_SCANNER_INTENT_DRIFT_TYPOSQUAT_ALLOWLIST',
        PACKAGE_ALLOWLIST_RE,
        'must be comma-separated package or action names'
      ),
    },
    images: readImageSettings({
      ...env,
      PANOPTES_SCANNER_IMAGES_ENABLED: engines.images ? 'true' : 'false',
    }),
    opengrepBin: absolutePath(env, 'PANOPTES_SCANNER_OPENGREP_BIN'),
    opengrepRulesDir: absolutePath(env, 'PANOPTES_SCANNER_OPENGREP_RULES'),
    gitleaksBin: absolutePath(env, 'PANOPTES_SCANNER_GITLEAKS_BIN'),
    kingfisherBin: absolutePath(env, 'PANOPTES_SCANNER_KINGFISHER_BIN'),
    trivyBin: absolutePath(env, 'PANOPTES_SCANNER_TRIVY_BIN'),
    trivyDbUpdate: env.PANOPTES_SCANNER_TRIVY_DB_UPDATE === 'true',
    syftBin: absolutePath(env, 'PANOPTES_SCANNER_SYFT_BIN'),
    osvBin: absolutePath(env, 'PANOPTES_SCANNER_OSV_BIN'),
    zizmorBin: absolutePath(env, 'PANOPTES_SCANNER_ZIZMOR_BIN'),
    actionlintBin: absolutePath(env, 'PANOPTES_SCANNER_ACTIONLINT_BIN'),
    nucleiBin: absolutePath(env, 'PANOPTES_SCANNER_NUCLEI_BIN'),
    awsCredsFile: absolutePath(env, 'PANOPTES_AWS_CREDS_FILE'),
    gcpSaFile: absolutePath(env, 'PANOPTES_GCP_SA_FILE'),
    azureCredsFile: absolutePath(env, 'PANOPTES_AZURE_CREDS_FILE'),
    k8sKubeconfigFile: absolutePath(env, 'PANOPTES_SCANNER_K8S_KUBECONFIG_FILE'),
    hostCisSshKeyFile: absolutePath(env, 'PANOPTES_SCANNER_HOST_CIS_SSH_KEY_FILE'),
    prReviewerLogin: readReviewerLogin(env),
    dnsServers: dnsServersOf(env),
    monitor,
    monitorSources,
    monitorConfig,
    monitorCatalogTie,
    monitorCatalogTies,
    auditSkillDir: absolutePath(env, 'PANOPTES_SCANNER_AUDIT_SKILL_DIR'),
    modelEnv: {
      PANOPTES_OPENROUTER_KEY_FILE: env.PANOPTES_OPENROUTER_KEY_FILE,
      PANOPTES_OPENROUTER_BASE_URL: env.PANOPTES_OPENROUTER_BASE_URL,
      PANOPTES_ANTHROPIC_KEY_FILE: env.PANOPTES_ANTHROPIC_KEY_FILE,
      PANOPTES_ANTHROPIC_BASE_URL: env.PANOPTES_ANTHROPIC_BASE_URL,
      PANOPTES_OPENAI_KEY_FILE: env.PANOPTES_OPENAI_KEY_FILE,
      PANOPTES_OPENAI_BASE_URL: env.PANOPTES_OPENAI_BASE_URL,
      PANOPTES_GEMINI_KEY_FILE: env.PANOPTES_GEMINI_KEY_FILE,
      PANOPTES_GEMINI_BASE_URL: env.PANOPTES_GEMINI_BASE_URL,
      PANOPTES_OLLAMA_KEY_FILE: env.PANOPTES_OLLAMA_KEY_FILE,
      PANOPTES_OLLAMA_BASE_URL: env.PANOPTES_OLLAMA_BASE_URL,
      PANOPTES_OLLAMA_ALLOW_LAN: env.PANOPTES_OLLAMA_ALLOW_LAN,
      PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS: env.PANOPTES_OLLAMA_ALLOW_REMOTE_HTTPS,
      PANOPTES_LLAMACPP_KEY_FILE: env.PANOPTES_LLAMACPP_KEY_FILE,
      PANOPTES_LLAMACPP_BASE_URL: env.PANOPTES_LLAMACPP_BASE_URL,
      PANOPTES_LLAMACPP_MODEL: env.PANOPTES_LLAMACPP_MODEL,
      PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK: env.PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK,
      PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS: env.PANOPTES_LLAMACPP_ALLOW_REMOTE_HTTPS,
      PANOPTES_LITELLM_KEY_FILE: env.PANOPTES_LITELLM_KEY_FILE,
      ...Object.fromEntries(LITELLM_SETTINGS.map((name) => [name, env[name]])),
      ACTIONS_ID_TOKEN_REQUEST_URL: env.ACTIONS_ID_TOKEN_REQUEST_URL,
      ACTIONS_ID_TOKEN_REQUEST_TOKEN: env.ACTIONS_ID_TOKEN_REQUEST_TOKEN,
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: env.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE,
    },
    healthFile: env.PANOPTES_SCANNER_HEALTHCHECK === '1' ? HEALTH_FILE : undefined,
  };
}
