// The scanner process. It reads its settings from the environment, connects as the runtime role,
// registers a handler for each engine that is switched on and runs the job loop beside the
// schedule. On SIGTERM or SIGINT it stops claiming, waits for the running job up to LOOP_GRACE_MS
// (a job cut off then is left to its lease and picked up by the next scanner), then closes the
// pool, inside Compose's 20 s stop grace.

import { existsSync, realpathSync } from 'node:fs';
import { mkdir, readdir, rm, writeFile } from 'node:fs/promises';
import { hostname } from 'node:os';
import path from 'node:path';
import {
  ADDRESSES_REFRESH,
  ADDRESSES_TRUNCATE,
  AUDIT_DIFF_REVIEW,
  AUDIT_UNIT_REVIEW,
  CIEM_SCAN,
  CLOUD_POSTURE_SCAN,
  CODE_SCAN,
  CRAWL_SITE,
  DEPENDABOT_CHECK,
  DESKTOP_INTEGRITY,
  DSPM_SCAN,
  MONITOR_CATALOG,
  MONITOR_COLLECT,
  HISTORY_SCAN,
  HOST_CIS_SCAN,
  HOSTED_DRIFT,
  HOSTS_RESOLVE,
  IMAGES_SCAN,
  INTEL_MATCH,
  INTEL_REFRESH,
  INVENTORY_SYNC,
  K8S_POSTURE_SCAN,
  NUCLEI_PASSIVE_SCAN,
  REDTEAM_AGENT,
  REDTEAM_OFFENSIVE,
  REDTEAM_MAP,
  REDTEAM_TEST,
  PQC_SCAN,
  PQC_TLS_PROBE,
  PROBE_FUNCTIONS,
  PULLS_SCAN,
  REPOS_DISCOVER,
  SBOM_GENERATE,
  SECRETS_LIVENESS,
  SUPPLY_CHECK,
  SURFACE_CHECK,
  loadActiveModelProvider,
  recomputeChains,
} from '@panoptes/capabilities';
import type { ModelProvider } from '@panoptes/core';
import { type Sql, createDb } from '@panoptes/db';
import { z } from 'zod';
import { type DeepAuditConfig, auditDiffReview, auditUnitReview } from './audit/engine.js';
import type { OptionalCodeEnginesConfig } from './code/engine.js';
import { historyScan } from './code/history.js';
import { codeScan } from './code/scan.js';
import {
  addressesTruncate,
  monitorCatalog,
  monitorCollect,
  recordConfiguredSources,
} from './monitor/handlers.js';
import { reposDiscover } from './github/repos.js';
import { recomputeRepoChains } from './graph/build.js';
import { dnsResolver, hostsResolve } from './hosts/resolve.js';
import { ALLOWED_REGISTRIES, IMAGE_LIMITS } from './images/registry.js';
import { imagesScan } from './images/scan.js';
import { addressesRefresh } from './intel/addresses.js';
import { intelMatch } from './intel/match.js';
import { intelRefresh } from './intel/refresh.js';
import { inventorySync } from './inventory/sync.js';
import { type JobHandler, type LogLine, runLoop } from './loop.js';
import { ciemScan } from './parity/ciem.js';
import { crawlSite } from './parity/crawl.js';
import { dspmScan } from './parity/dspm.js';
import { hostedDriftCheck } from './parity/hosted-drift.js';
import { secretsLiveness } from './parity/liveness.js';
import { probeFunctions } from './parity/probe.js';
import { type PlatformMatch, dependabotCheck } from './posture/dependabot.js';
import { cloudCspmScan } from './posture/cloud-cspm.js';
import { hostCisScan } from './posture/host-cis.js';
import { k8sKspmScan } from './posture/k8s-kspm.js';
import { pqcScan } from './pqc/cbom.js';
import { pqcTlsProbe } from './pqc/tls-probe.js';
import { pullAdvisoryMatcher, pullsScan } from './pulls/scan.js';
import { runSchedule } from './schedule.js';
import { type Settings, readSettings } from './settings.js';
import { pullSupplyCheck, supplyCheck } from './supply/check.js';
import { desktopIntegrityCheck } from './supply/desktop-integrity.js';
import {
  CRATES_GAP_MS,
  REGISTRY_TIMEOUT_MS,
  type RegistryClient,
  registryUserAgent,
} from './supply/registry.js';
import { surfaceCheck } from './surface/check.js';
import { redteamAgent } from './redteam/agent.js';
import { redteamMap } from './redteam/map.js';
import { redteamOffensive } from './redteam/offensive.js';
import { redteamProbe } from './redteam/probe.js';
import { nucleiPassiveScan } from './thirdparty/nuclei-passive.js';
import { sbomGenerate } from './thirdparty/syft.js';
import { type TokenSource, tokenSource } from './token.js';

const POLL_MS = 1_000;
/** How long a stop waits for the running job. */
const LOOP_GRACE_MS = 12_000;
/** How long a stop gives the pool. */
const CLOSE_SECONDS = 3;
/** Prefixes of the directories a job makes in the scratch directory. */
export const SCRATCH_PREFIXES = [
  'sync-',
  'scan-',
  'history-',
  'history-scan-',
  'pull-',
  'audit-',
  'ciem-',
  'dspm-',
  'sbom-',
  'pqc-',
  'kspm-',
  'nuclei-',
  'redteam-',
] as const;

// Log only fixed application messages. A driver or provider exception can
// include a URL, a database statement or remote output.
function note(message: string): void {
  process.stderr.write(message + '\n');
}
function line(fields: LogLine): void {
  process.stderr.write(`${JSON.stringify({ at: new Date().toISOString(), ...fields })}\n`);
}

function fatal(): never {
  note('Scanner could not continue.');
  process.exit(1);
}

/** `scanner-<host>-<pid>`, with anything but letters, digits, `.`, `_` and `-` made `-`. */
function workerName(): string {
  return `scanner-${hostname()}-${process.pid}`.replace(/[^A-Za-z0-9._-]/g, '-').slice(0, 200);
}

async function readPlatformMatches(db: Sql, repoId: string): Promise<PlatformMatch[]> {
  return db<PlatformMatch[]>`
    select m.ecosystem, m.package, m.state, m.versions, t.key, t.identifiers
    from intel_matches m join intel_items t on t.id = m.intel_item_id
    where m.repo_id = ${repoId}
      and m.state in ('open', 'awaiting_promotion', 'suppressed')`;
}

const URL_TOKEN_RE = /\bhttps?:\/\/[^\s"'`<>]+/gi;

const SCANNER_SECRET_PATTERNS: readonly RegExp[] = [
  /\bsk-or-v1-[A-Za-z0-9!#$%&()*+,./:;=?@[\\\]^_{|}~-]{8,}/g,
  /\bsk-ant-[A-Za-z0-9_-]{20,240}/g,
  /\bsk-(?:proj-|svcacct-)[A-Za-z0-9_-]{20,240}/g,
  /\bAIza[0-9A-Za-z_-]{30,60}/g,
  /\b(?:gh[pousr]|github_pat)_[A-Za-z0-9_]{16,}/g,
  /\bpanoptes_[A-Za-z0-9]{8}_[A-Za-z0-9]{32}/g,
  /\bpansl_[A-Za-z0-9]{32}/g,
  /(?<=:[/][/][^\s/:@"'`]{0,128}:)[^\s/@"'`]{1,256}(?=@)/g,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi,
];

function redactSlackWebhookUrls(text: string): string {
  return text.replace(URL_TOKEN_RE, (candidate) => {
    try {
      const parsed = new URL(candidate);
      if (
        parsed.protocol === 'https:' &&
        parsed.hostname.toLowerCase() === 'hooks.slack.com' &&
        (parsed.pathname.startsWith('/services/') || parsed.pathname.startsWith('/workflows/'))
      ) {
        return '[redacted]';
      }
    } catch {
      // Leave malformed URL tokens for downstream redaction rules.
    }
    return candidate;
  });
}

function addSecretVariants(set: Set<string>, raw: string | undefined): void {
  if (raw === undefined || raw.length < 4) return;
  const forms = new Set<string>([raw, encodeURIComponent(raw)]);
  try {
    forms.add(decodeURIComponent(raw));
  } catch {
    // Malformed percent-encoding keeps the literal form only.
  }
  for (const form of [...forms]) {
    if (form.length < 4) continue;
    set.add(form);
    const b64 = Buffer.from(form, 'utf8').toString('base64');
    if (b64.length >= 4) set.add(b64);
  }
}

function databaseUrlPassword(urlText: string): string | undefined {
  try {
    const parsed = new URL(urlText);
    return parsed.password.length > 0 ? parsed.password : undefined;
  } catch {
    return undefined;
  }
}

/**
 * Builds a redactor that scrubs the GitHub token, both scanner and monitor database passwords
 * (raw, URL-encoded, and base64), URL credentials, Bearer/Basic headers, and known token shapes
 * (OpenRouter, GitHub, panoptes_, pansl_).
 */
export function redactorFor(settings: Settings, token: TokenSource): (text: string) => string {
  const needles = new Set<string>();
  const allMonitor = [settings.monitor, ...settings.monitorSources];
  for (const entry of allMonitor) {
    if ('connection' in entry && entry.connection.password.length > 0) {
      addSecretVariants(needles, entry.connection.password);
    }
  }
  addSecretVariants(needles, databaseUrlPassword(settings.databaseUrl));
  // Longest first so a shorter credential substring never leaves fragments of a longer secret.
  const orderedNeedles = [...needles].sort((a, b) => b.length - a.length);
  return (text: string): string => {
    let out = token.redact(text);
    for (const needle of orderedNeedles) out = out.replaceAll(needle, '[redacted]');
    out = redactSlackWebhookUrls(out);
    for (const pattern of SCANNER_SECRET_PATTERNS) out = out.replace(pattern, '[redacted]');
    return out;
  };
}

/** The handlers of the engines that are switched on. An engine that is off has no handler. */
export function handlersFor(
  settings: Settings,
  token: TokenSource,
  provider?: ModelProvider,
  db?: Sql
): Map<string, JobHandler> {
  const handlers = new Map<string, JobHandler>();
  const opengrep =
    settings.opengrepBin !== undefined && settings.opengrepRulesDir !== undefined
      ? { command: settings.opengrepBin, rulesDir: settings.opengrepRulesDir }
      : undefined;
  const gitleaks =
    settings.gitleaksBin !== undefined ? { command: settings.gitleaksBin } : undefined;
  const optionalEngines: OptionalCodeEnginesConfig = {
    ...(settings.engines.trivy && settings.trivyBin !== undefined
      ? { trivy: { command: settings.trivyBin, dbUpdate: settings.trivyDbUpdate } }
      : {}),
    ...(settings.engines.kingfisher && settings.kingfisherBin !== undefined
      ? { kingfisher: { command: settings.kingfisherBin } }
      : {}),
    ...(settings.engines.osv && settings.osvBin !== undefined
      ? { osv: { command: settings.osvBin } }
      : {}),
    ...(settings.engines.zizmor && settings.zizmorBin !== undefined
      ? { zizmor: { command: settings.zizmorBin } }
      : {}),
    ...(settings.engines.actionlint && settings.actionlintBin !== undefined
      ? { actionlint: { command: settings.actionlintBin } }
      : {}),
  };
  const hasOptionalCodeEngines = Object.keys(optionalEngines).length > 0;
  // Each engine adds its handler here, behind its own switch.
  if (settings.engines.inventory)
    handlers.set(
      INVENTORY_SYNC,
      inventorySync({
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
        queueIntelMatch: settings.engines.intel,
        queueCodeScan: settings.engines.code,
        queuePqcScan: settings.engines.pqc,
        queueSbomGenerate: settings.engines.syft,
        queueCiemScan: settings.engines.ciem,
        queueDspmScan: settings.engines.dspm,
      })
    );
  if (settings.engines.posture)
    handlers.set(
      DEPENDABOT_CHECK,
      dependabotCheck({
        token: () => token.read(),
        apiUrl: settings.githubApiUrl,
        matches: readPlatformMatches,
      })
    );
  const supplyRegistry: RegistryClient | undefined = settings.engines.supply
    ? {
        fetch,
        urls: settings.supply.urls,
        userAgent: registryUserAgent(settings.supply.contact),
        timeoutMs: REGISTRY_TIMEOUT_MS,
        cratesGapMs: CRATES_GAP_MS,
      }
    : undefined;
  if (settings.engines.intel) {
    handlers.set(
      INTEL_MATCH,
      intelMatch({
        feeds: settings.feeds,
        github: { apiUrl: settings.githubApiUrl, token: () => token.read() },
        ...(settings.engines.code ? { recomputeChains: recomputeRepoChains } : {}),
      })
    );
    handlers.set(
      INTEL_REFRESH,
      intelRefresh({
        feeds: settings.feeds,
        eolUrl: settings.eolUrl,
        exploits: settings.exploits,
      })
    );
  }
  if (supplyRegistry !== undefined) {
    handlers.set(
      SUPPLY_CHECK,
      supplyCheck({
        on: true,
        registry: supplyRegistry,
        github: { apiUrl: settings.githubApiUrl, token: () => token.read(), fetch },
        newDays: settings.supply.newDays,
      })
    );
  }
  if (settings.engines.images) {
    // Container image scans are strictly anonymous: never pass the GitHub token here.
    handlers.set(
      IMAGES_SCAN,
      imagesScan({
        on: true,
        client: {
          ...IMAGE_LIMITS,
          registries: ALLOWED_REGISTRIES,
          ...(settings.images.override === undefined ? {} : { override: settings.images.override }),
          allowPrivate: settings.images.allowPrivate,
          platform: settings.images.platform,
        },
        osvUrl: settings.feeds.osv,
        fetch,
      })
    );
  }
  if (settings.engines.addresses) {
    handlers.set(ADDRESSES_REFRESH, addressesRefresh(settings.addresses.urls, fetch, true));
  }
  if (settings.engines.code) {
    handlers.set(
      CODE_SCAN,
      codeScan({
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
        ...(opengrep === undefined ? {} : { opengrep }),
        ...(gitleaks === undefined ? {} : { gitleaks }),
        ...(hasOptionalCodeEngines ? { optionalEngines } : {}),
      })
    );
    handlers.set(
      HISTORY_SCAN,
      historyScan({
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        ...(gitleaks === undefined ? {} : { gitleaks }),
      })
    );
  }
  if (settings.engines.pulls) {
    handlers.set(
      PULLS_SCAN,
      pullsScan({
        scratchDir: settings.scratchDir,
        github: { apiUrl: settings.githubApiUrl, token: () => token.read(), fetch },
        scan: {
          ...(opengrep === undefined ? {} : { opengrep }),
          ...(gitleaks === undefined ? {} : { gitleaks }),
          ...(hasOptionalCodeEngines ? { optionalEngines } : {}),
        },
        ...(settings.engines.intel
          ? { matchVersions: pullAdvisoryMatcher(settings.feeds.osv, fetch) }
          : {}),
        ...(supplyRegistry === undefined
          ? {}
          : {
              checkSupply: pullSupplyCheck(supplyRegistry, { newDays: settings.supply.newDays }),
            }),
        ...(settings.prReviewerLogin === undefined
          ? {}
          : { reviewerLogin: settings.prReviewerLogin }),
        intentDrift: !settings.intentDrift.enabled
          ? false
          : {
              ...(settings.intentDrift.allowedRegistryHosts.length === 0
                ? {}
                : { allowedRegistryHosts: settings.intentDrift.allowedRegistryHosts }),
              ...(settings.intentDrift.trustedActionOwners.length === 0
                ? {}
                : { trustedActionOwners: settings.intentDrift.trustedActionOwners }),
              ...(settings.intentDrift.typosquatAllowlist.length === 0
                ? {}
                : { typosquatAllowlist: settings.intentDrift.typosquatAllowlist }),
            },
      })
    );
  }
  if (settings.engines.surface) handlers.set(SURFACE_CHECK, surfaceCheck());
  if (settings.engines.hosts)
    handlers.set(
      HOSTS_RESOLVE,
      hostsResolve({ on: true, resolver: dnsResolver(settings.dnsServers ?? []) })
    );
  if (settings.engines.discovery)
    handlers.set(
      REPOS_DISCOVER,
      reposDiscover({ token: () => token.read(), apiUrl: settings.githubApiUrl })
    );
  if (settings.engines.monitor) {
    const sources =
      settings.monitorSources.length > 0 ? settings.monitorSources : [settings.monitor];
    handlers.set(
      MONITOR_COLLECT,
      monitorCollect(sources, undefined, { monitorConfig: settings.monitorConfig })
    );
    handlers.set(
      MONITOR_CATALOG,
      monitorCatalog(
        sources,
        settings.monitorCatalogTies.size > 0
          ? settings.monitorCatalogTies
          : settings.monitorCatalogTie,
        { recomputeChains }
      )
    );
    handlers.set(ADDRESSES_TRUNCATE, addressesTruncate());
  }
  if (settings.engines.deepAudit) {
    const baseAuditConfig = {
      scratchDir: settings.scratchDir,
      token: () => token.read(),
      checkoutMaxBytes: settings.checkoutMaxBytes,
      ...(settings.auditSkillDir === undefined ? {} : { skillDir: settings.auditSkillDir }),
    };
    const wrapDeepAudit = (factory: (cfg: DeepAuditConfig) => JobHandler): JobHandler => {
      if (provider !== undefined) {
        return factory({ ...baseAuditConfig, provider });
      }
      return async (job, ctx) => {
        const modelDb = db ?? ctx.db;
        const active = await loadActiveModelProvider(modelDb, settings.modelEnv);
        if (!active.zdrEnforced) {
          const runId = extractRunId(job.payload.text);
          if (runId !== undefined) {
            await modelDb`
              update deep_audit_runs
              set state = 'failed', finished_at = ${new Date()}
              where id = ${runId} and state in ('queued', 'running')`;
          }
          return {
            disabled: true,
            reason: 'zdr_not_enforced',
            provider: active.name,
            units_planned: 0,
            units_reviewed: 0,
            model_calls: 0,
            findings_filed: 0,
          };
        }
        return factory({ ...baseAuditConfig, provider: active.provider })(job, ctx);
      };
    };
    handlers.set(AUDIT_UNIT_REVIEW, wrapDeepAudit(auditUnitReview));
    handlers.set(AUDIT_DIFF_REVIEW, wrapDeepAudit(auditDiffReview));
  }
  if (settings.engines.ciem)
    handlers.set(
      CIEM_SCAN,
      ciemScan({
        enabled: true,
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
      })
    );
  if (settings.engines.dspm)
    handlers.set(
      DSPM_SCAN,
      dspmScan({
        enabled: true,
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
      })
    );
  if (settings.engines.probe)
    handlers.set(
      PROBE_FUNCTIONS,
      probeFunctions({
        enabled: true,
        allowlist: settings.allowlists.probeHosts,
      })
    );
  if (settings.engines.hostedDrift)
    handlers.set(
      HOSTED_DRIFT,
      hostedDriftCheck({
        enabled: true,
        allowlist: settings.allowlists.hostedDriftHosts,
        providerApiOrigins: {
          github_branch_protection: new URL(settings.githubApiUrl).origin,
        },
        tokenFor: (provider) =>
          provider === 'github_branch_protection' ? token.read() : Promise.resolve(undefined),
      })
    );
  if (settings.engines.crawl)
    handlers.set(
      CRAWL_SITE,
      crawlSite({
        enabled: true,
        allowlist: settings.allowlists.crawlHosts,
      })
    );
  if (settings.engines.liveness)
    handlers.set(
      SECRETS_LIVENESS,
      secretsLiveness({
        enabled: true,
        allowlist: settings.allowlists.livenessHosts,
      })
    );
  if (settings.engines.desktopIntegrity)
    handlers.set(
      DESKTOP_INTEGRITY,
      desktopIntegrityCheck({
        enabled: true,
        githubApiUrl: settings.githubApiUrl,
        token: () => token.read(),
      })
    );
  if (settings.engines.syft)
    handlers.set(
      SBOM_GENERATE,
      sbomGenerate({
        scratchDir: settings.scratchDir,
        ...(settings.syftBin === undefined ? {} : { syftBin: settings.syftBin }),
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
      })
    );
  if (settings.engines.pqc) {
    handlers.set(
      PQC_SCAN,
      pqcScan({
        scratchDir: settings.scratchDir,
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
      })
    );
    handlers.set(
      PQC_TLS_PROBE,
      pqcTlsProbe({
        enabled: true,
        allowlist: settings.allowlists.pqcTlsHosts,
      })
    );
  }
  if (settings.engines.cloudPosture)
    handlers.set(
      CLOUD_POSTURE_SCAN,
      cloudCspmScan({
        enabled: true,
      })
    );
  if (settings.engines.k8sPosture)
    handlers.set(
      K8S_POSTURE_SCAN,
      k8sKspmScan({
        enabled: true,
        scratchDir: settings.scratchDir,
        ...(settings.k8sKubeconfigFile === undefined
          ? {}
          : { kubeconfigFile: settings.k8sKubeconfigFile }),
        token: () => token.read(),
        checkoutMaxBytes: settings.checkoutMaxBytes,
      })
    );
  if (settings.engines.hostCis)
    handlers.set(
      HOST_CIS_SCAN,
      hostCisScan({
        enabled: true,
        allowlist: settings.allowlists.hostCisHosts,
      })
    );
  if (settings.engines.nucleiPassive)
    handlers.set(
      NUCLEI_PASSIVE_SCAN,
      nucleiPassiveScan({
        enabled: true,
        allowlist: settings.allowlists.nucleiHosts,
        scratchDir: settings.scratchDir,
        ...(settings.nucleiBin === undefined ? {} : { nucleiBin: settings.nucleiBin }),
      })
    );
  // Red-team jobs are claimable only when their own engine is explicitly enabled. No handler
  // sends target traffic without a workflow's explicit acknowledgement and a fresh scope check.
  // Model calls additionally require a queued agent run and the shared provider/ZDR/spend controls.
  if (settings.engines.redteam === true) {
    handlers.set(
      REDTEAM_MAP,
      redteamMap({
        scratchDir: settings.scratchDir,
        ...(settings.checkoutMaxBytes === undefined
          ? {}
          : { checkoutMaxBytes: settings.checkoutMaxBytes }),
        token: () => token.read(),
      })
    );
    handlers.set(REDTEAM_TEST, redteamProbe());
    handlers.set(REDTEAM_AGENT, redteamAgent({ modelEnv: settings.modelEnv }));
    handlers.set(
      REDTEAM_OFFENSIVE,
      redteamOffensive({
        scratchDir: settings.scratchDir,
        ...(settings.checkoutMaxBytes === undefined
          ? {}
          : { checkoutMaxBytes: settings.checkoutMaxBytes }),
        token: () => token.read(),
      })
    );
  }
  return handlers;
}

const runIdPayloadSchema = z.object({ run_id: z.guid().optional() });

function extractRunId(payloadText: string): string | undefined {
  try {
    const parsed = runIdPayloadSchema.safeParse(JSON.parse(payloadText));
    return parsed.success ? parsed.data.run_id : undefined;
  } catch {
    return undefined;
  }
}

/** Formats the scanner startup status banner across all configured engines. */
export function startupBanner(settings: Settings): string {
  const flag = (on: boolean): string => (on ? 'on' : 'off');
  return (
    'Scanner running. Inventory ' +
    flag(settings.engines.inventory) +
    ', repository settings ' +
    flag(settings.engines.posture) +
    ', intel ' +
    flag(settings.engines.intel) +
    ', supply ' +
    flag(settings.engines.supply) +
    ', images ' +
    flag(settings.engines.images) +
    ', addresses ' +
    flag(settings.engines.addresses) +
    ', code ' +
    flag(settings.engines.code) +
    ', pull requests ' +
    flag(settings.engines.pulls) +
    ', surface ' +
    flag(settings.engines.surface) +
    ', hosts ' +
    flag(settings.engines.hosts) +
    ', discovery ' +
    flag(settings.engines.discovery) +
    ', monitor ' +
    flag(settings.engines.monitor) +
    ', deep audit ' +
    flag(settings.engines.deepAudit) +
    ', ciem ' +
    flag(settings.engines.ciem) +
    ', dspm ' +
    flag(settings.engines.dspm) +
    ', probe ' +
    flag(settings.engines.probe) +
    ', hosted drift ' +
    flag(settings.engines.hostedDrift) +
    ', crawl ' +
    flag(settings.engines.crawl) +
    ', liveness ' +
    flag(settings.engines.liveness) +
    ', desktop integrity ' +
    flag(settings.engines.desktopIntegrity) +
    ', trivy ' +
    flag(settings.engines.trivy) +
    ', kingfisher ' +
    flag(settings.engines.kingfisher) +
    ', syft ' +
    flag(settings.engines.syft) +
    ', osv ' +
    flag(settings.engines.osv) +
    ', zizmor ' +
    flag(settings.engines.zizmor) +
    ', actionlint ' +
    flag(settings.engines.actionlint) +
    ', nuclei passive ' +
    flag(settings.engines.nucleiPassive) +
    ', red team ' +
    flag(settings.engines.redteam) +
    ', pqc ' +
    flag(settings.engines.pqc) +
    ', cloud posture ' +
    flag(settings.engines.cloudPosture) +
    ', k8s posture ' +
    flag(settings.engines.k8sPosture) +
    ', host cis ' +
    flag(settings.engines.hostCis) +
    ', token file ' +
    (settings.tokenFile === undefined ? 'not set' : 'set') +
    '.'
  );
}

/** Makes the scratch directory and removes what a scanner stopped mid-job left in it. */
export async function prepareScratch(scratchDir: string): Promise<void> {
  await mkdir(scratchDir, { recursive: true, mode: 0o700 });
  for (const entry of await readdir(scratchDir)) {
    if (SCRATCH_PREFIXES.some((prefix) => entry.startsWith(prefix)))
      await rm(path.join(scratchDir, entry), { recursive: true, force: true });
  }
}

async function settled(work: Promise<unknown>, ms: number): Promise<void> {
  let timer: NodeJS.Timeout | undefined;
  const late = new Promise<void>((resolve) => {
    timer = setTimeout(resolve, ms);
  });
  await Promise.race([work.then(() => undefined).catch(() => undefined), late]);
  clearTimeout(timer);
}

async function main(): Promise<void> {
  let settings: Settings;
  try {
    settings = readSettings(process.env);
  } catch (error) {
    // readSettings names the setting and never quotes its value.
    note(error instanceof Error ? error.message : 'Scanner settings are invalid.');
    process.exitCode = 1;
    return;
  }
  const db = createDb(settings.databaseUrl);
  const token = tokenSource(settings.tokenFile);
  const shutdown = new AbortController();
  let deadline: NodeJS.Timeout | undefined;
  function stop() {
    if (shutdown.signal.aborted) return;
    shutdown.abort();
    deadline = setTimeout(fatal, LOOP_GRACE_MS + CLOSE_SECONDS * 1000 + 1000);
    deadline.unref();
  }
  process.once('SIGTERM', stop);
  process.once('SIGINT', stop);
  try {
    await prepareScratch(settings.scratchDir);
    if (settings.engines.monitor) {
      await recordConfiguredSources(
        db,
        settings.monitorSources.length > 0 ? settings.monitorSources : [settings.monitor],
        new Date()
      );
    }
    const handlers = handlersFor(settings, token, undefined, db);
    const healthFile = settings.healthFile;
    note(startupBanner(settings));
    if (!shutdown.signal.aborted) {
      const work = Promise.all([
        runLoop({
          db,
          worker: workerName(),
          pollMs: POLL_MS,
          signal: shutdown.signal,
          handlers,
          log: line,
          redact: redactorFor(settings, token),
          onStall: () => {
            note('Scan job did not stop after cancellation. Exiting the scanner.');
            process.exit(1);
          },
        }),
        runSchedule({
          db,
          signal: shutdown.signal,
          engines: settings.engines,
          monitorConfigured: settings.monitorSources.length > 0 || settings.monitor.configured,
          ...(settings.monitorSources.length > 0
            ? { monitorSources: settings.monitorSources.map((entry) => entry.source) }
            : {}),
          log: line,
          ...(healthFile === undefined
            ? {}
            : { onPass: () => writeFile(healthFile, 'ready\n', { mode: 0o600 }) }),
        }),
      ]);
      await new Promise<void>((resolve) => {
        shutdown.signal.addEventListener('abort', () => resolve(), { once: true });
        void work.finally(() => shutdown.abort()).catch(() => undefined);
      });
      await settled(work, LOOP_GRACE_MS);
    }
  } finally {
    stop();
    await settled(db.end({ timeout: CLOSE_SECONDS }), CLOSE_SECONDS * 1000 + 250);
    if (deadline) clearTimeout(deadline);
  }
}

const entry = process.argv[1];
if (
  import.meta.main ??
  (entry && existsSync(entry) && realpathSync(entry) === import.meta.filename)
) {
  process.once('uncaughtException', fatal);
  process.once('unhandledRejection', fatal);
  void main()
    .then(() => process.exit(process.exitCode ?? 0))
    .catch(fatal);
}
