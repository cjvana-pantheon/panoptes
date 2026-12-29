import { chmod, mkdtemp, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { describe, expect, it } from 'vitest';
import { DEFAULT_EOL_URL } from './intel/eol.js';
import { DEFAULT_FEED_URLS } from './intel/feeds.js';
import { DEFAULT_GITHUB_API_URL, readSettings } from './settings.js';
import { TokenUnavailable, tokenSource } from './token.js';

// Built from parts so no credential-shaped literal sits in the tree.
const FAKE = ['fixture', 'reader', 'value', 'Zx9', '0123456789abcdef'].join('_');
const BASE = { PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app@db/panoptes' };

describe('scanner settings', () => {
  it('keeps every engine off and names the upstream defaults unless told otherwise', () => {
    const settings = readSettings(BASE);
    expect(settings).toMatchObject({
      engines: {
        redteam: false,
        inventory: false,
        posture: false,
        intel: false,
        supply: false,
        images: false,
        addresses: false,
        code: false,
        pulls: false,
        surface: false,
        hosts: false,
        discovery: false,
        monitor: false,
        deepAudit: false,
        ciem: false,
        dspm: false,
        probe: false,
        hostedDrift: false,
        crawl: false,
        liveness: false,
        desktopIntegrity: false,
        trivy: false,
        kingfisher: false,
        syft: false,
        osv: false,
        zizmor: false,
        actionlint: false,
        nucleiPassive: false,
        pqc: false,
        cloudPosture: false,
        k8sPosture: false,
        hostCis: false,
      },
      allowlists: {
        probeHosts: [],
        hostedDriftHosts: [],
        crawlHosts: [],
        livenessHosts: [],
        nucleiHosts: [],
        pqcTlsHosts: [],
        hostCisHosts: [],
      },
      githubApiUrl: DEFAULT_GITHUB_API_URL,
      feeds: DEFAULT_FEED_URLS,
      eolUrl: DEFAULT_EOL_URL,
      exploits: { on: false },
      supply: { on: false, newDays: 7 },
      images: { on: false, allowPrivate: false, platform: { os: 'linux', architecture: 'amd64' } },
      tokenFile: undefined,
      opengrepBin: undefined,
      opengrepRulesDir: undefined,
      gitleaksBin: undefined,
      prReviewerLogin: undefined,
      dnsServers: undefined,
      monitor: { configured: false, label: null, source: 'monitor' },
      monitorCatalogTie: null,
      healthFile: undefined,
    });
    expect(settings.scratchDir).toBe(path.join(tmpdir(), 'panoptes-scratch'));
    expect(settings.checkoutMaxBytes).toBe(2048 * 1024 * 1024);
    expect(
      readSettings({ ...BASE, PANOPTES_SCANNER_CHECKOUT_MAX_MB: '512' }).checkoutMaxBytes
    ).toBe(512 * 1024 * 1024);
    for (const bad of ['0', '15', '65537', '1.5', '-1', 'big', '0x10'])
      expect(() => readSettings({ ...BASE, PANOPTES_SCANNER_CHECKOUT_MAX_MB: bad }), bad).toThrow(
        'PANOPTES_SCANNER_CHECKOUT_MAX_MB'
      );
    for (const value of ['', 'false', '0', 'off', 'yes', 'TRUE', ' true']) {
      expect(
        readSettings({
          ...BASE,
          PANOPTES_SCANNER_INVENTORY_ENABLED: value,
          PANOPTES_SCANNER_INTEL_ENABLED: value,
          PANOPTES_SCANNER_SUPPLY_ENABLED: value,
          PANOPTES_SCANNER_IMAGES_ENABLED: value,
          PANOPTES_SCANNER_ADDRESSES_ENABLED: value,
          PANOPTES_SCANNER_CODE_ENABLED: value,
          PANOPTES_SCANNER_PULLS_ENABLED: value,
          PANOPTES_SCANNER_SURFACE_ENABLED: value,
          PANOPTES_SCANNER_HOSTS_ENABLED: value,
          PANOPTES_SCANNER_DISCOVERY_ENABLED: value,
          PANOPTES_SCANNER_MONITOR_ENABLED: value,
          PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: value,
          PANOPTES_SCANNER_REDTEAM_ENABLED: value,
          PANOPTES_SCANNER_CIEM_ENABLED: value,
          PANOPTES_SCANNER_DSPM_ENABLED: value,
          PANOPTES_SCANNER_PROBE_ENABLED: value,
          PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: value,
          PANOPTES_SCANNER_CRAWL_ENABLED: value,
          PANOPTES_SCANNER_LIVENESS_ENABLED: value,
          PANOPTES_DESKTOP_INTEGRITY_ENABLED: value,
          PANOPTES_SCANNER_TRIVY_ENABLED: value,
          PANOPTES_SCANNER_KINGFISHER_ENABLED: value,
          PANOPTES_SCANNER_SYFT_ENABLED: value,
          PANOPTES_SCANNER_OSV_ENABLED: value,
          PANOPTES_SCANNER_ZIZMOR_ENABLED: value,
          PANOPTES_SCANNER_ACTIONLINT_ENABLED: value,
          PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: value,
          PANOPTES_SCANNER_PQC_ENABLED: value,
          PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: value,
          PANOPTES_SCANNER_K8S_POSTURE_ENABLED: value,
          PANOPTES_SCANNER_HOST_CIS_ENABLED: value,
        }).engines,
        value
      ).toEqual({
        redteam: false,
        inventory: false,
        posture: false,
        intel: false,
        supply: false,
        images: false,
        addresses: false,
        code: false,
        pulls: false,
        surface: false,
        hosts: false,
        discovery: false,
        monitor: false,
        deepAudit: false,
        ciem: false,
        dspm: false,
        probe: false,
        hostedDrift: false,
        crawl: false,
        liveness: false,
        desktopIntegrity: false,
        trivy: false,
        kingfisher: false,
        syft: false,
        osv: false,
        zizmor: false,
        actionlint: false,
        nucleiPassive: false,
        pqc: false,
        cloudPosture: false,
        k8sPosture: false,
        hostCis: false,
      });
    }
    // Even if PANOPTES_MONITOR_DATABASE_URL is present, monitor stays unconfigured while disabled.
    expect(
      readSettings({
        ...BASE,
        PANOPTES_MONITOR_DATABASE_URL: 'postgresql://monitor:secret@127.0.0.1:5432/postgres',
        PANOPTES_MONITOR_SOURCE_NAME: 'staging',
      })
    ).toMatchObject({
      engines: { monitor: false },
      monitor: { configured: false, label: null, source: 'monitor' },
      monitorCatalogTie: null,
    });
    expect(
      readSettings({
        ...BASE,
        PANOPTES_SCANNER_INVENTORY_ENABLED: 'true',
        PANOPTES_SCANNER_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_INTEL_ENABLED: 'true',
        PANOPTES_SCANNER_SUPPLY_ENABLED: 'true',
        PANOPTES_SCANNER_IMAGES_ENABLED: 'true',
        PANOPTES_SCANNER_ADDRESSES_ENABLED: 'true',
        PANOPTES_SCANNER_CODE_ENABLED: 'true',
        PANOPTES_SCANNER_PULLS_ENABLED: 'true',
        PANOPTES_SCANNER_SURFACE_ENABLED: 'true',
        PANOPTES_SCANNER_HOSTS_ENABLED: 'true',
        PANOPTES_SCANNER_DISCOVERY_ENABLED: 'true',
        PANOPTES_SCANNER_MONITOR_ENABLED: 'true',
        PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: 'true',
        PANOPTES_SCANNER_REDTEAM_ENABLED: 'true',
        PANOPTES_SCANNER_CIEM_ENABLED: 'true',
        PANOPTES_SCANNER_DSPM_ENABLED: 'true',
        PANOPTES_SCANNER_PROBE_ENABLED: 'true',
        PANOPTES_SCANNER_PROBE_HOSTS: 'functions.example.test, *.staging.example.test',
        PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'true',
        PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS: 'ops.example.test',
        PANOPTES_SCANNER_CRAWL_ENABLED: 'true',
        PANOPTES_SCANNER_CRAWL_HOSTS: 'ops.example.test',
        PANOPTES_SCANNER_LIVENESS_ENABLED: 'true',
        PANOPTES_SCANNER_LIVENESS_HOSTS: 'api.github.com',
        PANOPTES_DESKTOP_INTEGRITY_ENABLED: 'true',
        PANOPTES_SCANNER_DNS_SERVERS: '1.1.1.1, 8.8.8.8',
        PANOPTES_MONITOR_DATABASE_URL: 'postgresql://monitor:secret@127.0.0.1:5432/postgres',
        PANOPTES_MONITOR_SOURCE_NAME: 'staging',
        PANOPTES_MONITOR_CATALOG_REPO: 'acme/app',
        PANOPTES_SCANNER_SCRATCH_DIR: '/var/lib/panoptes/scratch',
        PANOPTES_SCANNER_GITHUB_TOKEN_FILE: '/run/secrets/scanner_github_token',
        PANOPTES_SCANNER_OPENGREP_BIN: '/usr/local/bin/opengrep',
        PANOPTES_SCANNER_OPENGREP_RULES: '/opt/desk/rules/opengrep',
        PANOPTES_SCANNER_GITLEAKS_BIN: '/usr/local/bin/gitleaks',
        PANOPTES_SCANNER_TRIVY_ENABLED: 'true',
        PANOPTES_SCANNER_TRIVY_BIN: '/usr/local/bin/trivy',
        PANOPTES_SCANNER_KINGFISHER_ENABLED: 'true',
        PANOPTES_SCANNER_KINGFISHER_BIN: '/usr/local/bin/kingfisher',
        PANOPTES_SCANNER_SYFT_ENABLED: 'true',
        PANOPTES_SCANNER_SYFT_BIN: '/usr/local/bin/syft',
        PANOPTES_SCANNER_OSV_ENABLED: 'true',
        PANOPTES_SCANNER_OSV_BIN: '/usr/local/bin/osv-scanner',
        PANOPTES_SCANNER_ZIZMOR_ENABLED: 'true',
        PANOPTES_SCANNER_ZIZMOR_BIN: '/usr/local/bin/zizmor',
        PANOPTES_SCANNER_ACTIONLINT_ENABLED: 'true',
        PANOPTES_SCANNER_ACTIONLINT_BIN: '/usr/local/bin/actionlint',
        PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'true',
        PANOPTES_SCANNER_NUCLEI_BIN: '/usr/local/bin/nuclei',
        PANOPTES_SCANNER_NUCLEI_HOSTS: 'app.example.test',
        PANOPTES_SCANNER_PQC_ENABLED: 'true',
        PANOPTES_SCANNER_PQC_TLS_HOSTS: 'app.example.test',
        PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_HOST_CIS_ENABLED: 'true',
        PANOPTES_SCANNER_HOST_CIS_HOSTS: 'node.example.test',
        PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'qodo-code-review',
        PANOPTES_SCANNER_HEALTHCHECK: '1',
      })
    ).toMatchObject({
      engines: {
        redteam: true,
        inventory: true,
        posture: true,
        intel: true,
        supply: true,
        images: true,
        addresses: true,
        code: true,
        pulls: true,
        surface: true,
        hosts: true,
        discovery: true,
        monitor: true,
        deepAudit: true,
        ciem: true,
        dspm: true,
        probe: true,
        hostedDrift: true,
        crawl: true,
        liveness: true,
        desktopIntegrity: true,
        trivy: true,
        kingfisher: true,
        syft: true,
        osv: true,
        zizmor: true,
        actionlint: true,
        nucleiPassive: true,
        pqc: true,
        cloudPosture: true,
        k8sPosture: true,
        hostCis: true,
      },
      allowlists: {
        probeHosts: ['functions.example.test', '*.staging.example.test'],
        hostedDriftHosts: ['ops.example.test'],
        crawlHosts: ['ops.example.test'],
        livenessHosts: ['api.github.com'],
        nucleiHosts: ['app.example.test'],
        pqcTlsHosts: ['app.example.test'],
        hostCisHosts: ['node.example.test'],
      },
      exploits: { on: true },
      supply: { on: true },
      images: { on: true },
      dnsServers: ['1.1.1.1', '8.8.8.8'],
      monitor: {
        configured: true,
        label: 'staging',
        source: 'monitor-staging',
      },
      monitorCatalogTie: { repo: 'acme/app', branch: 'staging' },
      scratchDir: '/var/lib/panoptes/scratch',
      tokenFile: '/run/secrets/scanner_github_token',
      opengrepBin: '/usr/local/bin/opengrep',
      opengrepRulesDir: '/opt/desk/rules/opengrep',
      gitleaksBin: '/usr/local/bin/gitleaks',
      prReviewerLogin: 'qodo-code-review',
      healthFile: '/tmp/desk-scanner-ready',
    });
  });

  it('refuses a missing database, invalid DNS servers, relative paths and bad API or feed addresses', () => {
    expect(() => readSettings({})).toThrow('PANOPTES_APP_DATABASE_URL');
    for (const bad of [
      { PANOPTES_SCANNER_SCRATCH_DIR: 'scratch' },
      { PANOPTES_SCANNER_GITHUB_TOKEN_FILE: 'token.txt' },
      { PANOPTES_SCANNER_OPENGREP_BIN: 'opengrep' },
      { PANOPTES_SCANNER_OPENGREP_RULES: 'rules/opengrep' },
      { PANOPTES_SCANNER_GITLEAKS_BIN: 'gitleaks' },
      { PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'not a login!' },
      { PANOPTES_SCANNER_DNS_SERVERS: 'dns.google' },
      { PANOPTES_SCANNER_DNS_SERVERS: '1.1.1.1,not-an-ip' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'http://api.github.com' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'http://example.test/api' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'https://user:pw@api.github.com' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'https://api.github.com/?q=1' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'ftp://api.github.com' },
      { PANOPTES_SCANNER_GITHUB_API_URL: 'not a url' },
      { PANOPTES_SCANNER_OSV_URL: 'http://api.osv.dev' },
      { PANOPTES_SCANNER_EOL_URL: 'https://user:pw@endoflife.date' },
      { PANOPTES_SCANNER_PROBE_HOSTS: '127.0.0.1' },
      { PANOPTES_SCANNER_PROBE_HOSTS: '169.254.169.254' },
      { PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS: 'localhost' },
      { PANOPTES_SCANNER_CRAWL_HOSTS: 'app.internal' },
      { PANOPTES_SCANNER_LIVENESS_HOSTS: 'https://api.github.com' },
      { PANOPTES_SCANNER_NUCLEI_HOSTS: '169.254.169.254' },
      { PANOPTES_SCANNER_PQC_TLS_HOSTS: 'localhost' },
      { PANOPTES_SCANNER_HOST_CIS_HOSTS: '10.0.0.1' },
      { PANOPTES_SCANNER_TRIVY_BIN: 'trivy' },
      { PANOPTES_SCANNER_NUCLEI_BIN: 'nuclei' },
    ])
      expect(() => readSettings({ ...BASE, ...bad }), JSON.stringify(bad)).toThrow(
        'PANOPTES_SCANNER_'
      );
    for (const ok of [
      'http://127.0.0.1:4010',
      'http://localhost:4010/',
      'http://github-standin:4010',
    ])
      expect(readSettings({ ...BASE, PANOPTES_SCANNER_GITHUB_API_URL: ok }).githubApiUrl).toBe(
        ok.replace(/\/$/, '')
      );
    expect(
      readSettings({
        ...BASE,
        PANOPTES_SCANNER_GITHUB_API_URL: 'https://github.example.test/api/v3/',
      }).githubApiUrl
    ).toBe('https://github.example.test/api/v3');
  });

  it('prefers PANOPTES_SCANNER_DATABASE_URL over PANOPTES_APP_DATABASE_URL and forwards model encryption key path', () => {
    const scannerUrl = 'postgresql://panoptes_scanner:pw@db:5432/panoptes';
    const settings = readSettings({
      ...BASE,
      PANOPTES_SCANNER_DATABASE_URL: scannerUrl,
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '/run/secrets/model_key_encryption_key',
    });
    expect(settings.databaseUrl).toBe(scannerUrl);
    expect(settings.modelEnv.PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE).toBe(
      '/run/secrets/model_key_encryption_key'
    );
    expect(readSettings({ PANOPTES_SCANNER_DATABASE_URL: scannerUrl }).databaseUrl).toBe(
      scannerUrl
    );
    expect(readSettings(BASE).databaseUrl).toBe(BASE.PANOPTES_APP_DATABASE_URL);
  });

  it('reads intentDrift allowlists, toggles, and multi-provider modelEnv settings', () => {
    const defaults = readSettings(BASE);
    expect(defaults.intentDrift).toEqual({
      enabled: false,
      allowedRegistryHosts: [],
      trustedActionOwners: [],
      typosquatAllowlist: [],
    });

    const configured = readSettings({
      ...BASE,
      PANOPTES_SCANNER_PULLS_ENABLED: 'true',
      PANOPTES_SCANNER_INTENT_DRIFT_ALLOWED_REGISTRY_HOSTS:
        'NPM.Internal.Example, pypi.corp.example',
      PANOPTES_SCANNER_INTENT_DRIFT_TRUSTED_ACTION_OWNERS: 'Acme-Cloud, northwind',
      PANOPTES_SCANNER_INTENT_DRIFT_TYPOSQUAT_ALLOWLIST: '@acme/sdk, internal-utils',
      PANOPTES_ANTHROPIC_KEY_FILE: '/run/secrets/anthropic_key',
      PANOPTES_OPENAI_KEY_FILE: '/run/secrets/openai_key',
      PANOPTES_GEMINI_KEY_FILE: '/run/secrets/gemini_key',
      PANOPTES_OLLAMA_BASE_URL: 'http://127.0.0.1:11434',
      PANOPTES_OLLAMA_ALLOW_LAN: 'true',
      PANOPTES_LLAMACPP_BASE_URL: 'http://127.0.0.1:8080',
      PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK: 'true',
    });
    expect(configured.intentDrift).toEqual({
      enabled: true,
      allowedRegistryHosts: ['npm.internal.example', 'pypi.corp.example'],
      trustedActionOwners: ['acme-cloud', 'northwind'],
      typosquatAllowlist: ['@acme/sdk', 'internal-utils'],
    });
    expect(configured.modelEnv).toMatchObject({
      PANOPTES_ANTHROPIC_KEY_FILE: '/run/secrets/anthropic_key',
      PANOPTES_OPENAI_KEY_FILE: '/run/secrets/openai_key',
      PANOPTES_GEMINI_KEY_FILE: '/run/secrets/gemini_key',
      PANOPTES_OLLAMA_BASE_URL: 'http://127.0.0.1:11434',
      PANOPTES_OLLAMA_ALLOW_LAN: 'true',
      PANOPTES_LLAMACPP_BASE_URL: 'http://127.0.0.1:8080',
      PANOPTES_LLAMACPP_ALLOW_PRIVATE_NETWORK: 'true',
    });

    const disabled = readSettings({
      ...BASE,
      PANOPTES_SCANNER_PULLS_ENABLED: 'true',
      PANOPTES_SCANNER_INTENT_DRIFT_ENABLED: 'false',
    });
    expect(disabled.intentDrift.enabled).toBe(false);

    expect(() =>
      readSettings({
        ...BASE,
        PANOPTES_SCANNER_INTENT_DRIFT_ALLOWED_REGISTRY_HOSTS: 'https://bad/host',
      })
    ).toThrow('PANOPTES_SCANNER_INTENT_DRIFT_ALLOWED_REGISTRY_HOSTS');
    expect(() =>
      readSettings({
        ...BASE,
        PANOPTES_SCANNER_INTENT_DRIFT_TRUSTED_ACTION_OWNERS: 'bad owner!',
      })
    ).toThrow('PANOPTES_SCANNER_INTENT_DRIFT_TRUSTED_ACTION_OWNERS');
  });
});

describe('scanner token file', () => {
  it('reads the file at each use, never caches a rotated value, and redacts every form it was sent in', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'scanner-token-'));
    try {
      const file = path.join(dir, 'token');
      await writeFile(file, FAKE + '\n', { mode: 0o600 });
      const source = tokenSource(file);
      expect(await source.read()).toBe(FAKE);
      const header = Buffer.from('x-access-token:' + FAKE, 'utf8').toString('base64');
      const said = `fatal: ${FAKE} refused; header ${header}; again ${encodeURIComponent(FAKE)}`;
      expect(source.redact(said)).toBe(
        'fatal: [redacted] refused; header [redacted]; again [redacted]'
      );
      const rotated = FAKE.split('').reverse().join('');
      await writeFile(file, rotated, { mode: 0o600 });
      expect(await source.read()).toBe(rotated);
      expect(source.redact(`${FAKE} ${rotated}`)).toBe('[redacted] [redacted]');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('is absent without a file setting, and fails closed with a fixed message for a file it cannot use', async () => {
    const none = tokenSource(undefined);
    expect(await none.read()).toBeUndefined();
    expect(none.redact('nothing to hide')).toBe('nothing to hide');

    const dir = await mkdtemp(path.join(tmpdir(), 'scanner-token-'));
    try {
      const missing = tokenSource(path.join(dir, 'absent'));
      await expect(missing.read()).rejects.toBeInstanceOf(TokenUnavailable);
      const file = path.join(dir, 'token');
      for (const content of ['', '\n', '  \r\n']) {
        await writeFile(file, content, { mode: 0o600 });
        expect(await tokenSource(file).read(), JSON.stringify(content)).toBeUndefined();
      }
      for (const content of ['two words', 'line\nbreak', 'tab\there', 'x'.repeat(1001)]) {
        await writeFile(file, content, { mode: 0o600 });
        const error: unknown = await tokenSource(file)
          .read()
          .then(
            () => undefined,
            (reason: unknown) => reason
          );
        expect(error, JSON.stringify(content.slice(0, 12))).toBeInstanceOf(TokenUnavailable);
        expect((error as Error).message).toBe('the scanner token file could not be used');
      }
      await writeFile(file, FAKE, { mode: 0o600 });
      await chmod(file, 0o000);
      if (process.getuid?.() !== 0)
        await expect(tokenSource(file).read()).rejects.toBeInstanceOf(TokenUnavailable);
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});
