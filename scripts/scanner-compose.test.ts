// Exercise the actual Compose merge of the optional scanner. All settings are synthetic; no
// daemon or installation is needed.
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { devNull } from 'node:os';
import { resolve } from 'node:path';
import { expect, it } from 'vitest';
import { z } from 'zod';

const root = resolve(import.meta.dirname, '..');

it('builds the scanner image with integrity-verified upstream engines, as an unprivileged user, with its notices', () => {
  const docker = readFileSync(resolve(root, 'Dockerfile'), 'utf8');
  // The 9 scanner engines are fetched by scripts/install-scanner-tools.mjs (verified against
  // live GitHub Release SHA-256 digests) inside a dedicated engines stage before runtime.
  const engineStage = docker.split(' AS engines\n')[1]?.split('\nFROM ')[0] ?? '';
  expect(engineStage).toContain(
    'COPY scripts/install-scanner-tools.mjs /tmp/install-scanner-tools.mjs'
  );
  expect(engineStage).toContain('--mount=type=secret,id=github_token,required=false');
  expect(engineStage).toContain(
    'node /tmp/install-scanner-tools.mjs --arch "${TARGETARCH}" --out /engines'
  );
  expect(engineStage).toContain('test -f /engines/versions.json');
  for (const bin of [
    'opengrep',
    'gitleaks',
    'kingfisher',
    'trivy',
    'syft',
    'osv-scanner',
    'zizmor',
    'actionlint',
    'nuclei',
  ]) {
    expect(engineStage, `engines ${bin}`).toContain(bin);
  }
  const stage = docker.split(' AS scanner\n')[1]?.split('\nFROM ')[0] ?? '';
  // git and its certificates come from one dated Debian snapshot, so a rebuild installs the
  // same packages, and the build stops if the version is not the one reviewed.
  expect(stage).toMatch(/snapshot=\d{8}T\d{6}Z; \\\n/);
  expect(stage).toContain('snapshot.debian.org/archive/debian/%s bookworm main');
  expect(stage).toContain('snapshot.debian.org/archive/debian-security/%s bookworm-security main');
  expect(stage).toContain(
    'apt-get install --yes --no-install-recommends git ca-certificates bubblewrap=0.8.0-2+deb12u1;'
  );
  expect(stage).toMatch(/test "\$\(git --version\)" = "git version \d+\.\d+\.\d+"; \\\n/);
  expect(stage).toContain('test "$(bwrap --version)" = "bubblewrap 0.8.0"');
  expect(stage).toContain('rm -rf /var/lib/apt/lists/*;');
  // Only the verified engines, versions manifest, opengrep rules, bundle, vendored audit skill, licence, third-party notices and database CA are copied in.
  expect([...stage.matchAll(/^COPY (.+)$/gm)].map((m) => m[1])).toEqual([
    '--from=engines --chown=root:node --chmod=u=rX,g=rX,o= /engines/opengrep /engines/gitleaks /engines/kingfisher /engines/trivy /engines/syft /engines/osv-scanner /engines/zizmor /engines/actionlint /engines/nuclei /usr/local/bin/',
    '--from=engines --chown=root:node --chmod=u=r,g=r,o= /engines/versions.json /opt/desk/scanner-versions.json',
    '--from=dependencies --chown=root:node --chmod=u=rX,g=rX,o= /usr/local/lib/pnpm/ /usr/local/lib/pnpm/',
    '--chown=root:node --chmod=u=rX,g=rX,o= rules/opengrep/ rules/opengrep/',
    '--from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/apps/scanner/dist/ scanner/',
    '--from=build --chown=root:node --chmod=u=rX,g=rX,o= /src/vendor/cloudflare-security-audit-skill/ vendor/cloudflare-security-audit-skill/',
    '--from=scanner-notices --chown=root:node --chmod=u=r,g=r,o= /src/LICENSE /src/apps/site/dist/NOTICE.txt ./',
    '--chown=root:node --chmod=u=r,g=r,o= certs/supabase-ca.crt certs/supabase-ca.crt',
  ]);
  expect(stage).toContain('PANOPTES_SCANNER_OPENGREP_BIN=/usr/local/bin/opengrep');
  expect(stage).toContain('PANOPTES_SCANNER_GITLEAKS_BIN=/usr/local/bin/gitleaks');
  expect(stage).toContain('PANOPTES_SCANNER_KINGFISHER_BIN=/usr/local/bin/kingfisher');
  expect(stage).toContain('PANOPTES_SCANNER_TRIVY_BIN=/usr/local/bin/trivy');
  expect(stage).toContain('PANOPTES_SCANNER_SYFT_BIN=/usr/local/bin/syft');
  expect(stage).toContain('PANOPTES_SCANNER_OSV_BIN=/usr/local/bin/osv-scanner');
  expect(stage).toContain('PANOPTES_SCANNER_ZIZMOR_BIN=/usr/local/bin/zizmor');
  expect(stage).toContain('PANOPTES_SCANNER_ACTIONLINT_BIN=/usr/local/bin/actionlint');
  expect(stage).toContain('PANOPTES_SCANNER_NUCLEI_BIN=/usr/local/bin/nuclei');
  expect(stage).toContain('PANOPTES_SCANNER_OPENGREP_RULES=/opt/desk/rules/opengrep');
  const dockerignore = readFileSync(resolve(root, '.dockerignore'), 'utf8');
  const noticeStage = docker.split(' AS scanner-notices\n')[1]?.split('\nFROM ')[0] ?? '';
  expect(noticeStage).toContain(
    'COPY --from=engines /engines/versions.json /tmp/scanner-versions.json'
  );
  expect(noticeStage).toContain(
    'node scripts/scanner-notices.mjs --manifest /tmp/scanner-versions.json'
  );
  expect(noticeStage).toContain(
    '--input apps/site/dist/NOTICE.txt --output apps/site/dist/NOTICE.txt'
  );
  expect(docker).toContain('FROM build AS scanner-notices');
  expect(dockerignore.split('\n')).toContain('!scripts/scanner-notices.mjs');
  expect(dockerignore.split('\n')).toContain('!scripts/scanner-notices-data.mjs');
  expect(dockerignore.split('\n')).toContain('!certs/supabase-ca.crt');
  expect(stage).not.toMatch(/curl|wget|(?:^|[^\w/])(?:npm|pnpm)\s|ADD /);
  expect(stage).toContain('install -d -m 0700 -o node -g node /var/lib/panoptes/scratch');
  expect(stage).toMatch(/\nUSER node\nCMD \["node", "\/opt\/desk\/scanner\/bin\/main\.js"\]\n/);
  // The API, worker and migration image stays as it was: no git, engines or package manager step.
  const runtime = docker.split(' AS runtime\n')[1] ?? '';
  expect(runtime).not.toMatch(
    /apt-get|scanner|engines|opengrep|gitleaks|kingfisher|trivy|syft|osv-scanner|zizmor|actionlint|nuclei/
  );
});

it('aliases createRequire in every bundled Node ESM app banner', () => {
  for (const app of ['apps/scanner', 'apps/api', 'apps/worker']) {
    const manifest = z
      .object({ scripts: z.object({ build: z.string() }) })
      .parse(JSON.parse(readFileSync(resolve(root, app, 'package.json'), 'utf8')));
    const banner = manifest.scripts.build.match(/--banner:js="([^"]+)"/)?.[1];
    expect(banner, app).toContain(
      "import {createRequire as __panoptesCreateRequire} from 'node:module'; const require=__panoptesCreateRequire(import.meta.url);"
    );
  }
});

function compose(files: string[], extra: NodeJS.ProcessEnv = {}) {
  const env: NodeJS.ProcessEnv = {
    PATH: process.env.PATH,
    HOME: process.env.HOME,
    COMPOSE_PROJECT_NAME: 'scanner-config-check',
    PANOPTES_PORT: '58236',
    PANOPTES_CLIENT_PORT: '58081',
    POSTGRES_PASSWORD: 'owner-fixture',
    PANOPTES_APP_DB_PASSWORD: 'runtime-fixture',
    PANOPTES_ACCESS_ORIGIN: 'https://desk.example.test',
    PANOPTES_ACCESS_EMAILS: 'one@example.test',
    PANOPTES_ACCESS_ISSUER: 'https://example-team.cloudflareaccess.com',
    PANOPTES_ACCESS_AUDIENCE: 'c'.repeat(64),
    PANOPTES_PROVIDER_GITHUB_TOKEN: 'worker-fixture',
    ...extra,
  };
  const r = spawnSync(
    'docker',
    [
      'compose',
      '--env-file',
      devNull,
      ...files.flatMap((file) => ['-f', file]),
      'config',
      '--format',
      'json',
    ],
    { cwd: root, env, encoding: 'utf8', timeout: 12000 }
  );
  expect(r.status, r.stderr).toBe(0);
  return z
    .object({
      services: z.record(z.string(), z.record(z.string(), z.unknown())),
      volumes: z.record(z.string(), z.unknown()).default({}),
      secrets: z.record(z.string(), z.record(z.string(), z.unknown())).default({}),
    })
    .parse(JSON.parse(r.stdout));
}

const scanner = z.object({
  build: z.object({ target: z.literal('scanner') }),
  command: z.null().optional(),
  read_only: z.literal(true),
  init: z.literal(true),
  cap_drop: z.tuple([z.literal('ALL')]),
  security_opt: z.tuple([z.literal('no-new-privileges:true')]),
  restart: z.literal('unless-stopped'),
  stop_grace_period: z.literal('20s'),
  // No published port, no user override of the image's unprivileged account, no extra rights.
  ports: z.never().optional(),
  user: z.never().optional(),
  privileged: z.never().optional(),
  cap_add: z.never().optional(),
  network_mode: z.never().optional(),
  tmpfs: z.tuple([z.string().regex(/^\/tmp:rw,noexec,nosuid,nodev,size=\d+m,mode=0700,/)]),
  cpus: z.number().positive().max(4),
  mem_limit: z.string().regex(/^\d+$/),
  pids_limit: z.number().int().positive().max(1024),
  environment: z.record(z.string(), z.string()),
  depends_on: z.object({
    db: z.object({ condition: z.literal('service_healthy') }),
    migrate: z.object({ condition: z.literal('service_completed_successfully') }),
  }),
  secrets: z.tuple([
    z.object({ source: z.literal('scanner_github_token'), target: z.string().optional() }),
  ]),
  volumes: z.tuple([
    z.object({
      type: z.literal('volume'),
      source: z.literal('scratch'),
      target: z.literal('/var/lib/panoptes/scratch'),
    }),
  ]),
  healthcheck: z.object({ test: z.array(z.string()) }),
});

it('leaves the default and shared stacks without a scanner, a scratch volume or a token secret', () => {
  for (const files of [['compose.yaml'], ['compose.yaml', 'compose.access.yaml']]) {
    const model = compose(files);
    expect(Object.keys(model.services).sort()).toEqual(['api', 'db', 'migrate', 'worker']);
    // Compose leaves out a volume no service mounts, such as the plan volume on a shared desk.
    expect(Object.keys(model.volumes).sort()).toEqual(
      files.length === 1 ? ['database', 'plan'] : ['database']
    );
    expect(model.secrets).toEqual({});
    for (const service of Object.values(model.services)) {
      const keys = Object.keys(z.record(z.string(), z.unknown()).parse(service.environment ?? {}));
      expect(
        keys.filter(
          (key) =>
            key.startsWith('PANOPTES_SCANNER_') ||
            key.startsWith('PANOPTES_MONITOR_') ||
            key.startsWith('PANOPTES_DESKTOP_INTEGRITY_')
        )
      ).toEqual([]);
      // The API, worker and migration keep building the default image stage.
      expect(z.object({ target: z.string().optional() }).parse(service.build ?? {}).target).toBe(
        undefined
      );
    }
  }
});

it('adds one hardened scanner with every engine off, a scratch volume and a file secret', () => {
  for (const files of [
    ['compose.yaml', 'compose.scanner.yaml'],
    ['compose.yaml', 'compose.access.yaml', 'compose.scanner.yaml'],
  ]) {
    const plain = compose(files.filter((file) => file !== 'compose.scanner.yaml'));
    const model = compose(files);
    expect(Object.keys(model.services).sort()).toEqual([
      'api',
      'db',
      'migrate',
      'scanner',
      'worker',
    ]);
    // Nothing about the other services changes when the overlay is added.
    for (const name of ['api', 'db', 'migrate', 'worker'])
      expect(model.services[name], name).toEqual(plain.services[name]);
    const service = scanner.parse(model.services.scanner);
    expect(service.environment).toEqual({
      PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:runtime-fixture@db:5432/panoptes',
      PANOPTES_SCANNER_DATABASE_URL: '',
      PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE: '',
      PANOPTES_LITELLM_BASE_URL: '',
      PANOPTES_LITELLM_MODEL: '',
      PANOPTES_LITELLM_WIRE_PROTOCOL: '',
      PANOPTES_LITELLM_REASONING_EFFORT: '',
      PANOPTES_LITELLM_TAGS: '',
      PANOPTES_LITELLM_SEND_SESSION_ID: '',
      PANOPTES_LITELLM_ALLOWED_HOSTS: '',
      PANOPTES_LITELLM_ALLOW_PRIVATE_NETWORK: '',
      PANOPTES_LITELLM_ALLOW_INSECURE_PRIVATE_HTTP: '',
      PANOPTES_LITELLM_ALLOW_REMOTE_HTTPS: '',
      PANOPTES_LITELLM_ALLOW_ZERO_COST: '',
      PANOPTES_LITELLM_OIDC_BROKER_URL: '',
      PANOPTES_LITELLM_OIDC_SOURCE: '',
      PANOPTES_LITELLM_OIDC_AUDIENCE: '',
      PANOPTES_LITELLM_OIDC_TOKEN_FILE: '',
      PANOPTES_LITELLM_OIDC_ALLOWED_HOSTS: '',
      PANOPTES_SCANNER_HEALTHCHECK: '1',
      PANOPTES_SCANNER_SCRATCH_DIR: '/var/lib/panoptes/scratch',
      PANOPTES_SCANNER_INVENTORY_ENABLED: 'false',
      PANOPTES_SCANNER_POSTURE_ENABLED: 'false',
      PANOPTES_SCANNER_INTEL_ENABLED: 'false',
      PANOPTES_SCANNER_SUPPLY_ENABLED: 'false',
      PANOPTES_SCANNER_IMAGES_ENABLED: 'false',
      PANOPTES_SCANNER_ADDRESSES_ENABLED: 'false',
      PANOPTES_SCANNER_CODE_ENABLED: 'false',
      PANOPTES_SCANNER_PULLS_ENABLED: 'false',
      PANOPTES_SCANNER_SURFACE_ENABLED: 'false',
      PANOPTES_SCANNER_HOSTS_ENABLED: 'false',
      PANOPTES_SCANNER_DISCOVERY_ENABLED: 'false',
      PANOPTES_SCANNER_MONITOR_ENABLED: 'false',
      PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: 'false',
      PANOPTES_SCANNER_REDTEAM_ENABLED: 'false',
      PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP: '',
      PANOPTES_SCANNER_CIEM_ENABLED: 'false',
      PANOPTES_SCANNER_DSPM_ENABLED: 'false',
      PANOPTES_SCANNER_PROBE_ENABLED: 'false',
      PANOPTES_SCANNER_PROBE_HOSTS: '',
      PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'false',
      PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS: '',
      PANOPTES_SCANNER_CRAWL_ENABLED: 'false',
      PANOPTES_SCANNER_CRAWL_HOSTS: '',
      PANOPTES_SCANNER_LIVENESS_ENABLED: 'false',
      PANOPTES_SCANNER_LIVENESS_HOSTS: '',
      PANOPTES_DESKTOP_INTEGRITY_ENABLED: '',
      PANOPTES_SCANNER_DESKTOP_INTEGRITY_ENABLED: '',
      PANOPTES_SCANNER_TRIVY_ENABLED: 'false',
      PANOPTES_SCANNER_TRIVY_DB_UPDATE: 'false',
      PANOPTES_SCANNER_KINGFISHER_ENABLED: 'false',
      PANOPTES_SCANNER_SYFT_ENABLED: 'false',
      PANOPTES_SCANNER_OSV_ENABLED: 'false',
      PANOPTES_SCANNER_ZIZMOR_ENABLED: 'false',
      PANOPTES_SCANNER_ACTIONLINT_ENABLED: 'false',
      PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'false',
      PANOPTES_SCANNER_NUCLEI_HOSTS: '',
      PANOPTES_SCANNER_PQC_ENABLED: 'false',
      PANOPTES_SCANNER_PQC_TLS_HOSTS: '',
      PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'false',
      PANOPTES_AWS_CREDS_FILE: '',
      PANOPTES_GCP_SA_FILE: '',
      PANOPTES_AZURE_CREDS_FILE: '',
      PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'false',
      PANOPTES_SCANNER_K8S_KUBECONFIG_FILE: '',
      PANOPTES_SCANNER_HOST_CIS_ENABLED: 'false',
      PANOPTES_SCANNER_HOST_CIS_HOSTS: '',
      PANOPTES_SCANNER_HOST_CIS_SSH_KEY_FILE: '',
      PANOPTES_SCANNER_GITHUB_TOKEN_FILE: '/run/secrets/scanner_github_token',
      PANOPTES_SCANNER_GITHUB_API_URL: '',
      PANOPTES_SCANNER_CHECKOUT_MAX_MB: '',
      PANOPTES_SCANNER_PR_REVIEWER_LOGIN: '',
      PANOPTES_SCANNER_DNS_SERVERS: '',
      PANOPTES_MONITOR_DATABASE_URL: '',
      PANOPTES_MONITOR_SOURCE_NAME: '',
      PANOPTES_MONITOR_CA_FILE: '',
      PANOPTES_MONITOR_CATALOG_REPO: '',
      PANOPTES_MONITOR_CATALOG_BRANCH: '',
      PANOPTES_MONITOR_EXTRA_VIEWS: '',
      PANOPTES_MONITOR_CONFIG_PATH: '',
      PANOPTES_MONITOR_STAGING_DATABASE_URL: '',
      PANOPTES_MONITOR_STAGING_CA_FILE: '',
      PANOPTES_MONITOR_STAGING_CATALOG_BRANCH: '',
      PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: '',
      PANOPTES_MONITOR_PRODUCTION_CA_FILE: '',
      PANOPTES_MONITOR_PRODUCTION_CATALOG_BRANCH: '',
    });
    expect(service.healthcheck.test.join(' ')).toContain('/tmp/desk-scanner-ready');
    expect(Object.keys(model.volumes).sort()).toEqual(
      [...Object.keys(plain.volumes), 'scratch'].sort()
    );
    expect(Object.keys(model.secrets)).toEqual(['scanner_github_token']);
    expect(String(model.secrets.scanner_github_token?.file)).toMatch(
      /\/scanner-github-token\.private$/
    );
    // The provider token of the worker never reaches the scanner, and the reverse.
    expect(JSON.stringify(model.services.scanner)).not.toContain('worker-fixture');
    expect(JSON.stringify(model.services.scanner)).not.toContain('PANOPTES_ACCESS_');
  }
});

it('passes each switch through and takes the token file path from the host setting', () => {
  const model = compose(['compose.yaml', 'compose.scanner.yaml'], {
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
    PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP: '/sys/fs/cgroup/panoptes-builds',
    PANOPTES_SCANNER_DNS_SERVERS: '1.1.1.1',
    PANOPTES_SCANNER_CIEM_ENABLED: 'true',
    PANOPTES_SCANNER_DSPM_ENABLED: 'true',
    PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'true',
    PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS: 'ops.example.test',
    PANOPTES_SCANNER_GITHUB_TOKEN_PATH: '/srv/desk/keys/scanner-token',
    PANOPTES_SCANNER_CHECKOUT_MAX_MB: '512',
    PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'qodo-code-review',
    PANOPTES_MONITOR_SOURCE_NAME: 'staging',
    PANOPTES_MONITOR_CATALOG_REPO: 'acme/app',
    PANOPTES_MONITOR_CATALOG_BRANCH: 'staging',
    PANOPTES_MONITOR_EXTRA_VIEWS:
      '[{"view":"custom_audit_log","kind":"log","time_col":"created_at","key_col":"id"}]',
    PANOPTES_MONITOR_CONFIG_PATH: '/srv/desk/monitor-views.json',
    PANOPTES_DESKTOP_INTEGRITY_ENABLED: 'true',
    PANOPTES_SCANNER_DESKTOP_INTEGRITY_ENABLED: 'true',
    PANOPTES_MONITOR_STAGING_DATABASE_URL: 'postgresql://monitor:pass@staging.example.test/db',
    PANOPTES_MONITOR_STAGING_CA_FILE: '/opt/desk/certs/supabase-ca.crt',
    PANOPTES_MONITOR_STAGING_CATALOG_BRANCH: 'staging',
    PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: 'postgresql://monitor:pass@prod.example.test/db',
    PANOPTES_MONITOR_PRODUCTION_CA_FILE: '/opt/desk/certs/supabase-ca.crt',
    PANOPTES_MONITOR_PRODUCTION_CATALOG_BRANCH: 'main',
  });
  const service = scanner.parse(model.services.scanner);
  expect(service.environment).toMatchObject({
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
    PANOPTES_SCANNER_REDTEAM_BUILD_CGROUP: '/sys/fs/cgroup/panoptes-builds',
    PANOPTES_SCANNER_DNS_SERVERS: '1.1.1.1',
    PANOPTES_SCANNER_CIEM_ENABLED: 'true',
    PANOPTES_SCANNER_DSPM_ENABLED: 'true',
    PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'true',
    PANOPTES_SCANNER_HOSTED_DRIFT_HOSTS: 'ops.example.test',
    PANOPTES_SCANNER_PROBE_ENABLED: 'false',
    PANOPTES_SCANNER_CRAWL_ENABLED: 'false',
    PANOPTES_SCANNER_LIVENESS_ENABLED: 'false',
    PANOPTES_DESKTOP_INTEGRITY_ENABLED: 'true',
    PANOPTES_SCANNER_DESKTOP_INTEGRITY_ENABLED: 'true',
    PANOPTES_SCANNER_CHECKOUT_MAX_MB: '512',
    PANOPTES_SCANNER_PR_REVIEWER_LOGIN: 'qodo-code-review',
    PANOPTES_SCANNER_GITHUB_TOKEN_FILE: '/run/secrets/scanner_github_token',
    PANOPTES_MONITOR_SOURCE_NAME: 'staging',
    PANOPTES_MONITOR_CATALOG_REPO: 'acme/app',
    PANOPTES_MONITOR_CATALOG_BRANCH: 'staging',
    PANOPTES_MONITOR_EXTRA_VIEWS:
      '[{"view":"custom_audit_log","kind":"log","time_col":"created_at","key_col":"id"}]',
    PANOPTES_MONITOR_CONFIG_PATH: '/srv/desk/monitor-views.json',
    PANOPTES_MONITOR_STAGING_DATABASE_URL: 'postgresql://monitor:pass@staging.example.test/db',
    PANOPTES_MONITOR_STAGING_CA_FILE: '/opt/desk/certs/supabase-ca.crt',
    PANOPTES_MONITOR_STAGING_CATALOG_BRANCH: 'staging',
    PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: 'postgresql://monitor:pass@prod.example.test/db',
    PANOPTES_MONITOR_PRODUCTION_CA_FILE: '/opt/desk/certs/supabase-ca.crt',
    PANOPTES_MONITOR_PRODUCTION_CATALOG_BRANCH: 'main',
  });
  expect(model.secrets.scanner_github_token?.file).toBe('/srv/desk/keys/scanner-token');
  expect(JSON.stringify(service)).not.toContain('/srv/desk/keys');
});

it('keeps mounted model provider keys in the worker while red-team agents delegate', () => {
  const model = compose(
    ['compose.yaml', 'compose.scanner.yaml', 'compose.models.yaml', 'compose.litellm.yaml'],
    {
      PANOPTES_SCANNER_REDTEAM_ENABLED: 'true',
      PANOPTES_OPENROUTER_KEY_FILE: '/srv/fixture/openrouter.key',
      PANOPTES_LITELLM_KEY_FILE: '/srv/fixture/gateway.key',
    }
  );
  const scannerService = scanner.parse(model.services.scanner);
  expect(scannerService.environment.PANOPTES_SCANNER_REDTEAM_ENABLED).toBe('true');
  expect(scannerService.secrets.map(({ source }) => source)).toEqual(['scanner_github_token']);
  expect(scannerService.environment).not.toHaveProperty('PANOPTES_OPENROUTER_KEY_FILE');
  expect(scannerService.environment).not.toHaveProperty('PANOPTES_LITELLM_KEY_FILE');
  const worker = model.services.worker!;
  expect(worker.environment).toMatchObject({
    PANOPTES_OPENROUTER_KEY_FILE: '/run/secrets/openrouter_key',
    PANOPTES_LITELLM_KEY_FILE: '/run/secrets/litellm_key',
  });
  expect(worker.secrets).toEqual(
    expect.arrayContaining([
      expect.objectContaining({ source: 'openrouter_key' }),
      expect.objectContaining({ source: 'litellm_key' }),
    ])
  );
});
