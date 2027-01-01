import { execFileSync, spawnSync } from 'node:child_process';
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse, parseAllDocuments, stringify } from 'yaml';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

const root = fileURLToPath(new URL('../', import.meta.url));
const chartDir = join(root, 'charts/panoptes');
const examplesK8sDir = join(root, 'examples/kubernetes');
const readChart = (rel: string) => readFileSync(join(chartDir, rel), 'utf8');
const readRepo = (rel: string) => readFileSync(join(root, rel), 'utf8');

const EXPECTED_TEMPLATES = [
  'NOTES.txt',
  '_helpers.tpl',
  'cnpg-cluster.yaml',
  'deployment-api.yaml',
  'deployment-scanner.yaml',
  'deployment-worker.yaml',
  'edr-daemonset.yaml',
  'hpa.yaml',
  'httproute.yaml',
  'ingress.yaml',
  'job-migrate.yaml',
  'networkpolicy.yaml',
  'pdb.yaml',
  'postgresql.yaml',
  'service.yaml',
  'serviceaccount.yaml',
  'servicemonitor.yaml',
  'tests',
];

const EXPECTED_TEST_TEMPLATES = ['test-connection.yaml'];

const EXPECTED_K8S_EXAMPLES = [
  'argocd-application.yaml',
  'cnpg-authentik-traefik-values.yaml',
  'flux-helmrelease.yaml',
];

const EXPECTED_CHART_EXAMPLES = ['falco-panoptes-webhook.yaml', 'tetragon-tracingpolicy.yaml'];

const WORKLOAD_TEMPLATES = [
  'deployment-api.yaml',
  'deployment-worker.yaml',
  'deployment-scanner.yaml',
  'job-migrate.yaml',
];

interface NetpolPort {
  protocol?: string;
  port?: number | string;
  endPort?: number;
}

interface NetpolEgressRule {
  ports?: NetpolPort[];
  to?: unknown[];
}

function egressRulePermitsPort(
  rule: NetpolEgressRule,
  targetProtocol: 'TCP' | 'UDP',
  targetPort: number
): boolean {
  // Missing or empty `ports` on a Kubernetes NetworkPolicyEgressRule allows ALL ports and protocols.
  if (!rule.ports || rule.ports.length === 0) {
    return true;
  }
  for (const entry of rule.ports) {
    // Kubernetes defaults omitted protocol to TCP.
    const proto = (entry.protocol ?? 'TCP').toUpperCase();
    if (proto !== targetProtocol) {
      continue;
    }
    // Omitted port or named port cannot be proven disjoint from numeric targetPort.
    if (entry.port === undefined || typeof entry.port === 'string') {
      return true;
    }
    const startPort = entry.port;
    const endPort = entry.endPort !== undefined ? entry.endPort : startPort;
    if (targetPort >= startPort && targetPort <= endPort) {
      return true;
    }
  }
  return false;
}

function egressRulesPermitPort(
  egress: readonly NetpolEgressRule[] | undefined,
  targetProtocol: 'TCP' | 'UDP',
  targetPort: number
): boolean {
  // Empty `egress: []` or omitted `egress` permits zero outbound traffic.
  if (!egress || egress.length === 0) {
    return false;
  }
  return egress.some((rule) => egressRulePermitsPort(rule, targetProtocol, targetPort));
}

function isHelmAvailable(): boolean {
  try {
    execFileSync('helm', ['version', '--short'], { stdio: 'ignore', timeout: 20_000 });
    return true;
  } catch {
    return false;
  }
}

function renderHelm(args: string[], dir = chartDir): Record<string, unknown>[] {
  const rendered = execFileSync('helm', ['template', 'panoptes', dir, ...args], {
    encoding: 'utf8',
    stdio: 'pipe',
    timeout: 20_000,
  });
  return parseAllDocuments(rendered)
    .map((doc) => {
      expect(doc.errors).toEqual([]);
      return doc.toJS() as Record<string, unknown> | null;
    })
    .filter((doc): doc is Record<string, unknown> => doc !== null);
}

function collectChartFiles(dir: string, prefix = ''): string[] {
  const entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) =>
    a.name.localeCompare(b.name)
  );
  const files: string[] = [];
  for (const entry of entries) {
    const rel = prefix ? `${prefix}/${entry.name}` : entry.name;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) {
      files.push(...collectChartFiles(full, rel));
    } else if (entry.isFile()) {
      files.push(rel);
    }
  }
  return files;
}

describe('Panoptes Kubernetes Helm chart', () => {
  it('declares a valid Helm v2 Chart.yaml pinned to canonical eventools-io/panoptes metadata', () => {
    const chartSchema = z.object({
      apiVersion: z.literal('v2'),
      name: z.literal('panoptes'),
      type: z.literal('application'),
      version: z.literal('2.1.0'),
      appVersion: z.literal('2.1.0'),
      kubeVersion: z.string().min(1),
      home: z.literal('https://github.com/eventools-io/panoptes'),
      sources: z.array(z.literal('https://github.com/eventools-io/panoptes')).min(1),
      description: z.string().min(10),
    });
    const parsed = chartSchema.parse(parse(readChart('Chart.yaml')));
    expect(parsed.name).toBe('panoptes');
    expect(existsSync(join(chartDir, '.helmignore'))).toBe(true);
    expect(existsSync(join(chartDir, 'values.schema.json'))).toBe(true);
    expect(readdirSync(join(chartDir, 'templates')).sort()).toEqual(EXPECTED_TEMPLATES);
    expect(readdirSync(join(chartDir, 'templates/tests')).sort()).toEqual(EXPECTED_TEST_TEMPLATES);
    expect(readdirSync(join(chartDir, 'examples')).sort()).toEqual(EXPECTED_CHART_EXAMPLES);
    expect(readdirSync(examplesK8sDir).sort()).toEqual(EXPECTED_K8S_EXAMPLES);
  });

  it('ships a valid JSON Schema draft-07 values.schema.json enforcing ports, presets, and ::ffff:0:0/96 rejection', () => {
    const schema = z
      .object({
        $schema: z.literal('http://json-schema.org/draft-07/schema#'),
        type: z.literal('object'),
        definitions: z.object({
          port: z.object({
            type: z.literal('integer'),
            minimum: z.literal(1),
            maximum: z.literal(65535),
          }),
          cidr: z.object({
            type: z.literal('string'),
            not: z.object({
              anyOf: z.array(z.record(z.string(), z.unknown())).min(1),
            }),
          }),
        }),
        properties: z.object({
          config: z.object({
            properties: z.object({
              trustedProxy: z.object({
                properties: z.object({
                  preset: z.object({
                    enum: z.array(z.string()),
                  }),
                }),
              }),
            }),
          }),
          edr: z.object({
            properties: z.object({
              allowInsecureHttp: z.object({
                type: z.literal('boolean'),
              }),
              dedupWindowMs: z.object({
                type: z.literal('integer'),
                minimum: z.literal(0),
                maximum: z.literal(60000),
              }),
              maxBatchEvents: z.object({
                type: z.literal('integer'),
                minimum: z.literal(1),
                maximum: z.literal(500),
              }),
              securityContext: z.object({
                additionalProperties: z.literal(false),
                properties: z.object({
                  allowPrivilegeEscalation: z.object({ const: z.literal(false) }),
                  readOnlyRootFilesystem: z.object({ const: z.literal(true) }),
                  privileged: z.object({ const: z.literal(false) }),
                  seccompProfile: z.object({
                    additionalProperties: z.literal(false),
                    properties: z.object({
                      type: z.object({ const: z.literal('RuntimeDefault') }),
                    }),
                  }),
                }),
              }),
            }),
          }),
        }),
      })
      .parse(JSON.parse(readChart('values.schema.json')));

    expect(schema.definitions.cidr.not.anyOf).toEqual(
      expect.arrayContaining([{ const: '::ffff:0:0/96' }])
    );
    for (const preset of [
      '',
      'pangolin',
      'cloudflare',
      'authelia',
      'authentik',
      'oauth2-proxy',
      'tailscale',
      'custom',
      'generic',
      'none',
    ]) {
      expect(schema.properties.config.properties.trustedProxy.properties.preset.enum).toContain(
        preset
      );
    }
  });

  it('defaults to images that the nightly and release workflows publish', () => {
    const image = z.object({ repository: z.string() });
    const values = z
      .object({ image, scanner: z.object({ image }), edr: z.object({ image }) })
      .parse(parse(readChart('values.yaml')));
    const pulled = [values.image, values.scanner.image, values.edr.image].map((i) => i.repository);

    const publishJob = z.object({
      strategy: z.object({
        matrix: z.object({
          include: z.array(z.object({ name: z.string(), context: z.string(), image: z.string() })),
        }),
      }),
    });
    const nightly = z
      .object({ jobs: z.object({ 'publish-nightly': publishJob }) })
      .parse(parse(readRepo('.github/workflows/nightly.yml'))).jobs['publish-nightly'];
    const releaseSource = readRepo('.github/workflows/release-ghcr.yml');
    const release = z
      .object({ jobs: z.object({ publish: publishJob }) })
      .parse(parse(releaseSource)).jobs.publish;

    for (const job of [nightly, release]) {
      const built = job.strategy.matrix.include;
      expect(built.map((i) => i.image).sort()).toEqual([...pulled].sort());
      for (const { context } of built) {
        expect(existsSync(join(root, context, 'Dockerfile'))).toBe(true);
      }
    }
    // SHA256SUMS.txt covers every image's files, so each of them has to be on the release.
    for (const { name } of release.strategy.matrix.include) {
      for (const file of [`panoptes-${name}.cdx.json`, `panoptes-${name}.digest.txt`]) {
        expect(releaseSource.split(`release-assets/${file}`).length - 1, file).toBe(2);
      }
    }
  });

  it('enforces hardened non-root, readOnlyRootFilesystem, drop-ALL, and ExternalSecrets defaults in values.yaml', () => {
    const valuesSchema = z.object({
      serviceAccount: z.object({
        create: z.literal(true),
        automountServiceAccountToken: z.literal(false),
      }),
      podSecurityContext: z.object({
        runAsNonRoot: z.literal(true),
        runAsUser: z.literal(1000),
        runAsGroup: z.literal(1000),
        fsGroup: z.literal(1000),
        seccompProfile: z.object({ type: z.literal('RuntimeDefault') }),
      }),
      securityContext: z.object({
        runAsNonRoot: z.literal(true),
        runAsUser: z.literal(1000),
        runAsGroup: z.literal(1000),
        allowPrivilegeEscalation: z.literal(false),
        readOnlyRootFilesystem: z.literal(true),
        privileged: z.literal(false),
        capabilities: z.object({ drop: z.tuple([z.literal('ALL')]) }),
        seccompProfile: z.object({ type: z.literal('RuntimeDefault') }),
      }),
      image: z.object({
        repository: z.literal('ghcr.io/eventools-io/panoptes/desk'),
        tag: z.literal(''),
      }),
      postgresql: z.object({
        enabled: z.literal(false),
        image: z.object({
          repository: z.literal('postgres'),
          tag: z.literal('17'),
          digest: z.string().regex(/^sha256:[0-9a-f]{64}$/),
        }),
        database: z.literal('panoptes'),
        username: z.literal('postgres'),
        existingSecret: z.literal(''),
        postgresPasswordKey: z.literal('POSTGRES_PASSWORD'),
        appDbPasswordKey: z.literal('PANOPTES_APP_DB_PASSWORD'),
        migrateWaitSeconds: z.number().int().min(10).max(300),
        persistence: z.object({
          enabled: z.literal(true),
          size: z.string().min(1),
        }),
      }),
      database: z.object({
        existingSecret: z.literal(''),
        appDatabaseUrlKey: z.literal('PANOPTES_APP_DATABASE_URL'),
        ownerDatabaseUrlKey: z.literal('DATABASE_URL'),
        appDbPasswordKey: z.literal('PANOPTES_APP_DB_PASSWORD'),
        port: z.number().int().positive(),
        cnpg: z.object({
          existingClusterName: z.literal(''),
          namespace: z.literal(''),
          create: z.literal(false),
          instances: z.number().int().min(1),
          enableSuperuserAccess: z.literal(true),
        }),
      }),
      api: z.object({
        replicaCount: z.number().int().min(1),
        autoscaling: z.object({
          enabled: z.literal(false),
          minReplicas: z.number().int().min(1),
          maxReplicas: z.number().int().min(1),
        }),
        port: z.literal(58080),
        livenessProbe: z.object({ path: z.literal('/healthz') }),
        readinessProbe: z.object({ path: z.literal('/healthz') }),
        resources: z.object({
          requests: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
          limits: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
        }),
      }),
      worker: z.object({
        replicaCount: z.number().int().min(1),
        resources: z.object({
          requests: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
          limits: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
        }),
      }),
      scanner: z.object({
        enabled: z.literal(true),
        image: z.object({
          repository: z.literal('ghcr.io/eventools-io/panoptes/scanner'),
          tag: z.literal(''),
        }),
        engines: z.record(z.string(), z.literal(false)),
        allowlists: z.object({
          probeHosts: z.literal(''),
          hostedDriftHosts: z.literal(''),
          crawlHosts: z.literal(''),
          livenessHosts: z.literal(''),
          nucleiHosts: z.literal(''),
          pqcTlsHosts: z.literal(''),
          hostCisHosts: z.literal(''),
        }),
        resources: z.object({
          requests: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
          limits: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
        }),
      }),
      edr: z.object({
        enabled: z.literal(false),
        mode: z.literal('ebpf'),
        image: z.object({
          repository: z.literal('ghcr.io/eventools-io/panoptes/edr-sensor'),
          tag: z.literal(''),
        }),
        allowInsecureHttp: z.literal(false),
        tokenExistingSecret: z.literal(''),
        dedupWindowMs: z.literal(2000),
        maxBatchEvents: z.literal(200),
        securityContext: z.object({
          allowPrivilegeEscalation: z.literal(false),
          readOnlyRootFilesystem: z.literal(true),
          privileged: z.literal(false),
          seccompProfile: z.object({ type: z.literal('RuntimeDefault') }),
        }),
      }),
      migrate: z.object({
        enabled: z.literal(true),
        waitSeconds: z.number().int().min(0).max(300),
        resources: z.object({
          requests: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
          limits: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
        }),
      }),
      networkPolicy: z.object({
        enabled: z.literal(true),
        ingressFrom: z.array(z.unknown()).max(0),
        allowExternalIngress: z.literal(false),
        allowExternalHttpsEgress: z.object({
          api: z.literal(false),
          worker: z.literal(false),
          scanner: z.literal(false),
        }),
        enableIpv6Egress: z.literal(true),
        externalHttpsEgressCidrs: z.array(z.string()).max(0),
      }),
      config: z.object({
        publicUrl: z.string().min(1),
        allowedHosts: z.literal(''),
        localAuthEnabled: z.literal(true),
        publicMcp: z.object({ enabled: z.literal(false) }),
        access: z.object({ enabled: z.literal(false) }),
        oidc: z.object({
          enabled: z.literal(false),
          trustMode: z.literal('allowlist'),
          allowedGroups: z.literal(''),
        }),
        trustedProxy: z.object({ enabled: z.literal(false) }),
        gatewayJwt: z.object({ enabled: z.literal(false) }),
      }),
      ingress: z.object({
        enabled: z.literal(false),
        mcp: z.object({
          enabled: z.literal(false),
          className: z.literal(''),
          annotations: z.record(z.string(), z.string()),
          hosts: z.array(z.unknown()).max(0),
          tls: z.array(z.unknown()).max(0),
        }),
      }),
      secrets: z.object({
        modelProviders: z.object({
          openrouter: z.object({ existingSecret: z.literal(''), key: z.string().min(1) }),
          anthropic: z.object({ existingSecret: z.literal(''), key: z.string().min(1) }),
          openai: z.object({ existingSecret: z.literal(''), key: z.string().min(1) }),
          gemini: z.object({ existingSecret: z.literal(''), key: z.string().min(1) }),
          ollama: z.object({
            baseUrl: z.literal(''),
            existingSecret: z.literal(''),
            key: z.string().min(1),
          }),
          llamacpp: z.object({
            baseUrl: z.literal(''),
            existingSecret: z.literal(''),
            key: z.string().min(1),
          }),
          litellm: z.object({
            baseUrl: z.literal(''),
            allowedHosts: z.literal(''),
            wireProtocol: z.literal(''),
            existingSecret: z.literal(''),
            key: z.string().min(1),
          }),
        }),
      }),
      httpRoute: z.object({
        enabled: z.literal(false),
        parentRefs: z.array(z.unknown()).max(0),
      }),
      metrics: z.object({
        serviceMonitor: z.object({
          enabled: z.literal(false),
        }),
      }),
      podDisruptionBudget: z.object({
        api: z.object({ enabled: z.literal(true), minAvailable: z.number().int().min(1) }),
      }),
      test: z.object({
        enabled: z.literal(true),
      }),
    });

    const parsed = valuesSchema.parse(parse(readChart('values.yaml')));
    expect(Object.keys(parsed.scanner.engines).length).toBeGreaterThanOrEqual(31);
    for (const key of ['probe', 'hostedDrift', 'crawl', 'liveness', 'desktopIntegrity']) {
      expect(parsed.scanner.engines[key], key).toBe(false);
    }
  });

  it('wires hardened pod/container security contexts, probes, hooks, and zero hardcoded secrets across all templates', () => {
    for (const file of WORKLOAD_TEMPLATES) {
      const text = readChart(`templates/${file}`);
      expect(text, file).toContain('automountServiceAccountToken:');
      expect(text, file).toContain('hostNetwork: false');
      expect(text, file).toContain('hostPID: false');
      expect(text, file).toContain('hostIPC: false');
      expect(text, file).toContain('toYaml .Values.podSecurityContext');
      expect(text, file).toContain('toYaml .Values.securityContext');
      expect(text, file).toContain('secretKeyRef:');
      expect(text, file).toContain('include "panoptes.databaseSecretName"');
      expect(text, file).toContain('mountPath: /tmp');
      expect(text, file).not.toMatch(/privileged:\s*true/);
      expect(text, file).not.toMatch(/allowPrivilegeEscalation:\s*true/);
      expect(text, file).not.toMatch(/runAsUser:\s*0\b/);
      expect(text, file).not.toMatch(/defaultMode:\s*256\b/);
    }

    const api = readChart('templates/deployment-api.yaml');
    expect(api).toContain('include "panoptes.validateValues"');
    expect(api).toContain('livenessProbe:');
    expect(api).toContain('readinessProbe:');
    expect(api).toContain('startupProbe:');
    expect(api).toContain('httpGet:');
    expect(api).toContain('livenessProbe.path');
    expect(api).toContain('readinessProbe.path');
    expect(api.match(/value:\s*"127\.0\.0\.1:\{\{\s*\.Values\.api\.port\s*\}\}"/g)).toHaveLength(3);
    expect(api).toContain('defaultMode: 288');
    expect(api).toContain('PANOPTES_ALLOWED_HOSTS');
    expect(api).toContain('PANOPTES_LOCAL_AUTH_ENABLED');
    expect(api).toContain('PANOPTES_PUBLIC_MCP_ENABLED');
    expect(api).toContain('PANOPTES_OIDC_ISSUER');
    expect(api).toContain('PANOPTES_OIDC_TRUST_MODE');
    expect(api).toContain('PANOPTES_OIDC_ALLOWED_GROUPS');
    expect(api).toContain('PANOPTES_TRUSTED_PROXY_PRESET');
    expect(api).toContain('PANOPTES_GATEWAY_JWT_PROVIDER');
    expect(api).toContain('include "panoptes.hasAccessMode"');
    // The API refuses a directory that others can open, and the root of a volume always is one.
    const planMount = /name: plan\s+mountPath: (\S+)/.exec(api)?.[1];
    const planDirectory = /name: PANOPTES_CHATGPT_LOCAL_DIR\s+value: (\S+)/.exec(api)?.[1];
    expect(planMount).toBe('/var/lib/panoptes/plan');
    expect(planDirectory).toBe(`${planMount}/private`);

    const worker = readChart('templates/deployment-worker.yaml');
    expect(worker).toContain('defaultMode: 288');
    for (const envName of [
      'PANOPTES_OPENROUTER_KEY_FILE',
      'PANOPTES_ANTHROPIC_KEY_FILE',
      'PANOPTES_OPENAI_KEY_FILE',
      'PANOPTES_GEMINI_KEY_FILE',
      'PANOPTES_OLLAMA_BASE_URL',
      'PANOPTES_OLLAMA_KEY_FILE',
      'PANOPTES_LLAMACPP_BASE_URL',
      'PANOPTES_LLAMACPP_KEY_FILE',
    ]) {
      expect(worker, envName).toContain(envName);
    }

    const scanner = readChart('templates/deployment-scanner.yaml');
    expect(scanner).toContain('defaultMode: 288');
    for (const envName of [
      'PANOPTES_SCANNER_PROBE_ENABLED',
      'PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED',
      'PANOPTES_SCANNER_CRAWL_ENABLED',
      'PANOPTES_SCANNER_LIVENESS_ENABLED',
      'PANOPTES_SCANNER_DESKTOP_INTEGRITY_ENABLED',
      'PANOPTES_SCANNER_PROBE_HOSTS',
      'PANOPTES_SCANNER_NUCLEI_HOSTS',
      'PANOPTES_SCANNER_PQC_TLS_HOSTS',
      'PANOPTES_AWS_CREDS_FILE',
      'PANOPTES_SCANNER_K8S_KUBECONFIG_FILE',
      'PANOPTES_SCANNER_HOST_CIS_SSH_KEY_FILE',
    ]) {
      expect(scanner, envName).toContain(envName);
    }

    const migrate = readChart('templates/job-migrate.yaml');
    expect(migrate).toContain('kind: ServiceAccount');
    expect(migrate).toContain('"helm.sh/hook": pre-install,pre-upgrade');
    expect(migrate).toContain('"helm.sh/hook-weight": "-10"');
    expect(migrate).toContain('include "panoptes.migrateServiceAccountName"');
    expect(migrate).toContain('PANOPTES_MIGRATE_WAIT_SECONDS');
    expect(migrate).toContain('/opt/desk/api/bin/migrate-main.js');

    const pg = readChart('templates/postgresql.yaml');
    expect(pg).toContain('kind: StatefulSet');
    expect(pg).toContain('runAsUser: 999');
    expect(pg).toContain('readOnlyRootFilesystem: true');
    expect(pg).toContain('allowPrivilegeEscalation: false');
    expect(pg).toContain('PGDATA');
    expect(pg).toContain('/var/lib/postgresql/data/pgdata');
    expect(pg).toContain('pg_isready');
    expect(pg).toContain('volumeClaimTemplates:');
    expect(pg).toContain('automountServiceAccountToken: false');

    const service = readChart('templates/service.yaml');
    expect(service).toContain('-mcp');
    expect(service).toContain('type: ClusterIP');

    const netpol = readChart('templates/networkpolicy.yaml');
    const helpers = readChart('templates/_helpers.tpl');
    expect(netpol).toContain('-default-deny');
    expect(netpol).toContain('port: 5353');
    expect(netpol).toContain('-postgresql-ingress');
    expect(netpol).toContain('-api-https-egress');
    expect(netpol).toContain('include "panoptes.apiNeedsExternalHttpsEgress"');
    expect(netpol).toContain('include "panoptes.externalHttpsEgressRules"');
    expect(helpers).toContain('panoptes.migrateServiceAccountName');
    expect(helpers).toContain('panoptes.validateValues');
    expect(helpers).toContain('169.254.0.0/16');
    expect(helpers).toContain('100.64.0.0/10');
    expect(helpers).toContain('::/0');
    expect(helpers).toContain('fc00::/7');
    expect(helpers).toContain('fe80::/10');
    expect(helpers).toContain('enableIpv6Egress');
    expect(helpers).toContain('externalHttpsEgressCidrs');
    expect(helpers).not.toContain('::ffff:0:0/96');

    const notes = readChart('templates/NOTES.txt');
    expect(notes).toContain('Host: 127.0.0.1:58080');
    expect(notes).not.toMatch(/curl[^\n]*https:\/\/\{\{\s*\.host\s*\}\}\/healthz/);
    expect(notes).toContain('/opt/desk/api/bin/admin-create.js');
    expect(notes).toContain('--password-stdin');
    expect(notes).toContain('networkPolicy.allowExternalHttpsEgress');
    expect(notes).toContain('helm test');
    expect(notes).toContain('-rw.');

    const testConn = readChart('templates/tests/test-connection.yaml');
    expect(testConn).toContain('"helm.sh/hook" "test"');
    expect(testConn).toContain('hostNetwork: false');
    expect(testConn).toContain('hostPID: false');
    expect(testConn).toContain('hostIPC: false');
    expect(testConn).toContain('toYaml .Values.podSecurityContext');
    expect(testConn).toContain('toYaml .Values.securityContext');
    expect(testConn).toContain('/healthz');
  });

  it('contains pure ASCII, zero plaintext secrets, and zero forbidden leak tokens across chart and Kubernetes examples', () => {
    const forbiddenSubstrings = ['eventools' + '.io', 'cj' + '-vps', 'cj' + '-vana'];
    const forbiddenPatterns = [
      /\bevsec\b/i,
      /ghp_[A-Za-z0-9]{20,}/,
      /AKIA[0-9A-Z]{16}/,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      /^\s*password:\s*["']?[^"'\s{}]+/im,
    ];
    const filesToAudit = [
      ...collectChartFiles(chartDir).map((rel) => ({
        label: `charts/panoptes/${rel}`,
        content: readChart(rel),
      })),
      ...collectChartFiles(examplesK8sDir).map((rel) => ({
        label: `examples/kubernetes/${rel}`,
        content: readRepo(`examples/kubernetes/${rel}`),
      })),
      {
        label: 'compose.edr.yaml',
        content: readRepo('compose.edr.yaml'),
      },
    ];
    for (const exampleName of EXPECTED_CHART_EXAMPLES) {
      expect(filesToAudit.some((f) => f.label === `charts/panoptes/examples/${exampleName}`)).toBe(
        true
      );
    }
    for (const { label, content } of filesToAudit) {
      const lower = content.toLowerCase();
      // Pure ASCII check (all code points <= 0x7f).
      for (let i = 0; i < content.length; i += 1) {
        expect(
          content.charCodeAt(i),
          `${label} contains non-ASCII character at offset ${i}`
        ).toBeLessThanOrEqual(0x7f);
      }
      for (const token of forbiddenSubstrings) {
        expect(lower, `${label} matched forbidden token ${token}`).not.toContain(token);
      }
      for (const pattern of forbiddenPatterns) {
        expect(content, `${label} matched forbidden pattern ${pattern}`).not.toMatch(pattern);
      }
    }
  });

  it('hardens compose.edr.yaml and ships strictly read-only Tetragon and secret-backed Falco companion examples', () => {
    // 1. Hardened Docker Compose EDR overlay
    const composeEdrRaw = readRepo('compose.edr.yaml');
    expect(composeEdrRaw).not.toContain('SYS_ADMIN');
    expect(composeEdrRaw).not.toMatch(/privileged:\s*true/);
    const composeEdr = z
      .object({
        services: z.object({
          'edr-sensor': z.object({
            read_only: z.literal(true),
            privileged: z.literal(false),
            cap_drop: z.tuple([z.literal('ALL')]),
            cap_add: z.tuple([z.literal('BPF'), z.literal('PERFMON')]),
            security_opt: z.array(z.string()),
            environment: z.record(z.string(), z.string()),
            volumes: z.array(z.string()).min(2),
          }),
        }),
      })
      .parse(parse(composeEdrRaw));

    const sensor = composeEdr.services['edr-sensor'];
    expect(sensor.security_opt).toContain('no-new-privileges:true');
    expect(sensor.environment.PANOPTES_EDR_ALLOW_INSECURE_HTTP).toBe(
      '${PANOPTES_EDR_ALLOW_INSECURE_HTTP:-true}'
    );
    expect(sensor.environment.PANOPTES_EDR_DEDUP_WINDOW_MS).toBe(
      '${PANOPTES_EDR_DEDUP_WINDOW_MS:-2000}'
    );
    expect(sensor.environment.PANOPTES_EDR_MAX_BATCH_EVENTS).toBe(
      '${PANOPTES_EDR_MAX_BATCH_EVENTS:-200}'
    );
    expect(sensor.environment.PANOPTES_EDR_TOKEN_FILE).toBe('/run/secrets/edr_token');
    expect(sensor.environment.PANOPTES_EDR_TOKEN).toBeUndefined();
    for (const vol of sensor.volumes) {
      expect(vol, `compose.edr.yaml host volume must be read-only: ${vol}`).toMatch(/:ro$/);
    }

    // 2. MIT-licensed, strictly read-only Cilium Tetragon TracingPolicy example
    const tetragonRaw = readChart('examples/tetragon-tracingpolicy.yaml');
    expect(tetragonRaw).toContain('SPDX-License-Identifier: MIT');
    expect(tetragonRaw).not.toMatch(/\b(Sigkill|Override|NotifyEnforcer)\b/i);

    const tetragonPolicy = z
      .object({
        apiVersion: z.literal('cilium.io/v1alpha1'),
        kind: z.literal('TracingPolicy'),
        metadata: z.object({
          name: z.string().min(1),
        }),
        spec: z.object({
          kprobes: z
            .array(
              z.object({
                call: z.string().min(1),
                syscall: z.boolean(),
                args: z.array(z.object({ index: z.number().int().min(0), type: z.string() })),
                selectors: z
                  .array(
                    z.object({
                      matchArgs: z
                        .array(
                          z.object({
                            index: z.number().int().min(0),
                            operator: z.string(),
                            values: z.array(z.string()).min(1),
                          })
                        )
                        .optional(),
                      matchActions: z
                        .array(
                          z.object({
                            action: z.literal('Post'),
                          })
                        )
                        .min(1),
                    })
                  )
                  .min(1),
              })
            )
            .min(6),
        }),
      })
      .parse(parse(tetragonRaw));

    const calls = new Set(tetragonPolicy.spec.kprobes.map((kp) => kp.call));
    for (const requiredCall of [
      'sys_execve',
      'security_file_open',
      'sys_bpf',
      'sys_io_uring_setup',
      'sys_userfaultfd',
      'sys_ptrace',
    ]) {
      expect(calls.has(requiredCall), `missing kprobe ${requiredCall}`).toBe(true);
    }

    const fileProbe = tetragonPolicy.spec.kprobes.find((kp) => kp.call === 'security_file_open')!;
    const watchedPaths = fileProbe.selectors.flatMap((s) =>
      (s.matchArgs ?? []).flatMap((a) => a.values)
    );
    expect(watchedPaths).toContain('/etc/shadow');
    expect(watchedPaths).toContain('/var/run/secrets/kubernetes.io/serviceaccount');

    const bpfProbe = tetragonPolicy.spec.kprobes.find((kp) => kp.call === 'sys_bpf')!;
    const bpfCmds = bpfProbe.selectors.flatMap((s) => (s.matchArgs ?? []).flatMap((a) => a.values));
    expect(bpfCmds).toContain('5');
    expect(stringify(tetragonPolicy)).not.toMatch(/\b(Sigkill|Override|Signal|NotifyEnforcer)\b/i);

    // 3. Falco + Falcosidekick webhook values example with K8s Secret Bearer token
    const falcoRaw = readChart('examples/falco-panoptes-webhook.yaml');
    expect(falcoRaw).toContain('SPDX-License-Identifier: MIT');
    expect(falcoRaw).toContain('/v1/edr/ingest');
    expect(falcoRaw).toContain('.svc.cluster.local');
    expect(falcoRaw).not.toMatch(/Bearer\s+[A-Za-z0-9._-]{16,}/);

    const falcoValues = z
      .object({
        driver: z.object({ kind: z.literal('modern_ebpf') }),
        falco: z.object({
          json_output: z.literal(true),
          json_include_output_property: z.literal(true),
        }),
        falcosidekick: z.object({
          enabled: z.literal(true),
          podSecurityContext: z.object({
            runAsNonRoot: z.literal(true),
            seccompProfile: z.object({ type: z.literal('RuntimeDefault') }),
          }),
          securityContext: z.object({
            allowPrivilegeEscalation: z.literal(false),
            readOnlyRootFilesystem: z.literal(true),
            privileged: z.literal(false),
            capabilities: z.object({ drop: z.tuple([z.literal('ALL')]) }),
          }),
          config: z.object({
            webhook: z.object({
              address: z.string().regex(/^https:\/\/.*\/v1\/edr\/ingest/),
              method: z.literal('POST'),
              checkcert: z.literal(true),
              customheaders: z.never().optional(),
            }),
          }),
          extraEnv: z
            .array(
              z.object({
                name: z.string().min(1),
                value: z.string().optional(),
                valueFrom: z
                  .object({
                    secretKeyRef: z.object({
                      name: z.string().min(1),
                      key: z.string().min(1),
                    }),
                  })
                  .optional(),
              })
            )
            .min(2),
        }),
      })
      .parse(parse(falcoRaw));

    const tokenEnv = falcoValues.falcosidekick.extraEnv.find(
      (e) => e.name === 'PANOPTES_EDR_TOKEN'
    );
    expect(tokenEnv?.value).toBeUndefined();
    expect(tokenEnv?.valueFrom?.secretKeyRef).toEqual({
      name: 'panoptes-edr-token',
      key: 'token',
    });
    const headerEnv = falcoValues.falcosidekick.extraEnv.find(
      (e) => e.name === 'WEBHOOK_CUSTOMHEADERS'
    );
    expect(headerEnv?.value).toBe('Authorization:Bearer $(PANOPTES_EDR_TOKEN)');
  });

  it('passes helm lint and helm template security inspection across external DB, built-in PG, NetworkPolicy, and validation guards', () => {
    if (!isHelmAvailable()) {
      if (process.env.PANOPTES_TEST_HELM === '1') {
        throw new Error(
          'helm binary is required when PANOPTES_TEST_HELM=1 to lint and template charts/panoptes'
        );
      }
      return;
    }

    const chartMeta = z
      .object({ version: z.string(), appVersion: z.string() })
      .parse(parse(readChart('Chart.yaml')));
    const expectedDeskImage = `ghcr.io/eventools-io/panoptes/desk:v${chartMeta.appVersion}`;
    const expectedScannerImage = `ghcr.io/eventools-io/panoptes/scanner:v${chartMeta.appVersion}`;

    const lintOut = execFileSync('helm', ['lint', chartDir], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(lintOut).toContain('0 chart(s) failed');

    // 1. External DB + OIDC + MCP + IRSA annotation + Ingress controller selector
    const docs = renderHelm([
      '--namespace',
      'security-ops',
      '--set',
      'database.existingSecret=panoptes-db-secret',
      '--set',
      'serviceAccount.annotations.eks\\.amazonaws\\.com/role-arn=arn:aws:iam::123456789012:role/panoptes',
      '--set',
      'service.mcp.enabled=true',
      '--set',
      'api.mcpPort.enabled=true',
      '--set',
      'ingress.enabled=true',
      '--set',
      'networkPolicy.ingressControllerNamespaceSelector.kubernetes\\.io/metadata\\.name=ingress-nginx',
      '--set',
      'config.allowedHosts=desk.example.com',
      '--set',
      'config.oidc.enabled=true',
      '--set',
      'config.oidc.issuer=https://id.example.com/realms/secops',
      '--set',
      'config.oidc.clientId=panoptes-web',
      '--set',
      'config.oidc.allowedDomains=example.com',
      '--set',
      'config.oidc.clientSecretExistingSecret=panoptes-oidc-secret',
      '--set',
      'secrets.modelKeyEncryptionExistingSecret=panoptes-vault-key',
      '--set',
      'secrets.modelProviders.anthropic.existingSecret=panoptes-anthropic-key',
      '--set',
      'secrets.scannerGithubTokenExistingSecret=panoptes-gh-token',
    ]);

    const kinds = docs.map((doc) => String(doc.kind));
    expect(kinds).toContain('ServiceAccount');
    expect(kinds).toContain('Deployment');
    expect(kinds).toContain('Job');
    expect(kinds).toContain('Service');
    expect(kinds).toContain('Ingress');
    expect(kinds).toContain('NetworkPolicy');
    expect(kinds).toContain('PodDisruptionBudget');
    expect(kinds).not.toContain('StatefulSet');

    // Verify ephemeral pre-install/pre-upgrade hook ServiceAccount prevents fresh-install SA race.
    const serviceAccounts = docs.filter((doc) => doc.kind === 'ServiceAccount') as Array<{
      metadata: { name: string; annotations?: Record<string, string> };
      automountServiceAccountToken: boolean;
    }>;
    expect(serviceAccounts).toHaveLength(2);
    const hookSa = serviceAccounts.find((sa) => sa.metadata.name === 'panoptes-migrate');
    const releaseSa = serviceAccounts.find((sa) => sa.metadata.name === 'panoptes');
    expect(hookSa).toBeDefined();
    expect(releaseSa).toBeDefined();
    expect(hookSa?.automountServiceAccountToken).toBe(false);
    expect(hookSa?.metadata.annotations?.['helm.sh/hook']).toBe('pre-install,pre-upgrade');
    expect(Number(hookSa?.metadata.annotations?.['helm.sh/hook-weight'])).toBe(-10);
    expect(hookSa?.metadata.annotations?.['eks.amazonaws.com/role-arn']).toBe(
      'arn:aws:iam::123456789012:role/panoptes'
    );
    expect(releaseSa?.metadata.annotations?.['helm.sh/hook']).toBeUndefined();
    expect(releaseSa?.metadata.annotations?.['eks.amazonaws.com/role-arn']).toBe(
      'arn:aws:iam::123456789012:role/panoptes'
    );

    const migrateJob = docs.find((doc) => doc.kind === 'Job') as {
      metadata: { annotations?: Record<string, string> };
      spec: {
        template: { spec: { serviceAccountName: string; containers: Array<{ image: string }> } };
      };
    };
    expect(migrateJob.metadata.annotations?.['helm.sh/hook']).toBe('pre-install,pre-upgrade');
    expect(Number(migrateJob.metadata.annotations?.['helm.sh/hook-weight'])).toBeGreaterThan(
      Number(hookSa?.metadata.annotations?.['helm.sh/hook-weight'])
    );
    expect(migrateJob.spec.template.spec.serviceAccountName).toBe('panoptes-migrate');
    expect(migrateJob.spec.template.spec.containers[0]?.image).toBe(expectedDeskImage);

    // Verify CoreDNS port 5353 (UDP + TCP) alongside 53 in dns-egress policy,
    // and verify DB egress is split into db-egress restricted to api/worker/scanner/migrate (never edr).
    // Self-check effective port-access logic: empty `egress: []` denies all; missing/empty `ports`
    // or overlapping `port..endPort` ranges must be treated as permitting the target port.
    expect(egressRulesPermitPort([], 'TCP', 5432)).toBe(false);
    expect(egressRulesPermitPort([], 'UDP', 53)).toBe(false);
    expect(egressRulesPermitPort([{}], 'TCP', 5432)).toBe(true);
    expect(egressRulesPermitPort([{ ports: [] }], 'UDP', 53)).toBe(true);
    expect(
      egressRulesPermitPort(
        [{ ports: [{ protocol: 'TCP', port: 5000, endPort: 6000 }] }],
        'TCP',
        5432
      )
    ).toBe(true);
    expect(
      egressRulesPermitPort([{ ports: [{ protocol: 'UDP', port: 50, endPort: 60 }] }], 'UDP', 53)
    ).toBe(true);
    expect(egressRulesPermitPort([{ ports: [{ port: 5432 }] }], 'TCP', 5432)).toBe(true);
    expect(
      egressRulesPermitPort(
        [{ ports: [{ protocol: 'TCP', port: 5000, endPort: 5431 }] }],
        'TCP',
        5432
      )
    ).toBe(false);

    const dnsPolicy = docs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-dns-egress')
    ) as { spec: { egress: NetpolEgressRule[] } };
    expect(dnsPolicy).toBeDefined();
    expect(dnsPolicy.spec.egress[0]?.ports).toEqual(
      expect.arrayContaining([
        { protocol: 'UDP', port: 53 },
        { protocol: 'TCP', port: 53 },
        { protocol: 'UDP', port: 5353 },
        { protocol: 'TCP', port: 5353 },
      ])
    );
    expect(egressRulesPermitPort(dnsPolicy.spec.egress, 'UDP', 53)).toBe(true);
    expect(egressRulesPermitPort(dnsPolicy.spec.egress, 'TCP', 53)).toBe(true);
    expect(egressRulesPermitPort(dnsPolicy.spec.egress, 'TCP', 5432)).toBe(false);

    const dbEgressPolicy = docs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-db-egress')
    ) as {
      spec: {
        podSelector: {
          matchExpressions?: Array<{ key: string; operator: string; values: string[] }>;
        };
        egress: NetpolEgressRule[];
      };
    };
    expect(dbEgressPolicy).toBeDefined();
    expect(dbEgressPolicy.spec.podSelector.matchExpressions).toEqual([
      {
        key: 'app.kubernetes.io/component',
        operator: 'In',
        values: ['api', 'worker', 'scanner', 'migrate'],
      },
    ]);
    expect(egressRulesPermitPort(dbEgressPolicy.spec.egress, 'TCP', 5432)).toBe(true);
    expect(egressRulesPermitPort(dbEgressPolicy.spec.egress, 'UDP', 53)).toBe(false);
    expect(egressRulesPermitPort(dbEgressPolicy.spec.egress, 'TCP', 53)).toBe(false);

    // Verify ingressControllerNamespaceSelector keeps same-namespace pods allowed alongside ingress controller.
    const apiIngressPolicy = docs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api-ingress')
    ) as { spec: { ingress: Array<{ from?: Array<Record<string, unknown>> }> } };
    expect(apiIngressPolicy.spec.ingress[0]?.from).toEqual(
      expect.arrayContaining([
        { podSelector: {} },
        { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'ingress-nginx' } } },
      ])
    );

    // Verify API HTTPS egress policy is automatically emitted for OIDC with CGNAT + IPv6 exclusions.
    const apiEgressPolicy = docs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api-https-egress')
    ) as
      | {
          spec: {
            egress: Array<{ to: Array<{ ipBlock: { cidr: string; except: string[] } }> }>;
          };
        }
      | undefined;
    expect(apiEgressPolicy).toBeDefined();
    const ipBlocks = apiEgressPolicy?.spec.egress[0]?.to.map((entry) => entry.ipBlock) ?? [];
    expect(ipBlocks.find((b) => b.cidr === '0.0.0.0/0')?.except).toContain('100.64.0.0/10');
    const ipv6Block = ipBlocks.find((b) => b.cidr === '::/0');
    expect(ipv6Block?.except).toContain('fe80::/10');
    expect(ipv6Block?.except).not.toContain('::ffff:0:0/96');

    // Verify enableIpv6Egress=false omits the ::/0 block for IPv4-only CNIs.
    const ipv4OnlyDocs = renderHelm([
      '--set',
      'database.existingSecret=panoptes-db-secret',
      '--set',
      'networkPolicy.allowExternalHttpsEgress.api=true',
      '--set',
      'networkPolicy.enableIpv6Egress=false',
    ]);
    const ipv4OnlyPolicy = ipv4OnlyDocs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api-https-egress')
    ) as {
      spec: { egress: Array<{ to: Array<{ ipBlock: { cidr: string; except?: string[] } }> }> };
    };
    const ipv4OnlyBlocks = ipv4OnlyPolicy.spec.egress[0]?.to.map((entry) => entry.ipBlock) ?? [];
    expect(ipv4OnlyBlocks.map((b) => b.cidr)).toEqual(['0.0.0.0/0']);

    // Verify externalHttpsEgressCidrs pins TCP 443 egress strictly to operator-supplied CIDRs.
    const pinnedCidrDocs = renderHelm([
      '--set',
      'database.existingSecret=panoptes-db-secret',
      '--set',
      'networkPolicy.allowExternalHttpsEgress.api=true',
      '--set',
      'networkPolicy.externalHttpsEgressCidrs={203.0.113.20/32}',
    ]);
    const pinnedCidrPolicy = pinnedCidrDocs.find(
      (doc) =>
        doc.kind === 'NetworkPolicy' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api-https-egress')
    ) as {
      spec: { egress: Array<{ to: Array<{ ipBlock: { cidr: string; except?: string[] } }> }> };
    };
    const pinnedBlocks = pinnedCidrPolicy.spec.egress[0]?.to.map((entry) => entry.ipBlock) ?? [];
    expect(pinnedBlocks).toEqual([{ cidr: '203.0.113.20/32' }]);

    // The worker executes red-team model drafts. A scanner needs gateway credentials only for
    // the separately enabled deep-audit engine; red-team execution alone receives neither.
    const gatewayArgs = (...more: string[]) =>
      renderHelm(
        [
          'database.existingSecret=panoptes-db-secret',
          'secrets.modelProviders.litellm.baseUrl=https://gateway.example.com',
          'secrets.modelProviders.litellm.allowedHosts=gateway.example.com',
          ...more,
        ].flatMap((pair) => ['--set', pair])
      );
    const podOf = (rendered: Record<string, unknown>[], component: string) =>
      z
        .object({
          spec: z.object({
            template: z.object({
              spec: z.object({
                serviceAccountName: z.string(),
                containers: z.array(
                  z.object({
                    env: z.array(z.object({ name: z.string(), value: z.string().optional() })),
                    volumeMounts: z.array(z.object({ name: z.string() })),
                  })
                ),
                volumes: z.array(z.looseObject({ name: z.string() })),
              }),
            }),
          }),
        })
        .parse(
          rendered.find(
            (doc) =>
              doc.kind === 'Deployment' &&
              String((doc.metadata as { name?: string })?.name).endsWith('-' + component)
          )
        ).spec.template.spec;
    const gatewayEnv = (rendered: Record<string, unknown>[], component: string) =>
      Object.fromEntries(
        podOf(rendered, component)
          .containers[0]!.env.filter(({ name }) => name.startsWith('PANOPTES_LITELLM_'))
          .map(({ name, value }) => [name, value])
      );
    const vaultOnly = gatewayArgs('secrets.modelKeyEncryptionExistingSecret=vault-key');
    expect(JSON.stringify(podOf(vaultOnly, 'scanner'))).not.toMatch(
      /vault-key|model-key|PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE/
    );
    for (const engine of ['redteam', 'deepAudit']) {
      const enabledVault = gatewayArgs(
        'secrets.modelKeyEncryptionExistingSecret=vault-key',
        `scanner.engines.${engine}=true`
      );
      const vaultPod = podOf(enabledVault, 'scanner');
      expect(vaultPod.containers[0]!.env).toEqual(
        expect.arrayContaining([
          expect.objectContaining({ name: 'PANOPTES_MODEL_KEY_ENCRYPTION_KEY_FILE' }),
        ])
      );
      expect(vaultPod.containers[0]!.volumeMounts).toEqual(
        expect.arrayContaining([expect.objectContaining({ name: 'model-key' })])
      );
      const vaultVolume = vaultPod.volumes.find(({ name }) => name === 'model-key');
      expect(vaultVolume).toMatchObject({ secret: { secretName: 'vault-key' } });
    }
    const keyed = gatewayArgs('secrets.modelProviders.litellm.existingSecret=gateway-key');
    expect(gatewayEnv(keyed, 'api')).toEqual({
      PANOPTES_LITELLM_BASE_URL: 'https://gateway.example.com',
      PANOPTES_LITELLM_ALLOWED_HOSTS: 'gateway.example.com',
    });
    expect(gatewayEnv(keyed, 'worker')).toEqual({
      ...gatewayEnv(keyed, 'api'),
      PANOPTES_LITELLM_KEY_FILE: '/run/secrets/model-provider-litellm/litellm.key',
    });
    expect(gatewayEnv(keyed, 'scanner')).toEqual({});
    const redteamOnly = gatewayArgs(
      'scanner.engines.redteam=true',
      'secrets.modelProviders.openrouter.existingSecret=openrouter-key',
      'secrets.modelProviders.litellm.existingSecret=gateway-key'
    );
    const scannerPod = podOf(redteamOnly, 'scanner');
    expect(gatewayEnv(redteamOnly, 'scanner')).toEqual({});
    expect(JSON.stringify(scannerPod)).not.toMatch(/openrouter-key|gateway-key|model-provider-/);
    const deepAudit = gatewayArgs(
      'scanner.engines.deepAudit=true',
      'secrets.modelProviders.openrouter.existingSecret=openrouter-key',
      'secrets.modelProviders.litellm.existingSecret=gateway-key'
    );
    expect(gatewayEnv(deepAudit, 'scanner')).toEqual(gatewayEnv(deepAudit, 'worker'));
    expect(JSON.stringify(podOf(deepAudit, 'scanner'))).toContain('openrouter-key');
    const brokered = gatewayArgs(
      'secrets.modelProviders.litellm.oidc.brokerUrl=https://broker.example.com/token',
      'secrets.modelProviders.litellm.oidc.allowedHosts=broker.example.com',
      'secrets.modelProviders.litellm.oidc.source=k8s_sa_token_file',
      'scanner.serviceAccountName=panoptes-scanner'
    );
    expect(gatewayEnv(brokered, 'worker')).toEqual(gatewayEnv(brokered, 'api'));
    expect(podOf(brokered, 'scanner').serviceAccountName).toBe('panoptes-scanner');
    const identity = (component: string) =>
      podOf(brokered, component).volumes.find(({ name }) => name === 'gateway-identity');
    expect(identity('api')).toBeUndefined();
    expect(identity('scanner')).toBeUndefined();
    const deepAuditBrokered = gatewayArgs(
      'scanner.engines.deepAudit=true',
      'scanner.serviceAccountName=panoptes-scanner',
      'secrets.modelProviders.litellm.oidc.brokerUrl=https://broker.example.com/token',
      'secrets.modelProviders.litellm.oidc.allowedHosts=broker.example.com',
      'secrets.modelProviders.litellm.oidc.source=k8s_sa_token_file'
    );
    expect(
      podOf(deepAuditBrokered, 'scanner').volumes.some(({ name }) => name === 'gateway-identity')
    ).toBe(true);
    expect(identity('worker')).toEqual({
      name: 'gateway-identity',
      projected: {
        defaultMode: 288,
        sources: [
          {
            serviceAccountToken: {
              audience: 'https://broker.example.com/token',
              expirationSeconds: 3600,
              path: 'token',
            },
          },
        ],
      },
    });
    const google = gatewayArgs(
      'secrets.modelProviders.litellm.oidc.brokerUrl=https://broker.example.com/token',
      'secrets.modelProviders.litellm.oidc.source=gcp_metadata'
    );
    const identityPolicies = (rendered: Record<string, unknown>[]) =>
      rendered.filter((doc) =>
        String((doc.metadata as { name?: string })?.name).endsWith('-gateway-identity-egress')
      );
    expect(identityPolicies(brokered)).toEqual([]);
    expect(JSON.stringify(identityPolicies(google))).toContain('169.254.169.254/32');
    expect(() =>
      renderHelm([
        ...['--set', 'database.existingSecret=panoptes-db-secret'],
        ...['--set', 'secrets.modelProviders.litellm.baseUrl=https://gateway.example.com'],
      ])
    ).toThrow('requires allowedHosts');

    // Verify API probes, rendered image tags matching Chart.appVersion, OIDC secret mode 0440 (288), and MCP port.
    const apiDeploy = docs.find(
      (doc) =>
        doc.kind === 'Deployment' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api')
    ) as
      | {
          spec: {
            template: {
              spec: {
                serviceAccountName: string;
                containers: Array<{
                  image: string;
                  env: Array<{ name: string; value?: string }>;
                  livenessProbe: {
                    httpGet: { httpHeaders?: Array<{ name: string; value: string }> };
                  };
                  readinessProbe: {
                    httpGet: { httpHeaders?: Array<{ name: string; value: string }> };
                  };
                  startupProbe: {
                    httpGet: { httpHeaders?: Array<{ name: string; value: string }> };
                  };
                }>;
                volumes: Array<{ name: string; secret?: { defaultMode: number } }>;
              };
            };
          };
        }
      | undefined;
    expect(apiDeploy).toBeDefined();
    expect(apiDeploy?.spec.template.spec.serviceAccountName).toBe('panoptes');
    const apiContainer = apiDeploy!.spec.template.spec.containers[0]!;
    expect(apiContainer.image).toBe(expectedDeskImage);
    for (const probe of [
      apiContainer.livenessProbe,
      apiContainer.readinessProbe,
      apiContainer.startupProbe,
    ]) {
      expect(probe.httpGet.httpHeaders).toEqual([{ name: 'Host', value: '127.0.0.1:58080' }]);
    }
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_ACCESS_CLIENT_PORT')?.value).toBe(
      '58081'
    );
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_LOCAL_AUTH_ENABLED')?.value).toBe(
      'true'
    );
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_PUBLIC_MCP_ENABLED')).toBeUndefined();
    expect(
      docs.find(
        (d) =>
          d.kind === 'Ingress' && String((d.metadata as { name?: string })?.name).endsWith('-mcp')
      )
    ).toBeUndefined();
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_OIDC_TRUST_MODE')?.value).toBe(
      'allowlist'
    );
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_OIDC_CLIENT_SECRET_FILE')?.value).toBe(
      '/run/secrets/oidc/oidc-client-secret'
    );
    for (const vol of apiDeploy!.spec.template.spec.volumes) {
      if (vol.secret) expect(vol.secret.defaultMode).toBe(288);
    }

    const scannerDeploy = docs.find(
      (doc) =>
        doc.kind === 'Deployment' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-scanner')
    ) as { spec: { template: { spec: { containers: Array<{ image: string }> } } } };
    expect(scannerDeploy.spec.template.spec.containers[0]?.image).toBe(expectedScannerImage);

    const workloads = docs.filter((doc) => doc.kind === 'Deployment' || doc.kind === 'Job');
    expect(workloads.length).toBe(4);
    for (const workload of workloads) {
      const spec = workload.spec as {
        template: {
          spec: {
            automountServiceAccountToken: boolean;
            hostNetwork: boolean;
            hostPID: boolean;
            hostIPC: boolean;
            volumes?: Array<{ name: string; secret?: { defaultMode: number } }>;
            securityContext: {
              runAsNonRoot: boolean;
              runAsUser: number;
              seccompProfile: { type: string };
            };
            containers: Array<{
              securityContext: {
                runAsNonRoot: boolean;
                runAsUser: number;
                allowPrivilegeEscalation: boolean;
                readOnlyRootFilesystem: boolean;
                privileged: boolean;
                capabilities: { drop: string[] };
                seccompProfile: { type: string };
              };
            }>;
          };
        };
      };
      const podSpec = spec.template.spec;
      expect(podSpec.automountServiceAccountToken).toBe(false);
      expect(podSpec.hostNetwork).toBe(false);
      expect(podSpec.hostPID).toBe(false);
      expect(podSpec.hostIPC).toBe(false);
      expect(podSpec.securityContext.runAsNonRoot).toBe(true);
      expect(podSpec.securityContext.runAsUser).toBe(1000);
      expect(podSpec.securityContext.seccompProfile.type).toBe('RuntimeDefault');
      for (const vol of podSpec.volumes ?? []) {
        if (vol.secret) expect(vol.secret.defaultMode, vol.name).toBe(288);
      }
      for (const container of podSpec.containers) {
        expect(container.securityContext.runAsNonRoot).toBe(true);
        expect(container.securityContext.runAsUser).toBe(1000);
        expect(container.securityContext.allowPrivilegeEscalation).toBe(false);
        expect(container.securityContext.readOnlyRootFilesystem).toBe(true);
        expect(container.securityContext.privileged).toBe(false);
        expect(container.securityContext.capabilities.drop).toContain('ALL');
        expect(container.securityContext.seccompProfile.type).toBe('RuntimeDefault');
      }
    }

    // 2. Caller-managed ServiceAccount creates ZERO ServiceAccount resources.
    const customSaDocs = renderHelm([
      '--set',
      'serviceAccount.create=false',
      '--set',
      'serviceAccount.name=preexisting-sa',
    ]);
    expect(customSaDocs.filter((d) => d.kind === 'ServiceAccount')).toHaveLength(0);
    const customSaMigrate = customSaDocs.find((d) => d.kind === 'Job') as {
      spec: { template: { spec: { serviceAccountName: string } } };
    };
    expect(customSaMigrate.spec.template.spec.serviceAccountName).toBe('preexisting-sa');

    // 3. Built-in hardened PostgreSQL 17 install & upgrade lifecycle.
    const pgInstallDocs = renderHelm(['--set', 'postgresql.enabled=true']);
    expect(pgInstallDocs.filter((d) => d.kind === 'ServiceAccount')).toHaveLength(1);
    const pgSts = pgInstallDocs.find((d) => d.kind === 'StatefulSet') as {
      metadata: { name: string };
      spec: {
        volumeClaimTemplates: Array<{ metadata: { name: string } }>;
        template: {
          spec: {
            automountServiceAccountToken: boolean;
            securityContext: { runAsNonRoot: boolean; runAsUser: number };
            containers: Array<{
              image: string;
              env: Array<{
                name: string;
                value?: string;
                valueFrom?: { secretKeyRef: { name: string; key: string } };
              }>;
              securityContext: {
                runAsNonRoot: boolean;
                runAsUser: number;
                readOnlyRootFilesystem: boolean;
                allowPrivilegeEscalation: boolean;
                capabilities: { drop: string[] };
              };
            }>;
          };
        };
      };
    };
    expect(pgSts).toBeDefined();
    expect(pgSts.metadata.name).toBe('panoptes-postgresql');
    expect(pgSts.spec.volumeClaimTemplates[0]?.metadata.name).toBe('data');

    // Kubernetes refuses an upgrade that changes a StatefulSet outside these fields.
    const fixedPart = (docs: Record<string, unknown>[]) => {
      const { spec } = z
        .object({ spec: z.record(z.string(), z.unknown()) })
        .parse(docs.find((d) => d.kind === 'StatefulSet'));
      return Object.fromEntries(
        Object.entries(spec).filter(([key]) => !['replicas', 'template'].includes(key))
      );
    };
    const nextDir = mkdtempSync(join(tmpdir(), 'panoptes-chart-'));
    try {
      cpSync(chartDir, nextDir, { recursive: true });
      const next = { ...chartMeta, version: '99.0.0', appVersion: '99.0.0' };
      writeFileSync(
        join(nextDir, 'Chart.yaml'),
        stringify({ ...(parse(readChart('Chart.yaml')) as object), ...next })
      );
      const nextDocs = renderHelm(
        ['--set', 'postgresql.enabled=true', '--set', 'commonLabels.team=security'],
        nextDir
      );
      expect(JSON.stringify(nextDocs)).toContain('panoptes-99.0.0');
      expect(fixedPart(nextDocs)).toEqual(fixedPart(pgInstallDocs));
    } finally {
      rmSync(nextDir, { recursive: true, force: true });
    }
    // Charts before 2.0.0 did put their version there. Only a cluster can show the live labels.
    expect(readChart('templates/_helpers.tpl')).toContain('lookup "apps/v1" "StatefulSet"');
    expect(pgSts.spec.template.spec.automountServiceAccountToken).toBe(false);
    expect(pgSts.spec.template.spec.securityContext.runAsNonRoot).toBe(true);
    expect(pgSts.spec.template.spec.securityContext.runAsUser).toBe(999);
    const pgContainer = pgSts.spec.template.spec.containers[0]!;
    expect(pgContainer.image).toMatch(/^postgres:17@sha256:[0-9a-f]{64}$/);
    expect(pgContainer.securityContext.readOnlyRootFilesystem).toBe(true);
    expect(pgContainer.securityContext.allowPrivilegeEscalation).toBe(false);
    expect(pgContainer.securityContext.capabilities.drop).toContain('ALL');
    expect(pgContainer.env.find((e) => e.name === 'PGDATA')?.value).toBe(
      '/var/lib/postgresql/data/pgdata'
    );
    const pgPwEnv = pgContainer.env.find((e) => e.name === 'POSTGRES_PASSWORD');
    expect(pgPwEnv?.value).toBeUndefined();
    expect(pgPwEnv?.valueFrom?.secretKeyRef).toEqual({
      name: 'panoptes-postgresql',
      key: 'POSTGRES_PASSWORD',
    });

    const pgService = pgInstallDocs.find(
      (d) =>
        d.kind === 'Service' && (d.metadata as { name?: string }).name === 'panoptes-postgresql'
    );
    expect(pgService).toBeDefined();
    const pgNetpol = pgInstallDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        (d.metadata as { name?: string }).name === 'panoptes-postgresql-ingress'
    );
    expect(pgNetpol).toBeDefined();

    // On install with built-in PG, job-migrate must NOT be a pre-install hook and must wait for PG.
    const pgInstallMigrate = pgInstallDocs.find((d) => d.kind === 'Job') as {
      metadata: { annotations?: Record<string, string> };
      spec: {
        template: {
          spec: {
            serviceAccountName: string;
            containers: Array<{ env: Array<{ name: string; value?: string }> }>;
          };
        };
      };
    };
    expect(pgInstallMigrate.metadata.annotations?.['helm.sh/hook']).toBeUndefined();
    expect(pgInstallMigrate.spec.template.spec.serviceAccountName).toBe('panoptes');
    const pgMigEnv = pgInstallMigrate.spec.template.spec.containers[0]!.env;
    expect(pgMigEnv.find((e) => e.name === 'PANOPTES_MIGRATE_WAIT_SECONDS')?.value).toBe('90');
    const pwIdx = pgMigEnv.findIndex((e) => e.name === 'POSTGRES_PASSWORD');
    const urlIdx = pgMigEnv.findIndex((e) => e.name === 'DATABASE_URL');
    expect(pwIdx).toBeGreaterThanOrEqual(0);
    expect(urlIdx).toBeGreaterThan(pwIdx);
    expect(pgMigEnv[urlIdx]?.value).toBe(
      'postgresql://postgres:$(POSTGRES_PASSWORD)@panoptes-postgresql:5432/panoptes'
    );

    // On upgrade with built-in PG, job-migrate runs as a pre-upgrade hook.
    const pgUpgradeDocs = renderHelm(['--is-upgrade', '--set', 'postgresql.enabled=true']);
    const pgUpgradeMigrate = pgUpgradeDocs.find((d) => d.kind === 'Job') as {
      metadata: { annotations?: Record<string, string> };
    };
    expect(pgUpgradeMigrate.metadata.annotations?.['helm.sh/hook']).toBe('pre-upgrade');

    // 4. LoadBalancer service automatically opens api.port ingress (omitting "from") while keeping MCP restricted.
    const lbDocs = renderHelm([
      '--set',
      'service.type=LoadBalancer',
      '--set',
      'service.mcp.enabled=true',
    ]);
    const lbIngressPolicy = lbDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-api-ingress')
    ) as { spec: { ingress: Array<{ from?: unknown }> } };
    expect(lbIngressPolicy.spec.ingress[0]?.from).toBeUndefined();
    expect(lbIngressPolicy.spec.ingress[1]?.from).toEqual([{ podSelector: {} }]);

    // 5. Fail-fast validation guards catch misconfigurations at helm template / install time.
    const multiAccess = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'config.access.enabled=true',
        '--set',
        'config.oidc.enabled=true',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(multiAccess.status).not.toBe(0);
    expect(multiAccess.stderr).toContain('Enable at most one access mode');

    const mcpNoAccess = spawnSync(
      'helm',
      ['template', 'panoptes', chartDir, '--set', 'api.mcpPort.enabled=true'],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(mcpNoAccess.status).not.toBe(0);
    expect(mcpNoAccess.stderr).toContain('api.mcpPort.enabled requires an active access mode');

    // 6. values.schema.json rejects ::ffff:0:0/96, invalid CIDRs, bad ports, bad replicas, and bad presets.
    const schemaInvalidCases: Array<{ label: string; args: string[] }> = [
      {
        label: 'externalHttpsEgressCidrs ::ffff:0:0/96',
        args: ['--set', 'networkPolicy.externalHttpsEgressCidrs={::ffff:0:0/96}'],
      },
      {
        label: 'databaseCidrs ::ffff:0:0/96',
        args: ['--set', 'networkPolicy.databaseCidrs={::ffff:0:0/96}'],
      },
      {
        label: 'databaseCidrs uppercase ::FFFF:0:0/96',
        args: ['--set', 'networkPolicy.databaseCidrs={::FFFF:0:0/96}'],
      },
      {
        label: 'malformed externalHttpsEgressCidrs',
        args: ['--set', 'networkPolicy.externalHttpsEgressCidrs={203.0.113.20/33}'],
      },
      {
        label: 'non-CIDR databaseCidrs',
        args: ['--set', 'networkPolicy.databaseCidrs={not-a-cidr}'],
      },
      { label: 'api.port > 65535', args: ['--set', 'api.port=70000'] },
      { label: 'api.port = 0', args: ['--set', 'api.port=0'] },
      { label: 'database.port > 65535', args: ['--set', 'database.port=65536'] },
      { label: 'service.port = 0', args: ['--set', 'service.port=0'] },
      { label: 'api.replicaCount = 0', args: ['--set', 'api.replicaCount=0'] },
      { label: 'worker.replicaCount < 0', args: ['--set', 'worker.replicaCount=-1'] },
      {
        label: 'invalid trustedProxy preset',
        args: ['--set', 'config.trustedProxy.preset=unknown-proxy'],
      },
      {
        label: 'invalid oidc trustMode',
        args: ['--set', 'config.oidc.trustMode=wildcard'],
      },
    ];
    for (const tc of schemaInvalidCases) {
      const res = spawnSync('helm', ['template', 'panoptes', chartDir, ...tc.args], {
        encoding: 'utf8',
        timeout: 20_000,
      });
      expect(res.status, tc.label).not.toBe(0);
    }

    // Fail-fast Helm OIDC trustMode validation and rendering across all 4 trust modes.
    const oidcAllowlistMissing = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'config.oidc.enabled=true',
        '--set',
        'config.oidc.issuer=https://id.example.com/realms/secops',
        '--set',
        'config.oidc.clientId=panoptes-web',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(oidcAllowlistMissing.status).not.toBe(0);
    expect(oidcAllowlistMissing.stderr).toContain('trustMode=allowlist requires');

    const oidcIdpGroupsMissing = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'config.oidc.enabled=true',
        '--set',
        'config.oidc.issuer=https://id.example.com/realms/secops',
        '--set',
        'config.oidc.clientId=panoptes-web',
        '--set',
        'config.oidc.trustMode=idp_groups',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(oidcIdpGroupsMissing.status).not.toBe(0);
    expect(oidcIdpGroupsMissing.stderr).toContain('trustMode=idp_groups requires');

    const findApiEnv = (rendered: Array<Record<string, unknown>>) => {
      const dep = rendered.find(
        (doc) =>
          doc.kind === 'Deployment' &&
          String((doc.metadata as { name?: string })?.name).endsWith('-api')
      ) as {
        spec: {
          template: {
            spec: { containers: Array<{ env: Array<{ name: string; value?: string }> }> };
          };
        };
      };
      return dep.spec.template.spec.containers[0]!.env;
    };

    const existingAccountsEnv = findApiEnv(
      renderHelm([
        '--set',
        'config.oidc.enabled=true',
        '--set',
        'config.oidc.issuer=https://id.example.com/realms/secops',
        '--set',
        'config.oidc.clientId=panoptes-web',
        '--set',
        'config.oidc.trustMode=existing_accounts',
      ])
    );
    expect(existingAccountsEnv.find((e) => e.name === 'PANOPTES_OIDC_TRUST_MODE')?.value).toBe(
      'existing_accounts'
    );
    expect(
      existingAccountsEnv.find((e) => e.name === 'PANOPTES_OIDC_ALLOWED_DOMAINS')
    ).toBeUndefined();

    const idpGroupsEnv = findApiEnv(
      renderHelm([
        '--set',
        'config.oidc.enabled=true',
        '--set',
        'config.oidc.issuer=https://id.example.com/realms/secops',
        '--set',
        'config.oidc.clientId=panoptes-web',
        '--set',
        'config.oidc.trustMode=idp_groups',
        '--set',
        'config.oidc.allowedGroups=panoptes-users',
        '--set',
        'config.oidc.adminGroups=panoptes-admins',
      ])
    );
    expect(idpGroupsEnv.find((e) => e.name === 'PANOPTES_OIDC_TRUST_MODE')?.value).toBe(
      'idp_groups'
    );
    expect(idpGroupsEnv.find((e) => e.name === 'PANOPTES_OIDC_ALLOWED_GROUPS')?.value).toBe(
      'panoptes-users'
    );
    expect(idpGroupsEnv.find((e) => e.name === 'PANOPTES_OIDC_ADMIN_GROUPS')?.value).toBe(
      'panoptes-admins'
    );

    const issuerEnv = findApiEnv(
      renderHelm([
        '--set',
        'config.oidc.enabled=true',
        '--set',
        'config.oidc.issuer=https://id.example.com/realms/secops',
        '--set',
        'config.oidc.clientId=panoptes-web',
        '--set',
        'config.oidc.trustMode=issuer',
      ])
    );
    expect(issuerEnv.find((e) => e.name === 'PANOPTES_OIDC_TRUST_MODE')?.value).toBe('issuer');
    expect(issuerEnv.find((e) => e.name === 'PANOPTES_OIDC_ALLOWED_DOMAINS')).toBeUndefined();

    // Valid IPv4 + IPv6 CIDRs and every documented trustedProxy preset pass values.schema.json cleanly.
    const validDualStackDocs = renderHelm([
      '--set',
      'networkPolicy.allowExternalHttpsEgress.api=true',
      '--set',
      'networkPolicy.externalHttpsEgressCidrs={203.0.113.20/32,2001:db8::/32}',
      '--set',
      'networkPolicy.databaseCidrs={198.51.100.10/32,2001:db8:1::/48}',
    ]);
    expect(validDualStackDocs.length).toBeGreaterThan(0);

    for (const preset of [
      'pangolin',
      'cloudflare',
      'authelia',
      'authentik',
      'oauth2-proxy',
      'tailscale',
      'custom',
      'generic',
      'none',
    ]) {
      const presetDocs = renderHelm([
        '--set',
        'config.trustedProxy.enabled=true',
        '--set',
        `config.trustedProxy.preset=${preset}`,
      ]);
      expect(presetDocs.length, `preset=${preset}`).toBeGreaterThan(0);
    }

    // 7. Opt-in autoscaling/v2 HPA omits spec.replicas on Deployment and enforces min <= max.
    expect(docs.find((d) => d.kind === 'HorizontalPodAutoscaler')).toBeUndefined();
    const hpaDocs = renderHelm([
      '--set',
      'api.autoscaling.enabled=true',
      '--set',
      'api.autoscaling.minReplicas=2',
      '--set',
      'api.autoscaling.maxReplicas=8',
      '--set',
      'api.autoscaling.targetCPUUtilizationPercentage=70',
      '--set',
      'api.autoscaling.targetMemoryUtilizationPercentage=85',
    ]);
    const hpa = hpaDocs.find((d) => d.kind === 'HorizontalPodAutoscaler') as {
      apiVersion: string;
      metadata: { name: string };
      spec: {
        scaleTargetRef: { apiVersion: string; kind: string; name: string };
        minReplicas: number;
        maxReplicas: number;
        metrics: Array<{ resource: { name: string; target: { averageUtilization: number } } }>;
      };
    };
    expect(hpa).toBeDefined();
    expect(hpa.apiVersion).toBe('autoscaling/v2');
    expect(hpa.metadata.name).toBe('panoptes-api');
    expect(hpa.spec.scaleTargetRef).toEqual({
      apiVersion: 'apps/v1',
      kind: 'Deployment',
      name: 'panoptes-api',
    });
    expect(hpa.spec.minReplicas).toBe(2);
    expect(hpa.spec.maxReplicas).toBe(8);
    expect(hpa.spec.metrics).toHaveLength(2);
    const hpaApiDeploy = hpaDocs.find(
      (d) =>
        d.kind === 'Deployment' && String((d.metadata as { name?: string })?.name).endsWith('-api')
    ) as { spec: { replicas?: number } };
    expect(hpaApiDeploy.spec.replicas).toBeUndefined();

    const invalidHpa = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'api.autoscaling.enabled=true',
        '--set',
        'api.autoscaling.minReplicas=5',
        '--set',
        'api.autoscaling.maxReplicas=2',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(invalidHpa.status).not.toBe(0);
    expect(invalidHpa.stderr).toContain('maxReplicas must be greater than or equal');

    // 8. Opt-in Prometheus Operator ServiceMonitor + Prometheus namespace ingress selector.
    expect(docs.find((d) => d.kind === 'ServiceMonitor')).toBeUndefined();
    const smDocs = renderHelm([
      '--namespace',
      'secops',
      '--set',
      'metrics.serviceMonitor.enabled=true',
      '--set',
      'metrics.serviceMonitor.additionalLabels.release=kube-prometheus-stack',
      '--set',
      'metrics.serviceMonitor.prometheusNamespaceSelector.kubernetes\\.io/metadata\\.name=monitoring',
    ]);
    const sm = smDocs.find((d) => d.kind === 'ServiceMonitor') as {
      apiVersion: string;
      metadata: { name: string; labels: Record<string, string> };
      spec: {
        namespaceSelector: { matchNames: string[] };
        endpoints: Array<{ port: string; path: string; interval: string }>;
      };
    };
    expect(sm).toBeDefined();
    expect(sm.apiVersion).toBe('monitoring.coreos.com/v1');
    expect(sm.metadata.labels.release).toBe('kube-prometheus-stack');
    expect(sm.spec.namespaceSelector.matchNames).toEqual(['secops']);
    expect(sm.spec.endpoints[0]).toMatchObject({
      port: 'http',
      path: '/metrics',
      interval: '30s',
    });
    const smApiIngress = smDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-api-ingress')
    ) as { spec: { ingress: Array<{ from?: Array<Record<string, unknown>> }> } };
    expect(smApiIngress.spec.ingress[0]?.from).toEqual(
      expect.arrayContaining([
        { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'monitoring' } } },
      ])
    );

    // 9. Opt-in Gateway API HTTPRoute (default rule, custom rules, and missing parentRefs guard).
    expect(docs.find((d) => d.kind === 'HTTPRoute')).toBeUndefined();
    const invalidRoute = spawnSync(
      'helm',
      ['template', 'panoptes', chartDir, '--set', 'httpRoute.enabled=true'],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(invalidRoute.status).not.toBe(0);
    expect(invalidRoute.stderr).toContain('httpRoute.parentRefs');

    const routeDocs = renderHelm([
      '--set',
      'httpRoute.enabled=true',
      '--set',
      'httpRoute.parentRefs[0].name=eg-gateway',
      '--set',
      'httpRoute.parentRefs[0].namespace=envoy-gateway-system',
      '--set',
      'httpRoute.parentRefs[0].sectionName=https',
      '--set',
      'httpRoute.hostnames={panoptes.example.com}',
    ]);
    const httpRoute = routeDocs.find((d) => d.kind === 'HTTPRoute') as {
      apiVersion: string;
      spec: {
        parentRefs: Array<{ name: string; namespace?: string; sectionName?: string }>;
        hostnames: string[];
        rules: Array<{
          matches: Array<{ path: { type: string; value: string } }>;
          backendRefs: Array<{ name: string; port: number }>;
        }>;
      };
    };
    expect(httpRoute).toBeDefined();
    expect(httpRoute.apiVersion).toBe('gateway.networking.k8s.io/v1');
    expect(httpRoute.spec.parentRefs).toEqual([
      { name: 'eg-gateway', namespace: 'envoy-gateway-system', sectionName: 'https' },
    ]);
    expect(httpRoute.spec.hostnames).toEqual(['panoptes.example.com']);
    expect(httpRoute.spec.rules[0]?.backendRefs).toEqual([{ name: 'panoptes', port: 80 }]);

    // 10. CloudNativePG (CNPG): existing cluster NetworkPolicy selector + managed Cluster manifest.
    const existingCnpgDocs = renderHelm([
      '--namespace',
      'panoptes',
      '--set',
      'database.cnpg.existingClusterName=panoptes-pg',
      '--set',
      'database.cnpg.namespace=database',
    ]);
    expect(existingCnpgDocs.find((d) => d.kind === 'Cluster')).toBeUndefined();
    const existingCnpgNetpol = existingCnpgDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-db-egress')
    ) as {
      spec: {
        egress: Array<{
          ports: Array<{ protocol: string; port: number }>;
          to?: Array<{
            podSelector?: { matchLabels: Record<string, string> };
            namespaceSelector?: { matchLabels: Record<string, string> };
          }>;
        }>;
      };
    };
    const dbEgressRule = existingCnpgNetpol.spec.egress.find((e) =>
      e.ports.some((p) => p.port === 5432)
    );
    expect(dbEgressRule?.to).toEqual([
      {
        podSelector: { matchLabels: { 'cnpg.io/cluster': 'panoptes-pg' } },
        namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'database' } },
      },
    ]);

    const managedCnpgDocs = renderHelm([
      '--namespace',
      'secops',
      '--set',
      'database.cnpg.create=true',
      '--set',
      'database.cnpg.instances=3',
      '--set',
      'database.cnpg.storage.storageClass=fast-ssd',
    ]);
    const cnpgCluster = managedCnpgDocs.find((d) => d.kind === 'Cluster') as {
      apiVersion: string;
      metadata: { name: string };
      spec: {
        instances: number;
        enableSuperuserAccess: boolean;
        bootstrap: { initdb: { database: string; owner: string } };
        storage: { size: string; storageClass?: string };
      };
    };
    expect(cnpgCluster).toBeDefined();
    expect(cnpgCluster.apiVersion).toBe('postgresql.cnpg.io/v1');
    expect(cnpgCluster.metadata.name).toBe('panoptes-pg');
    expect(cnpgCluster.spec.instances).toBe(3);
    expect(cnpgCluster.spec.enableSuperuserAccess).toBe(true);
    expect(cnpgCluster.spec.bootstrap.initdb).toEqual({
      database: 'panoptes',
      owner: 'panoptes',
    });
    expect(cnpgCluster.spec.storage).toEqual({ size: '20Gi', storageClass: 'fast-ssd' });
    const managedCnpgNetpol = managedCnpgDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-db-egress')
    ) as typeof existingCnpgNetpol;
    expect(
      managedCnpgNetpol.spec.egress.find((e) => e.ports.some((p) => p.port === 5432))?.to
    ).toEqual([
      {
        podSelector: { matchLabels: { 'cnpg.io/cluster': 'panoptes-pg' } },
        namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'secops' } },
      },
    ]);

    const conflictingCnpg = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'database.cnpg.create=true',
        '--set',
        'database.cnpg.existingClusterName=other-pg',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(conflictingCnpg.status).not.toBe(0);
    expect(conflictingCnpg.stderr).toContain('not both');

    // 11. Hardened helm test hook pod + scoped -test-egress NetworkPolicy.
    const testPod = docs.find((d) => d.kind === 'Pod') as {
      metadata: { name: string; annotations?: Record<string, string> };
      spec: {
        restartPolicy: string;
        automountServiceAccountToken: boolean;
        hostNetwork: boolean;
        hostPID: boolean;
        hostIPC: boolean;
        securityContext: {
          runAsNonRoot: boolean;
          runAsUser: number;
          seccompProfile: { type: string };
        };
        containers: Array<{
          image: string;
          env: Array<{ name: string; value?: string }>;
          securityContext: {
            runAsNonRoot: boolean;
            readOnlyRootFilesystem: boolean;
            allowPrivilegeEscalation: boolean;
            privileged: boolean;
            capabilities: { drop: string[] };
          };
        }>;
      };
    };
    expect(testPod).toBeDefined();
    expect(testPod.metadata.name).toBe('panoptes-test-connection');
    expect(testPod.metadata.annotations?.['helm.sh/hook']).toBe('test');
    expect(testPod.spec.restartPolicy).toBe('Never');
    expect(testPod.spec.automountServiceAccountToken).toBe(false);
    expect(testPod.spec.hostNetwork).toBe(false);
    expect(testPod.spec.hostPID).toBe(false);
    expect(testPod.spec.hostIPC).toBe(false);
    expect(testPod.spec.securityContext.runAsNonRoot).toBe(true);
    expect(testPod.spec.securityContext.runAsUser).toBe(1000);
    expect(testPod.spec.securityContext.seccompProfile.type).toBe('RuntimeDefault');
    const testContainer = testPod.spec.containers[0]!;
    expect(testContainer.image).toBe(expectedDeskImage);
    expect(testContainer.securityContext.runAsNonRoot).toBe(true);
    expect(testContainer.securityContext.readOnlyRootFilesystem).toBe(true);
    expect(testContainer.securityContext.allowPrivilegeEscalation).toBe(false);
    expect(testContainer.securityContext.privileged).toBe(false);
    expect(testContainer.securityContext.capabilities.drop).toContain('ALL');
    expect(testContainer.env.find((e) => e.name === 'PANOPTES_TEST_URL')?.value).toBe(
      'http://panoptes:80/healthz'
    );
    expect(testContainer.env.find((e) => e.name === 'PANOPTES_TEST_HOST_HEADER')?.value).toBe(
      '127.0.0.1:58080'
    );
    const testEgressNetpol = docs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-test-egress')
    );
    expect(testEgressNetpol).toBeDefined();

    // 12. Production GitOps examples (CNPG + Authentik + Traefik, ArgoCD, Flux) render cleanly against values.schema.json.
    const cnpgValuesFile = join(examplesK8sDir, 'cnpg-authentik-traefik-values.yaml');
    const cnpgExampleLint = execFileSync('helm', ['lint', chartDir, '-f', cnpgValuesFile], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(cnpgExampleLint).toContain('0 chart(s) failed');
    const cnpgExampleDocs = renderHelm(['-f', cnpgValuesFile]);
    const cnpgExampleIngress = cnpgExampleDocs.find((d) => d.kind === 'Ingress') as {
      spec: { ingressClassName?: string; tls?: unknown };
    };
    expect(cnpgExampleIngress.spec.ingressClassName).toBe('traefik');
    expect(cnpgExampleIngress.spec.tls).toBeUndefined();
    expect(cnpgExampleDocs.find((d) => d.kind === 'HorizontalPodAutoscaler')).toBeDefined();

    const argoDoc = z
      .object({
        apiVersion: z.literal('argoproj.io/v1alpha1'),
        kind: z.literal('Application'),
        spec: z.object({
          source: z.object({
            repoURL: z.literal('oci://ghcr.io/eventools-io/charts/panoptes'),
            helm: z.object({ valuesObject: z.record(z.string(), z.unknown()) }),
          }),
        }),
      })
      .parse(parse(readRepo('examples/kubernetes/argocd-application.yaml')));

    const fluxDocs = parseAllDocuments(readRepo('examples/kubernetes/flux-helmrelease.yaml')).map(
      (doc) => {
        expect(doc.errors).toEqual([]);
        return doc.toJS() as Record<string, unknown>;
      }
    );
    expect(fluxDocs).toHaveLength(2);
    z.object({
      apiVersion: z.literal('source.toolkit.fluxcd.io/v1'),
      kind: z.literal('OCIRepository'),
      spec: z.object({ url: z.literal('oci://ghcr.io/eventools-io/charts/panoptes') }),
    }).parse(fluxDocs[0]);
    const fluxRelease = z
      .object({
        apiVersion: z.literal('helm.toolkit.fluxcd.io/v2'),
        kind: z.literal('HelmRelease'),
        spec: z.object({
          test: z.object({ enable: z.literal(true) }),
          chartRef: z.object({
            kind: z.literal('OCIRepository'),
            name: z.literal('panoptes-chart'),
          }),
          values: z.record(z.string(), z.unknown()),
        }),
      })
      .parse(fluxDocs[1]);

    const scratch = mkdtempSync(join(tmpdir(), 'panoptes-gitops-values-'));
    try {
      const argoValsPath = join(scratch, 'argocd-values.yaml');
      const fluxValsPath = join(scratch, 'flux-values.yaml');
      writeFileSync(argoValsPath, stringify(argoDoc.spec.source.helm.valuesObject), 'utf8');
      writeFileSync(fluxValsPath, stringify(fluxRelease.spec.values), 'utf8');
      const argoRendered = renderHelm(['-f', argoValsPath]);
      const argoTestPod = argoRendered.find((d) => d.kind === 'Pod') as {
        metadata: { annotations?: Record<string, string> };
      };
      expect(argoTestPod.metadata.annotations?.['argocd.argoproj.io/hook']).toBe('PostSync');
      const argoMigrateJob = argoRendered.find((d) => d.kind === 'Job') as {
        metadata: { annotations?: Record<string, string> };
      };
      expect(argoMigrateJob.metadata.annotations?.['argocd.argoproj.io/hook']).toBe('PreSync');
      expect(renderHelm(['-f', fluxValsPath]).length).toBeGreaterThan(0);
    } finally {
      rmSync(scratch, { recursive: true, force: true });
    }

    // 13. Strictly opt-in public proxied MCP (config.publicMcp.enabled + ingress.mcp + HTTPRoute /mcp).
    const defaultDocs = renderHelm([]);
    const defaultApiDeploy = defaultDocs.find(
      (d) =>
        d.kind === 'Deployment' && String((d.metadata as { name?: string })?.name).endsWith('-api')
    ) as {
      spec: {
        template: { spec: { containers: Array<{ env: Array<{ name: string; value?: string }> }> } };
      };
    };
    expect(
      defaultApiDeploy.spec.template.spec.containers[0]?.env.find(
        (e) => e.name === 'PANOPTES_PUBLIC_MCP_ENABLED'
      )
    ).toBeUndefined();
    expect(defaultDocs.filter((d) => d.kind === 'Ingress')).toHaveLength(0);

    // Fail-fast guard rejects ingress.mcp.enabled under a gateway without config.publicMcp.enabled.
    const mcpIngressWithoutOptIn = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'config.trustedProxy.enabled=true',
        '--set',
        'config.trustedProxy.preset=pangolin',
        '--set',
        'ingress.mcp.enabled=true',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(mcpIngressWithoutOptIn.status).not.toBe(0);
    expect(mcpIngressWithoutOptIn.stderr).toContain('config.publicMcp.enabled=true');

    // Pangolin + Traefik priority 1000 opt-in public MCP renders cleanly with ZERO extra Deployment.
    const publicMcpArgs = [
      '--set',
      'database.existingSecret=panoptes-db-secret',
      '--set',
      'config.publicUrl=https://panoptes.example.com',
      '--set',
      'config.trustedProxy.enabled=true',
      '--set',
      'config.trustedProxy.preset=pangolin',
      '--set',
      'config.trustedProxy.ips=10.42.0.0/16',
      '--set',
      'config.trustedProxy.domains=example.com',
      '--set',
      'config.publicMcp.enabled=true',
      '--set',
      'ingress.enabled=true',
      '--set',
      'ingress.className=traefik',
      '--set',
      'ingress.annotations.traefik\\.ingress\\.kubernetes\\.io/router\\.middlewares=panoptes-forwardauth@kubernetescrd',
      '--set',
      'ingress.mcp.enabled=true',
      '--set-string',
      'ingress.mcp.annotations.traefik\\.ingress\\.kubernetes\\.io/router\\.priority=1000',
    ];
    const publicMcpLint = execFileSync('helm', ['lint', chartDir, ...publicMcpArgs], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(publicMcpLint).toContain('0 chart(s) failed');

    const publicMcpDocs = renderHelm(publicMcpArgs);
    const publicMcpDeployments = publicMcpDocs.filter((d) => d.kind === 'Deployment') as Array<{
      metadata: { name: string };
      spec: {
        template: {
          spec: { containers: Array<{ env: Array<{ name: string; value?: string }> }> };
        };
      };
    }>;
    // Exactly api, worker, scanner -- ZERO secondary API Deployment!
    expect(publicMcpDeployments.map((d) => d.metadata.name).sort()).toEqual([
      'panoptes-api',
      'panoptes-scanner',
      'panoptes-worker',
    ]);
    const publicMcpApi = publicMcpDeployments.find((d) => d.metadata.name === 'panoptes-api')!;
    const publicMcpApiEnv = publicMcpApi.spec.template.spec.containers[0]!.env;
    expect(publicMcpApiEnv.find((e) => e.name === 'PANOPTES_PUBLIC_MCP_ENABLED')?.value).toBe(
      'true'
    );
    expect(publicMcpApiEnv.find((e) => e.name === 'PANOPTES_TRUSTED_PROXY_PRESET')?.value).toBe(
      'pangolin'
    );

    const publicMcpIngresses = publicMcpDocs.filter((d) => d.kind === 'Ingress') as Array<{
      metadata: { name: string; annotations?: Record<string, string> };
      spec: {
        ingressClassName?: string;
        tls?: Array<{ secretName: string; hosts?: string[] }>;
        rules: Array<{
          host: string;
          http: {
            paths: Array<{
              path: string;
              pathType: string;
              backend: { service: { name: string; port: { number: number } } };
            }>;
          };
        }>;
      };
    }>;
    expect(publicMcpIngresses.map((i) => i.metadata.name).sort()).toEqual([
      'panoptes',
      'panoptes-mcp',
    ]);
    const mcpIngress = publicMcpIngresses.find((i) => i.metadata.name === 'panoptes-mcp')!;
    expect(mcpIngress.spec.ingressClassName).toBe('traefik');
    expect(mcpIngress.metadata.annotations?.['traefik.ingress.kubernetes.io/router.priority']).toBe(
      '1000'
    );
    // Dedicated -mcp Ingress must NOT inherit browser forward-auth middleware annotations.
    expect(
      mcpIngress.metadata.annotations?.['traefik.ingress.kubernetes.io/router.middlewares']
    ).toBeUndefined();
    expect(mcpIngress.spec.rules).toEqual([
      {
        host: 'panoptes.example.com',
        http: {
          paths: [
            {
              path: '/mcp',
              pathType: 'Exact',
              backend: {
                service: { name: 'panoptes', port: { number: 80 } },
              },
            },
          ],
        },
      },
    ]);

    // Dedicated ingress.mcp overrides (custom className, hosts, and tls) render cleanly without main ingress.
    const customMcpIngressDocs = renderHelm([
      '--set',
      'config.publicMcp.enabled=true',
      '--set',
      'ingress.enabled=false',
      '--set',
      'ingress.mcp.enabled=true',
      '--set',
      'ingress.mcp.className=nginx',
      '--set',
      'ingress.mcp.hosts={mcp.example.com}',
      '--set',
      'ingress.mcp.tls[0].secretName=panoptes-mcp-tls',
      '--set',
      'ingress.mcp.tls[0].hosts={mcp.example.com}',
    ]);
    const customMcpIngresses = customMcpIngressDocs.filter((d) => d.kind === 'Ingress') as Array<{
      metadata: { name: string };
      spec: {
        ingressClassName?: string;
        tls?: Array<{ secretName: string; hosts?: string[] }>;
        rules: Array<{
          host: string;
          http: { paths: Array<{ path: string; pathType: string }> };
        }>;
      };
    }>;
    expect(customMcpIngresses).toHaveLength(1);
    expect(customMcpIngresses[0]?.metadata.name).toBe('panoptes-mcp');
    expect(customMcpIngresses[0]?.spec.ingressClassName).toBe('nginx');
    expect(customMcpIngresses[0]?.spec.tls).toEqual([
      { secretName: 'panoptes-mcp-tls', hosts: ['mcp.example.com'] },
    ]);
    expect(customMcpIngresses[0]?.spec.rules[0]?.host).toBe('mcp.example.com');
    expect(customMcpIngresses[0]?.spec.rules[0]?.http.paths).toEqual([
      {
        path: '/mcp',
        pathType: 'Exact',
        backend: { service: { name: 'panoptes', port: { number: 80 } } },
      },
    ]);

    // Gateway API HTTPRoute adds exact /mcp rule ahead of PathPrefix "/" when config.publicMcp.enabled=true.
    const publicMcpRouteDocs = renderHelm([
      '--set',
      'config.publicMcp.enabled=true',
      '--set',
      'httpRoute.enabled=true',
      '--set',
      'httpRoute.parentRefs[0].name=eg-gateway',
      '--set',
      'httpRoute.hostnames={panoptes.example.com}',
    ]);
    const publicMcpRoute = publicMcpRouteDocs.find((d) => d.kind === 'HTTPRoute') as {
      spec: {
        rules: Array<{
          matches: Array<{ path: { type: string; value: string } }>;
          backendRefs: Array<{ name: string; port: number }>;
        }>;
      };
    };
    expect(publicMcpRoute.spec.rules).toEqual([
      {
        matches: [{ path: { type: 'Exact', value: '/mcp' } }],
        backendRefs: [{ name: 'panoptes', port: 80 }],
      },
      {
        matches: [{ path: { type: 'PathPrefix', value: '/' } }],
        backendRefs: [{ name: 'panoptes', port: 80 }],
      },
    ]);

    // 14. Strictly opt-in eBPF Kernel EDR DaemonSet (edr.enabled: false by default).
    expect(defaultDocs.find((d) => d.kind === 'DaemonSet')).toBeUndefined();
    expect(
      defaultDocs.find(
        (d) =>
          d.kind === 'NetworkPolicy' &&
          String((d.metadata as { name?: string })?.name).endsWith('-edr-egress')
      )
    ).toBeUndefined();

    // Fail-fast guard requires edr.tokenExistingSecret when edr.enabled=true.
    const edrMissingSecret = spawnSync(
      'helm',
      ['template', 'panoptes', chartDir, '--set', 'edr.enabled=true'],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(edrMissingSecret.status).not.toBe(0);
    expect(edrMissingSecret.stderr).toContain('edr.tokenExistingSecret');

    // Schema rejects unsupported edr.mode values.
    const edrBadMode = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'edr.enabled=true',
        '--set',
        'edr.tokenExistingSecret=panoptes-edr-token',
        '--set',
        'edr.mode=invalid-mode',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(edrBadMode.status).not.toBe(0);

    // Encrypted transport guard: default plaintext http:// endpoint MUST fail unless
    // edr.endpoint uses https:// OR edr.allowInsecureHttp=true is explicitly set.
    const edrPlaintextDefault = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'edr.enabled=true',
        '--set',
        'edr.tokenExistingSecret=panoptes-edr-token',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(edrPlaintextDefault.status).not.toBe(0);
    expect(edrPlaintextDefault.stderr).toContain('edr.allowInsecureHttp');

    const edrPlaintextExplicit = spawnSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--set',
        'edr.enabled=true',
        '--set',
        'edr.tokenExistingSecret=panoptes-edr-token',
        '--set',
        'edr.endpoint=http://panoptes.internal:80',
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );
    expect(edrPlaintextExplicit.status).not.toBe(0);
    expect(edrPlaintextExplicit.stderr).toContain('edr.allowInsecureHttp');

    // Native eBPF DaemonSet with explicit https:// endpoint renders with minimal CAP_BPF + CAP_PERFMON,
    // drop ALL, readOnlyRootFilesystem, privileged: false, mode 0440 secret, read-only BTF/tracing mounts,
    // aligned maxBatchEvents=200, and PANOPTES_EDR_ALLOW_INSECURE_HTTP=false.
    const edrEbpfArgs = [
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.endpoint=https://panoptes.example.com',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ];
    const edrEbpfLint = execFileSync('helm', ['lint', chartDir, ...edrEbpfArgs], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(edrEbpfLint).toContain('0 chart(s) failed');
    const edrEbpfDocs = renderHelm(edrEbpfArgs);
    const edrDs = edrEbpfDocs.find((d) => d.kind === 'DaemonSet') as {
      metadata: { name: string };
      spec: {
        template: {
          metadata: {
            annotations?: Record<string, string>;
          };
          spec: {
            automountServiceAccountToken: boolean;
            hostNetwork: boolean;
            hostIPC: boolean;
            hostPID: boolean;
            securityContext: {
              seccompProfile: { type: string };
            };
            volumes: Array<{
              name: string;
              secret?: { secretName: string; defaultMode: number };
              hostPath?: { path: string };
            }>;
            containers: Array<{
              image: string;
              env: Array<{ name: string; value?: string }>;
              securityContext: {
                allowPrivilegeEscalation: boolean;
                readOnlyRootFilesystem: boolean;
                privileged: boolean;
                capabilities: { drop: string[]; add?: string[] };
                seccompProfile: { type: string };
              };
              volumeMounts: Array<{ name: string; mountPath: string; readOnly?: boolean }>;
            }>;
          };
        };
      };
    };
    expect(edrDs).toBeDefined();
    expect(edrDs.metadata.name).toBe('panoptes-edr');
    expect(edrDs.spec.template.metadata.annotations).toBeUndefined();
    expect(edrDs.spec.template.spec.automountServiceAccountToken).toBe(false);
    expect(edrDs.spec.template.spec.hostNetwork).toBe(false);
    expect(edrDs.spec.template.spec.hostIPC).toBe(false);
    expect(edrDs.spec.template.spec.hostPID).toBe(true);
    expect(edrDs.spec.template.spec.securityContext.seccompProfile.type).toBe('RuntimeDefault');
    const edrContainer = edrDs.spec.template.spec.containers[0]!;
    expect(edrContainer.image).toBe(
      `ghcr.io/eventools-io/panoptes/edr-sensor:v${chartMeta.appVersion}`
    );
    expect(edrContainer.securityContext.allowPrivilegeEscalation).toBe(false);
    expect(edrContainer.securityContext.readOnlyRootFilesystem).toBe(true);
    expect(edrContainer.securityContext.privileged).toBe(false);
    expect(edrContainer.securityContext.capabilities.drop).toEqual(['ALL']);
    expect(edrContainer.securityContext.capabilities.add).toEqual(['BPF', 'PERFMON']);
    expect(edrContainer.securityContext.seccompProfile.type).toBe('RuntimeDefault');
    const edrDsSerialized = stringify(edrDs);
    expect(edrDsSerialized).not.toContain('SYS_ADMIN');
    expect(edrDsSerialized).not.toMatch(/privileged:\s*true/);
    expect(edrDsSerialized).not.toContain('9402');
    expect(edrContainer.env.find((e) => e.name === 'PANOPTES_EDR_ENDPOINT')?.value).toBe(
      'https://panoptes.example.com'
    );
    expect(edrContainer.env.find((e) => e.name === 'PANOPTES_EDR_ALLOW_INSECURE_HTTP')?.value).toBe(
      'false'
    );
    expect(edrContainer.env.find((e) => e.name === 'PANOPTES_EDR_DEDUP_WINDOW_MS')?.value).toBe(
      '2000'
    );
    expect(edrContainer.env.find((e) => e.name === 'PANOPTES_EDR_MAX_BATCH_EVENTS')?.value).toBe(
      '200'
    );
    expect(edrDs.spec.template.spec.volumes.find((v) => v.name === 'edr-token')?.secret).toEqual({
      secretName: 'panoptes-edr-token',
      defaultMode: 288,
    });
    const hostPathVolNames = new Set(
      edrDs.spec.template.spec.volumes.filter((v) => v.hostPath !== undefined).map((v) => v.name)
    );
    expect(hostPathVolNames.size).toBeGreaterThan(0);
    for (const mount of edrContainer.volumeMounts) {
      if (hostPathVolNames.has(mount.name)) {
        expect(mount.readOnly, `hostPath mount ${mount.mountPath} must be readOnly`).toBe(true);
      }
    }
    expect(edrContainer.volumeMounts.find((m) => m.mountPath === '/sys/kernel/btf')?.readOnly).toBe(
      true
    );
    expect(
      edrContainer.volumeMounts.find((m) => m.mountPath === '/sys/kernel/tracing')?.readOnly
    ).toBe(true);

    // Explicit opt-in for in-cluster plaintext HTTP (e.g. mTLS service mesh) + custom dedupWindowMs,
    // aligned maxBatchEvents (1..500), and custom edr.podAnnotations.
    const edrMeshArgs = [
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.allowInsecureHttp=true',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
      '--set',
      'edr.dedupWindowMs=5000',
      '--set',
      'edr.maxBatchEvents=350',
      '--set',
      'edr.podAnnotations.example\\.com/owner=secops',
    ];
    expect(
      execFileSync('helm', ['lint', chartDir, ...edrMeshArgs], {
        encoding: 'utf8',
        timeout: 20_000,
      })
    ).toContain('0 chart(s) failed');
    const edrMeshDs = renderHelm(edrMeshArgs).find((d) => d.kind === 'DaemonSet') as typeof edrDs;
    expect(edrMeshDs.spec.template.metadata.annotations).toEqual({
      'example.com/owner': 'secops',
    });
    const edrMeshContainer = edrMeshDs.spec.template.spec.containers[0]!;
    expect(
      edrMeshContainer.env.find((e) => e.name === 'PANOPTES_EDR_ALLOW_INSECURE_HTTP')?.value
    ).toBe('true');
    expect(
      edrMeshContainer.env.find((e) => e.name === 'PANOPTES_EDR_ALLOW_PRIVATE_ENDPOINT')?.value
    ).toBe('true');
    expect(edrMeshContainer.env.find((e) => e.name === 'PANOPTES_EDR_DEDUP_WINDOW_MS')?.value).toBe(
      '5000'
    );
    expect(
      edrMeshContainer.env.find((e) => e.name === 'PANOPTES_EDR_MAX_BATCH_EVENTS')?.value
    ).toBe('350');

    // Separated MCP/API listener NetworkPolicy MUST allow same-namespace component=edr pods
    // alongside networkPolicy.mcpClientNamespaceSelector when edr.enabled=true.
    const edrMcpNetpolDocs = renderHelm([
      '--set',
      'config.oidc.enabled=true',
      '--set',
      'config.oidc.issuer=https://id.example.com',
      '--set',
      'config.oidc.clientId=panoptes-web',
      '--set',
      'config.oidc.allowedDomains=example.com',
      '--set',
      'config.oidc.clientSecretExistingSecret=panoptes-oidc',
      '--set',
      'api.mcpPort.enabled=true',
      '--set',
      'networkPolicy.mcpClientNamespaceSelector.kubernetes\\.io/metadata\\.name=agents',
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.allowInsecureHttp=true',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ]);
    const edrApiIngress = edrMcpNetpolDocs.find(
      (d) =>
        d.kind === 'NetworkPolicy' &&
        String((d.metadata as { name?: string })?.name).endsWith('-api-ingress')
    ) as { spec: { ingress: Array<{ from?: Array<Record<string, unknown>> }> } };
    expect(edrApiIngress.spec.ingress[1]?.from).toEqual([
      { namespaceSelector: { matchLabels: { 'kubernetes.io/metadata.name': 'agents' } } },
      {
        podSelector: {
          matchLabels: {
            'app.kubernetes.io/name': 'panoptes',
            'app.kubernetes.io/instance': 'panoptes',
            'app.kubernetes.io/component': 'edr',
          },
        },
      },
    ]);

    // Schema and template security guards reject unsafe EDR securityContext overrides,
    // invalid bounds, removed prometheusAnnotations, and unsafe inputPath values.
    const edrInvalidCases: Array<{ label: string; args: string[] }> = [
      {
        label: 'edr.securityContext.privileged=true',
        args: ['--set', 'edr.securityContext.privileged=true'],
      },
      {
        label: 'edr.securityContext.privileged=true with --skip-schema-validation',
        args: ['--skip-schema-validation', '--set', 'edr.securityContext.privileged=true'],
      },
      {
        label: 'edr.securityContext.allowPrivilegeEscalation=true',
        args: ['--set', 'edr.securityContext.allowPrivilegeEscalation=true'],
      },
      {
        label: 'edr.securityContext.readOnlyRootFilesystem=false',
        args: ['--set', 'edr.securityContext.readOnlyRootFilesystem=false'],
      },
      {
        label: 'edr.securityContext.seccompProfile.type=Unconfined',
        args: ['--set', 'edr.securityContext.seccompProfile.type=Unconfined'],
      },
      {
        label: 'edr.dedupWindowMs < 0',
        args: ['--set', 'edr.dedupWindowMs=-1'],
      },
      {
        label: 'edr.dedupWindowMs > 60000',
        args: ['--set', 'edr.dedupWindowMs=999999'],
      },
      {
        label: 'edr.maxBatchEvents = 0',
        args: ['--set', 'edr.maxBatchEvents=0'],
      },
      {
        label: 'edr.maxBatchEvents > 500',
        args: ['--set', 'edr.maxBatchEvents=501'],
      },
      {
        label: 'edr.prometheusAnnotations removed from schema',
        args: ['--set', 'edr.prometheusAnnotations=true'],
      },
      {
        label: 'edr.inputPath relative path rejected',
        args: ['--set', 'edr.inputPath=relative/tetragon.json'],
      },
      {
        label: 'edr.inputPath traversal segment rejected',
        args: ['--set', 'edr.inputPath=/var/run/../etc/shadow'],
      },
    ];
    for (const tc of edrInvalidCases) {
      const res = spawnSync(
        'helm',
        [
          'template',
          'panoptes',
          chartDir,
          '--set',
          'edr.enabled=true',
          '--set',
          'edr.endpoint=https://panoptes.example.com',
          '--set',
          'edr.tokenExistingSecret=panoptes-edr-token',
          ...tc.args,
        ],
        { encoding: 'utf8', timeout: 20_000 }
      );
      expect(res.status, tc.label).not.toBe(0);
    }
    expect(
      edrEbpfDocs.find(
        (d) =>
          d.kind === 'NetworkPolicy' &&
          String((d.metadata as { name?: string })?.name).endsWith('-edr-egress')
      )
    ).toBeDefined();

    // Verify EDR pods NEVER receive effective TCP 5432 DB egress (rejecting missing/empty ports
    // or port..endPort ranges covering 5432, while allowing default-deny `egress: []`), and that
    // non-DNS policies do not unexpectedly grant DNS port 53 access.
    const edrMatchingNetpols = edrEbpfDocs.filter((d) => {
      if (d.kind !== 'NetworkPolicy') return false;
      const selector = (
        d.spec as {
          podSelector?: {
            matchLabels?: Record<string, string>;
            matchExpressions?: Array<{ key: string; operator: string; values?: string[] }>;
          };
        }
      ).podSelector;
      const compLabel = selector?.matchLabels?.['app.kubernetes.io/component'];
      if (compLabel !== undefined && compLabel !== 'edr') return false;
      const compExpr = selector?.matchExpressions?.find(
        (expr) => expr.key === 'app.kubernetes.io/component'
      );
      if (compExpr && compExpr.operator === 'In' && !(compExpr.values ?? []).includes('edr')) {
        return false;
      }
      return true;
    });
    for (const np of edrMatchingNetpols) {
      const name = String((np.metadata as { name?: string })?.name);
      const egress = (np.spec as { egress?: NetpolEgressRule[] }).egress;
      expect(egressRulesPermitPort(egress, 'TCP', 5432), `${name} must not permit TCP 5432`).toBe(
        false
      );
      if (!name.endsWith('-dns-egress')) {
        expect(egressRulesPermitPort(egress, 'UDP', 53), `${name} must not permit UDP 53`).toBe(
          false
        );
        expect(egressRulesPermitPort(egress, 'TCP', 53), `${name} must not permit TCP 53`).toBe(
          false
        );
      }
    }

    // Tetragon adapter mode runs strictly non-root UID 1000 with zero added capabilities and zero hostPath mounts
    // when inputPath is unset or "-"; when inputPath is a file or unix:// socket, mounts it read-only.
    const edrTetragonDocs = renderHelm([
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.mode=tetragon',
      '--set',
      'edr.endpoint=https://panoptes.example.com',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ]);
    const edrTetragonDs = edrTetragonDocs.find((d) => d.kind === 'DaemonSet') as typeof edrDs;
    const tetragonContainer = edrTetragonDs.spec.template.spec.containers[0]!;
    expect(tetragonContainer.securityContext.allowPrivilegeEscalation).toBe(false);
    expect(
      (tetragonContainer.securityContext as unknown as { runAsNonRoot: boolean }).runAsNonRoot
    ).toBe(true);
    expect((tetragonContainer.securityContext as unknown as { runAsUser: number }).runAsUser).toBe(
      1000
    );
    expect(tetragonContainer.securityContext.capabilities.drop).toEqual(['ALL']);
    expect(tetragonContainer.securityContext.capabilities.add).toBeUndefined();
    expect(edrTetragonDs.spec.template.spec.volumes.some((v) => v.hostPath !== undefined)).toBe(
      false
    );

    const edrStdinDs = renderHelm([
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.mode=tetragon',
      '--set',
      'edr.inputPath=-',
      '--set',
      'edr.endpoint=https://panoptes.example.com',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ]).find((d) => d.kind === 'DaemonSet') as typeof edrDs;
    expect(edrStdinDs.spec.template.spec.volumes.some((v) => v.name === 'edr-input')).toBe(false);

    const edrFileInputDs = renderHelm([
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.mode=tetragon',
      '--set',
      'edr.inputPath=/var/run/cilium/tetragon.json',
      '--set',
      'edr.endpoint=https://panoptes.example.com',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ]).find((d) => d.kind === 'DaemonSet') as typeof edrDs;
    expect(edrFileInputDs.spec.template.spec.volumes.find((v) => v.name === 'edr-input')).toEqual({
      name: 'edr-input',
      hostPath: { path: '/var/run/cilium/tetragon.json' },
    });
    expect(
      edrFileInputDs.spec.template.spec.containers[0]?.volumeMounts.find(
        (m) => m.name === 'edr-input'
      )
    ).toEqual({
      name: 'edr-input',
      mountPath: '/var/run/cilium/tetragon.json',
      readOnly: true,
    });

    const edrSockInputDs = renderHelm([
      '--set',
      'edr.enabled=true',
      '--set',
      'edr.mode=falco',
      '--set',
      'edr.inputPath=unix:///var/run/falco/falco.sock',
      '--set',
      'edr.endpoint=https://panoptes.example.com',
      '--set',
      'edr.tokenExistingSecret=panoptes-edr-token',
    ]).find((d) => d.kind === 'DaemonSet') as typeof edrDs;
    expect(
      edrSockInputDs.spec.template.spec.containers[0]?.env.find(
        (e) => e.name === 'PANOPTES_EDR_INPUT'
      )?.value
    ).toBe('unix:///var/run/falco/falco.sock');
    expect(edrSockInputDs.spec.template.spec.volumes.find((v) => v.name === 'edr-input')).toEqual({
      name: 'edr-input',
      hostPath: { path: '/var/run/falco/falco.sock' },
    });
    expect(
      edrSockInputDs.spec.template.spec.containers[0]?.volumeMounts.find(
        (m) => m.name === 'edr-input'
      )
    ).toEqual({
      name: 'edr-input',
      mountPath: '/var/run/falco/falco.sock',
      readOnly: true,
    });
  });
});
