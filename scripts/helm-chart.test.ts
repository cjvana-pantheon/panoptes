import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { parse, parseAllDocuments } from 'yaml';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';

const root = fileURLToPath(new URL('../', import.meta.url));
const chartDir = join(root, 'charts/panoptes');
const readChart = (rel: string) => readFileSync(join(chartDir, rel), 'utf8');

const EXPECTED_TEMPLATES = [
  'NOTES.txt',
  '_helpers.tpl',
  'deployment-api.yaml',
  'deployment-scanner.yaml',
  'deployment-worker.yaml',
  'ingress.yaml',
  'job-migrate.yaml',
  'networkpolicy.yaml',
  'pdb.yaml',
  'service.yaml',
  'serviceaccount.yaml',
];

const WORKLOAD_TEMPLATES = [
  'deployment-api.yaml',
  'deployment-worker.yaml',
  'deployment-scanner.yaml',
  'job-migrate.yaml',
];

function isHelmAvailable(): boolean {
  try {
    execFileSync('helm', ['version', '--short'], { stdio: 'ignore', timeout: 5_000 });
    return true;
  } catch {
    return false;
  }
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
      version: z.literal('1.1.0'),
      appVersion: z.literal('1.1.0'),
      kubeVersion: z.string().min(1),
      home: z.literal('https://github.com/eventools-io/panoptes'),
      sources: z.array(z.literal('https://github.com/eventools-io/panoptes')).min(1),
      description: z.string().min(10),
    });
    const parsed = chartSchema.parse(parse(readChart('Chart.yaml')));
    expect(parsed.name).toBe('panoptes');
    expect(existsSync(join(chartDir, '.helmignore'))).toBe(true);
    expect(readdirSync(join(chartDir, 'templates')).sort()).toEqual(EXPECTED_TEMPLATES);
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
        tag: z.literal('v1.1.0'),
      }),
      database: z.object({
        existingSecret: z.literal(''),
        appDatabaseUrlKey: z.literal('PANOPTES_APP_DATABASE_URL'),
        ownerDatabaseUrlKey: z.literal('DATABASE_URL'),
        appDbPasswordKey: z.literal('PANOPTES_APP_DB_PASSWORD'),
        port: z.number().int().positive(),
      }),
      api: z.object({
        replicaCount: z.number().int().min(1),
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
          tag: z.literal('v1.1.0'),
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
      migrate: z.object({
        enabled: z.literal(true),
        resources: z.object({
          requests: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
          limits: z.object({ cpu: z.string().min(1), memory: z.string().min(1) }),
        }),
      }),
      networkPolicy: z.object({
        enabled: z.literal(true),
        allowExternalHttpsEgress: z.object({
          api: z.literal(false),
          worker: z.literal(false),
          scanner: z.literal(false),
        }),
      }),
      config: z.object({
        publicUrl: z.string().min(1),
        allowedHosts: z.literal(''),
        access: z.object({ enabled: z.literal(false) }),
        oidc: z.object({ enabled: z.literal(false) }),
        trustedProxy: z.object({ enabled: z.literal(false) }),
        gatewayJwt: z.object({ enabled: z.literal(false) }),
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
        }),
      }),
      podDisruptionBudget: z.object({
        api: z.object({ enabled: z.literal(true), minAvailable: z.number().int().min(1) }),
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
    expect(api).toContain('livenessProbe:');
    expect(api).toContain('readinessProbe:');
    expect(api).toContain('startupProbe:');
    expect(api).toContain('httpGet:');
    expect(api).toContain('livenessProbe.path');
    expect(api).toContain('readinessProbe.path');
    expect(api.match(/value:\s*"127\.0\.0\.1:\{\{\s*\.Values\.api\.port\s*\}\}"/g)).toHaveLength(3);
    expect(api).toContain('defaultMode: 288');
    expect(api).toContain('PANOPTES_ALLOWED_HOSTS');
    expect(api).toContain('PANOPTES_OIDC_ISSUER');
    expect(api).toContain('PANOPTES_TRUSTED_PROXY_PRESET');
    expect(api).toContain('PANOPTES_GATEWAY_JWT_PROVIDER');
    expect(api).toContain('include "panoptes.hasAccessMode"');

    const worker = readChart('templates/deployment-worker.yaml');
    expect(worker).toContain('defaultMode: 288');
    for (const envName of [
      'PANOPTES_OPENROUTER_KEY_FILE',
      'PANOPTES_ANTHROPIC_KEY_FILE',
      'PANOPTES_OPENAI_KEY_FILE',
      'PANOPTES_GEMINI_KEY_FILE',
      'PANOPTES_OLLAMA_BASE_URL',
      'PANOPTES_OLLAMA_KEY_FILE',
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
    expect(migrate).toContain('"helm.sh/hook": pre-install,pre-upgrade');
    expect(migrate).toContain('/opt/desk/api/bin/migrate-main.js');

    const service = readChart('templates/service.yaml');
    expect(service).toContain('-mcp');
    expect(service).toContain('type: ClusterIP');

    const netpol = readChart('templates/networkpolicy.yaml');
    const helpers = readChart('templates/_helpers.tpl');
    expect(netpol).toContain('-default-deny');
    expect(netpol).toContain('-api-https-egress');
    expect(netpol).toContain('include "panoptes.apiNeedsExternalHttpsEgress"');
    expect(netpol).toContain('include "panoptes.externalHttpsEgressRules"');
    expect(helpers).toContain('169.254.0.0/16');
    expect(helpers).toContain('100.64.0.0/10');
    expect(helpers).toContain('::/0');
    expect(helpers).toContain('fc00::/7');
    expect(helpers).toContain('fe80::/10');
  });

  it('contains pure ASCII, zero plaintext secrets, and zero forbidden leak tokens', () => {
    const forbiddenSubstrings = ['eventools' + '.io', 'cj-vps'];
    const forbiddenPatterns = [
      /\bevsec\b/i,
      /ghp_[A-Za-z0-9]{20,}/,
      /AKIA[0-9A-Z]{16}/,
      /-----BEGIN [A-Z ]*PRIVATE KEY-----/,
      /^\s*password:\s*["']?[^"'\s{}]+/im,
    ];
    for (const rel of collectChartFiles(chartDir)) {
      const content = readChart(rel);
      const lower = content.toLowerCase();
      // Pure ASCII check (all code points <= 0x7f).
      for (let i = 0; i < content.length; i += 1) {
        expect(
          content.charCodeAt(i),
          `${rel} contains non-ASCII character at offset ${i}`
        ).toBeLessThanOrEqual(0x7f);
      }
      for (const token of forbiddenSubstrings) {
        expect(lower, `${rel} matched forbidden token ${token}`).not.toContain(token);
      }
      for (const pattern of forbiddenPatterns) {
        expect(content, `${rel} matched forbidden pattern ${pattern}`).not.toMatch(pattern);
      }
    }
  });

  it('passes helm lint and helm template security inspection when helm is installed', () => {
    if (!isHelmAvailable()) {
      if (process.env.PANOPTES_TEST_HELM === '1') {
        throw new Error(
          'helm binary is required when PANOPTES_TEST_HELM=1 to lint and template charts/panoptes'
        );
      }
      return;
    }

    const lintOut = execFileSync('helm', ['lint', chartDir], {
      encoding: 'utf8',
      timeout: 20_000,
    });
    expect(lintOut).toContain('0 chart(s) failed');

    const rendered = execFileSync(
      'helm',
      [
        'template',
        'panoptes',
        chartDir,
        '--namespace',
        'security-ops',
        '--set',
        'database.existingSecret=panoptes-db-secret',
        '--set',
        'service.mcp.enabled=true',
        '--set',
        'api.mcpPort.enabled=true',
        '--set',
        'ingress.enabled=true',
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
      ],
      { encoding: 'utf8', timeout: 20_000 }
    );

    const docs = parseAllDocuments(rendered)
      .map((doc) => {
        expect(doc.errors).toEqual([]);
        return doc.toJS() as Record<string, unknown> | null;
      })
      .filter((doc): doc is Record<string, unknown> => doc !== null);

    const kinds = docs.map((doc) => String(doc.kind));
    expect(kinds).toContain('ServiceAccount');
    expect(kinds).toContain('Deployment');
    expect(kinds).toContain('Job');
    expect(kinds).toContain('Service');
    expect(kinds).toContain('Ingress');
    expect(kinds).toContain('NetworkPolicy');
    expect(kinds).toContain('PodDisruptionBudget');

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
    expect(ipBlocks.find((b) => b.cidr === '::/0')?.except).toContain('fe80::/10');

    // Verify API probes include Host: 127.0.0.1:58080, OIDC secret uses 0440 (288), and MCP port is wired.
    const apiDeploy = docs.find(
      (doc) =>
        doc.kind === 'Deployment' &&
        String((doc.metadata as { name?: string })?.name).endsWith('-api')
    ) as
      | {
          spec: {
            template: {
              spec: {
                containers: Array<{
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
    const apiContainer = apiDeploy!.spec.template.spec.containers[0]!;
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
    expect(apiContainer.env.find((e) => e.name === 'PANOPTES_OIDC_CLIENT_SECRET_FILE')?.value).toBe(
      '/run/secrets/oidc/oidc-client-secret'
    );
    for (const vol of apiDeploy!.spec.template.spec.volumes) {
      if (vol.secret) expect(vol.secret.defaultMode).toBe(288);
    }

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
  });
});
