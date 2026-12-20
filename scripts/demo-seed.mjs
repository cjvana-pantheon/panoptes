// 1-Command Interactive Live Demo Mode for Panoptes.
//
// Refuses to run unless PANOPTES_DEMO_SEED=true is explicitly present in the
// process environment (never loaded from .env), preventing accidental seeding
// against a production database.
//
// Idempotently seeds 100% synthetic Northwind Ledger (acme.example) records
// across core and enterprise parity tables under either panoptes_app or owner
// database connections, and prints a fresh one-time sign-in URL for
// demo@northwind.example.

import { createHash, randomBytes } from 'node:crypto';
import { existsSync, readFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseEnv } from 'node:util';
import { isCommand } from './entrypoint.mjs';

export const DEMO_ADMIN_EMAIL = 'demo@northwind.example';
export const DEMO_ADMIN_NAME = 'Northwind Demo Admin';
export const DEMO_ORG_NAME = 'Northwind Ledger';
export const DEMO_DOMAIN = 'acme.example';
export const DEFAULT_PUBLIC_URL = 'http://127.0.0.1:58080';

const SIGNIN_LINK_LIFETIME_MS = 15 * 60_000;
const REPO_ROOT = resolve(import.meta.dirname, '..');

/** Deterministically derives a valid RFC 4122 v5-shaped UUID from a stable seed key. */
export function demoUuid(key) {
  const bytes = createHash('sha256').update(`panoptes-demo-v1:${key}`).digest().subarray(0, 16);
  bytes[6] = (bytes[6] & 0x0f) | 0x50;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = bytes.toString('hex');
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

function sha256Hex(value) {
  return createHash('sha256').update(value).digest('hex');
}

function demoCommitSha(label) {
  return sha256Hex(`panoptes-demo-commit:${label}`).slice(0, 40);
}

/**
 * Resolves demo seeding configuration. Always requires explicit PANOPTES_DEMO_SEED=true
 * in `env` (never inherited from `.env`) before touching any database.
 */
export function resolveDemoSeedConfig(env = process.env, rootDir = REPO_ROOT) {
  if (env.PANOPTES_DEMO_SEED !== 'true') {
    throw new Error(
      'Refusing to run demo seed: set PANOPTES_DEMO_SEED=true explicitly (never run against production).'
    );
  }

  let fileEnv = {};
  const envFile = join(rootDir, '.env');
  if (existsSync(envFile)) {
    try {
      fileEnv = parseEnv(readFileSync(envFile, 'utf8'));
    } catch {
      fileEnv = {};
    }
  }

  const databaseUrl =
    env.PANOPTES_APP_DATABASE_URL ||
    env.DATABASE_URL ||
    fileEnv.PANOPTES_APP_DATABASE_URL ||
    fileEnv.DATABASE_URL;
  if (!databaseUrl) {
    throw new Error(
      'Set PANOPTES_APP_DATABASE_URL (or DATABASE_URL) before running PANOPTES_DEMO_SEED=true pnpm demo.'
    );
  }

  const publicUrlRaw = env.PANOPTES_PUBLIC_URL || fileEnv.PANOPTES_PUBLIC_URL || DEFAULT_PUBLIC_URL;
  let parsedPublic;
  try {
    parsedPublic = new URL(publicUrlRaw);
  } catch {
    throw new Error('PANOPTES_PUBLIC_URL must be a valid http or https URL.');
  }
  if (parsedPublic.protocol !== 'http:' && parsedPublic.protocol !== 'https:') {
    throw new Error('PANOPTES_PUBLIC_URL must use http or https.');
  }

  return {
    databaseUrl,
    publicUrl: parsedPublic.origin,
  };
}

let cachedPostgres = null;

async function loadPostgres() {
  if (cachedPostgres) return cachedPostgres;
  try {
    const mod = await import('postgres');
    cachedPostgres = mod.default;
    return cachedPostgres;
  } catch {
    // Fall back to resolving postgres from @panoptes/db in workspace checkouts.
  }
  const req = createRequire(new URL('../packages/db/package.json', import.meta.url));
  const resolved = req.resolve('postgres');
  const mod = await import(pathToFileURL(resolved).href);
  cachedPostgres = mod.default;
  return cachedPostgres;
}

/**
 * Idempotently seeds realistic synthetic Northwind Ledger (acme.example) data
 * across all Panoptes core and Wave 2 enterprise parity tables.
 */
export async function seedDemoDatabase(options) {
  const { databaseUrl, publicUrl = DEFAULT_PUBLIC_URL, now = () => new Date() } = options;
  const postgres = await loadPostgres();
  const sql = postgres(databaseUrl, { max: 4, idle_timeout: 5, connect_timeout: 10 });

  const ts = now();
  const hoursAgo = (h) => new Date(ts.getTime() - h * 3_600_000);
  const daysAgo = (d) => new Date(ts.getTime() - d * 86_400_000);
  const hoursFromNow = (h) => new Date(ts.getTime() + h * 3_600_000);

  try {
    const result = await sql.begin(async (tx) => {
      // 1. Accounts (demo admin + synthetic engineering/security reviewers)
      const demoAdminId = demoUuid('account:demo-admin');
      const elenaId = demoUuid('account:elena-park');
      const marcusId = demoUuid('account:marcus-reed');

      const [existingAdmin] = await tx`
        select id, role, disabled_at from accounts where email = ${DEMO_ADMIN_EMAIL}::citext`;
      let adminId = existingAdmin?.id;
      if (existingAdmin) {
        if (existingAdmin.disabled_at !== null || existingAdmin.role !== 'admin') {
          throw new Error(
            `Account ${DEMO_ADMIN_EMAIL} already exists as non-admin or disabled; refusing to modify.`
          );
        }
      } else {
        const [inserted] = await tx`
          insert into accounts (id, email, display_name, role, created_at)
          values (${demoAdminId}, ${DEMO_ADMIN_EMAIL}, ${DEMO_ADMIN_NAME}, 'admin', ${daysAgo(14)})
          on conflict (email) do nothing
          returning id`;
        adminId = inserted?.id ?? demoAdminId;
      }

      const memberAccounts = [
        { id: elenaId, email: 'elena.park@northwind.example', name: 'Elena Park', role: 'member' },
        {
          id: marcusId,
          email: 'marcus.reed@northwind.example',
          name: 'Marcus Reed',
          role: 'member',
        },
      ];
      const memberIds = {};
      for (const acct of memberAccounts) {
        const [found] = await tx`
          select id from accounts where email = ${acct.email}::citext`;
        if (found) {
          memberIds[acct.email] = found.id;
        } else {
          const [created] = await tx`
            insert into accounts (id, email, display_name, role, created_at)
            values (${acct.id}, ${acct.email}, ${acct.name}, ${acct.role}, ${daysAgo(12)})
            on conflict (email) do nothing
            returning id`;
          memberIds[acct.email] = created?.id ?? acct.id;
        }
      }
      const ownerElena = memberIds['elena.park@northwind.example'];
      const ownerMarcus = memberIds['marcus.reed@northwind.example'];

      // Issue a fresh one-time sign-in link for demo@northwind.example
      await tx`
        update signin_links set used_at = ${ts}
        where account_id = ${adminId} and used_at is null`;
      const signinToken = `pansl_${randomBytes(16).toString('hex')}`;
      const signinExpiresAt = new Date(ts.getTime() + SIGNIN_LINK_LIFETIME_MS);
      await tx`
        insert into signin_links (account_id, token_hash, expires_at)
        values (${adminId}, ${sha256Hex(signinToken)}, ${signinExpiresAt})`;

      // 2. Watched Repositories
      const repoDefs = [
        {
          id: demoUuid('repo:core-api'),
          name: 'northwind-ledger/core-api',
          url: 'https://github.com/northwind-ledger/core-api',
          branches: ['main', 'staging'],
          commit: demoCommitSha('core-api-main'),
        },
        {
          id: demoUuid('repo:web-console'),
          name: 'northwind-ledger/web-console',
          url: 'https://github.com/northwind-ledger/web-console',
          branches: ['main'],
          commit: demoCommitSha('web-console-main'),
        },
        {
          id: demoUuid('repo:infra-k8s'),
          name: 'northwind-ledger/infra-k8s',
          url: 'https://github.com/northwind-ledger/infra-k8s',
          branches: ['main'],
          commit: demoCommitSha('infra-k8s-main'),
        },
      ];
      const repoIds = {};
      for (const r of repoDefs) {
        await tx`
          insert into repos (id, name, url, branches, enabled, sync_state, scan_state, graph_state, created_at, updated_at)
          values (
            ${r.id},
            ${r.name},
            ${r.url},
            ${r.branches},
            true,
            ${tx.json({ main: { commit: r.commit, synced_at: hoursAgo(2).toISOString(), items: 18 } })},
            ${tx.json({ main: { commit: r.commit, scanned_at: hoursAgo(1).toISOString(), findings: 5 } })},
            ${tx.json({ main: { built_at: hoursAgo(1).toISOString(), nodes: 6, chains: 2 } })},
            ${daysAgo(10)},
            ${hoursAgo(1)}
          )
          on conflict (name) do nothing`;
        const [row] = await tx`select id from repos where name = ${r.name}`;
        repoIds[r.name] = row.id;
      }
      const coreRepoId = repoIds['northwind-ledger/core-api'];
      const webRepoId = repoIds['northwind-ledger/web-console'];
      const infraRepoId = repoIds['northwind-ledger/infra-k8s'];

      // 3. Assets across code, containers, cloud, Kubernetes, hosts, domains, LLM/MCP
      const assetDefs = [
        {
          id: demoUuid('asset:repo:core-api'),
          parent: null,
          key: 'repo:northwind-ledger/core-api',
          name: 'northwind-ledger/core-api',
          kind: 'repo',
          attrs: { org: DEMO_ORG_NAME, workspace: 'apps/ledger-api' },
        },
        {
          id: demoUuid('asset:repo:web-console'),
          parent: null,
          key: 'repo:northwind-ledger/web-console',
          name: 'northwind-ledger/web-console',
          kind: 'repo',
          attrs: { org: DEMO_ORG_NAME, workspace: 'apps/web-console' },
        },
        {
          id: demoUuid('asset:repo:infra-k8s'),
          parent: null,
          key: 'repo:northwind-ledger/infra-k8s',
          name: 'northwind-ledger/infra-k8s',
          kind: 'repo',
          attrs: { org: DEMO_ORG_NAME, workspace: 'infra/k8s-prod' },
        },
        {
          id: demoUuid('asset:pkg:ledger-crypto'),
          parent: 'repo:northwind-ledger/core-api',
          key: 'pkg:npm/northwind-jwt@2.1.4',
          name: 'northwind-jwt@2.1.4',
          kind: 'package',
          attrs: { ecosystem: 'npm', version: '2.1.4' },
        },
        {
          id: demoUuid('asset:image:ledger-api'),
          parent: 'repo:northwind-ledger/core-api',
          key: 'image:ghcr.io/northwind-ledger/core-api:2026.12',
          name: 'ghcr.io/northwind-ledger/core-api:2026.12',
          kind: 'container_image',
          attrs: { digest: `sha256:${sha256Hex('core-api-image')}` },
        },
        {
          id: demoUuid('asset:domain:acme'),
          parent: null,
          key: 'domain:acme.example',
          name: 'acme.example',
          kind: 'domain',
          attrs: { org: DEMO_ORG_NAME },
        },
        {
          id: demoUuid('asset:domain:api-acme'),
          parent: 'domain:acme.example',
          key: 'domain:api.acme.example',
          name: 'api.acme.example',
          kind: 'domain',
          attrs: { tier: 'production' },
        },
        {
          id: demoUuid('asset:cloud:aws-prod'),
          parent: null,
          key: 'cloud:aws:northwind-prod',
          name: 'Acme Cloud AWS Production',
          kind: 'cloud_account',
          attrs: { provider: 'aws', region: 'us-east-1' },
        },
        {
          id: demoUuid('asset:bucket:settlement'),
          parent: 'cloud:aws:northwind-prod',
          key: 'bucket:northwind-settlement-vault',
          name: 'northwind-settlement-vault',
          kind: 'storage_bucket',
          attrs: { classification: 'financial', crown_jewel: true },
        },
        {
          id: demoUuid('asset:k8s:prod'),
          parent: 'cloud:aws:northwind-prod',
          key: 'k8s:northwind-prod-eks',
          name: 'northwind-prod-eks',
          kind: 'k8s_cluster',
          attrs: { version: '1.31' },
        },
        {
          id: demoUuid('asset:host:bastion'),
          parent: 'cloud:aws:northwind-prod',
          key: 'host:bastion-01.acme.example',
          name: 'bastion-01.acme.example',
          kind: 'host',
          attrs: { os: 'Ubuntu 24.04 LTS' },
        },
        {
          id: demoUuid('asset:mcp:ledger-agent'),
          parent: 'repo:northwind-ledger/core-api',
          key: 'mcp:northwind-ledger-tools',
          name: 'northwind-ledger-tools MCP Server',
          kind: 'mcp_server',
          attrs: { transport: 'streamable-http' },
        },
      ];
      const assetIds = {};
      for (const a of assetDefs) {
        const parentId = a.parent ? assetIds[a.parent] : null;
        await tx`
          insert into assets (id, parent_id, key, name, kind, first_seen_at, last_seen_at, attrs)
          values (${a.id}, ${parentId}, ${a.key}, ${a.name}, ${a.kind}, ${daysAgo(10)}, ${hoursAgo(1)}, ${tx.json(a.attrs)})
          on conflict (key) do nothing`;
        const [row] = await tx`select id from assets where key = ${a.key}`;
        assetIds[a.key] = row.id;
      }

      // 4. Intake Reports (Workspaces) + Services + Service Workspaces
      const reportDefs = [
        {
          id: demoUuid('intake:core-api'),
          repository: 'northwind-ledger/core-api',
          workspace: 'apps/ledger-api',
          branch: 'main',
          commit: demoCommitSha('core-api-main'),
          format: 'sarif',
          count: 4,
        },
        {
          id: demoUuid('intake:web-console'),
          repository: 'northwind-ledger/web-console',
          workspace: 'apps/web-console',
          branch: 'main',
          commit: demoCommitSha('web-console-main'),
          format: 'cyclonedx',
          count: 3,
        },
        {
          id: demoUuid('intake:infra-k8s'),
          repository: 'northwind-ledger/infra-k8s',
          workspace: 'infra/k8s-prod',
          branch: 'main',
          commit: demoCommitSha('infra-k8s-main'),
          format: 'trivy',
          count: 3,
        },
      ];
      const reportIds = {};
      for (const rep of reportDefs) {
        const digest = sha256Hex(`demo-intake:${rep.repository}:${rep.workspace}:${rep.commit}`);
        await tx`
          insert into intake_reports (
            id, digest, repository, workspace, branch, commit_sha, channel, format,
            count, duplicates, skipped, actor_kind, actor_id, created_at
          )
          values (
            ${rep.id}, ${digest}, ${rep.repository}, ${rep.workspace}, ${rep.branch},
            ${rep.commit}, 'ci-demo', ${rep.format}, ${rep.count}, 0, 0,
            'account', ${adminId}, ${hoursAgo(3)}
          )
          on conflict (digest) do nothing`;
        const [row] = await tx`select id from intake_reports where digest = ${digest}`;
        reportIds[`${rep.repository}:${rep.workspace}`] = row.id;
      }

      const serviceDefs = [
        {
          id: demoUuid('service:core-api'),
          name: 'Northwind Ledger Core API',
          owner: ownerElena,
          criticality: 'critical',
          sensitivity: 'restricted',
          repository: 'northwind-ledger/core-api',
          workspace: 'apps/ledger-api',
        },
        {
          id: demoUuid('service:web-console'),
          name: 'Northwind Customer Console',
          owner: ownerMarcus,
          criticality: 'high',
          sensitivity: 'confidential',
          repository: 'northwind-ledger/web-console',
          workspace: 'apps/web-console',
        },
        {
          id: demoUuid('service:infra-k8s'),
          name: 'Acme Cloud Production Cluster',
          owner: adminId,
          criticality: 'critical',
          sensitivity: 'restricted',
          repository: 'northwind-ledger/infra-k8s',
          workspace: 'infra/k8s-prod',
        },
      ];
      for (const svc of serviceDefs) {
        const [existingSvc] = await tx`
          select id from services where lower(name) = lower(${svc.name})`;
        let svcId = existingSvc?.id;
        if (!svcId) {
          const [created] = await tx`
            insert into services (
              id, name, owner_account_id, criticality, sensitivity,
              created_at, changed_at, changed_by
            )
            values (
              ${svc.id}, ${svc.name}, ${svc.owner}, ${svc.criticality}, ${svc.sensitivity},
              ${daysAgo(9)}, ${hoursAgo(4)}, ${adminId}
            )
            returning id`;
          svcId = created.id;
        }
        const [existingWs] = await tx`
          select id from service_workspaces
          where repository = ${svc.repository} and workspace = ${svc.workspace} and removed_at is null`;
        if (!existingWs) {
          const repId = reportIds[`${svc.repository}:${svc.workspace}`];
          await tx`
            insert into service_workspaces (id, service_id, report_id, repository, workspace, added_at, added_by)
            values (
              ${demoUuid(`svc-ws:${svc.repository}:${svc.workspace}`)},
              ${svcId}, ${repId}, ${svc.repository}, ${svc.workspace}, ${daysAgo(9)}, ${adminId}
            )
            on conflict (id) do nothing`;
        }
      }

      // 5. Inventory items (representative packages across ecosystems)
      const [existingInv] = await tx`
        select count(*)::int as n from inventory_items where repo_id = ${coreRepoId}`;
      if ((existingInv?.n ?? 0) === 0) {
        const invItems = [
          [
            coreRepoId,
            'main',
            demoCommitSha('core-api-main'),
            'npm',
            'dependency',
            'northwind-jwt',
            '2.1.4',
            'apps/ledger-api/package.json',
            'prod',
          ],
          [
            coreRepoId,
            'main',
            demoCommitSha('core-api-main'),
            'npm',
            'dependency',
            'pg-wire-pool',
            '4.3.0',
            'apps/ledger-api/package.json',
            'prod',
          ],
          [
            coreRepoId,
            'main',
            demoCommitSha('core-api-main'),
            'github_actions',
            'action',
            'actions/checkout',
            'v4',
            '.github/workflows/deploy.yml',
            'dev',
          ],
          [
            webRepoId,
            'main',
            demoCommitSha('web-console-main'),
            'npm',
            'dependency',
            'react',
            '19.3.1',
            'apps/web-console/package.json',
            'prod',
          ],
          [
            infraRepoId,
            'main',
            demoCommitSha('infra-k8s-main'),
            'docker',
            'image',
            'ghcr.io/northwind-ledger/core-api',
            '2026.12',
            'infra/k8s-prod/deployment.yaml',
            'prod',
          ],
        ];
        for (let i = 0; i < invItems.length; i++) {
          const [rid, br, sha, eco, kind, pkg, ver, spath, scope] = invItems[i];
          await tx`
            insert into inventory_items (
              id, repo_id, branch, commit_sha, ecosystem, kind, package, version, source_path, synced_at, scope
            )
            values (
              ${demoUuid(`inv:${i}`)}, ${rid}, ${br}, ${sha}, ${eco}, ${kind}, ${pkg}, ${ver}, ${spath}, ${hoursAgo(2)}, ${scope}
            )
            on conflict (id) do nothing`;
        }
      }

      // 6. Findings across all 10 engines + cloud/K8s/host posture + PTaaS + OWASP LLM/MCP
      const findingDefs = [
        {
          key: 'opengrep-ssrf',
          asset: 'repo:northwind-ledger/core-api',
          source: 'scanner',
          rule_id: 'opengrep:panoptes-ts-ssrf',
          severity: 'critical',
          status: 'open',
          owner: ownerElena,
          title: 'Unvalidated settlement callback URL reaches outbound fetch in ledger-api',
          description:
            'OpenGrep SAST detected user-controlled webhook target passed to fetch without private IP blocklist.',
          remediation:
            'Route outbound callback through the DNS-pinned SSRF guard with an explicit HTTPS host allowlist.',
          location: {
            repository: 'northwind-ledger/core-api',
            workspace: 'apps/ledger-api',
            path: 'src/webhooks/dispatch.ts',
            line: 84,
          },
          evidence: { engine: 'opengrep', cwe: 'CWE-918', live_in_prod: true },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
        {
          key: 'gitleaks-key',
          asset: 'repo:northwind-ledger/core-api',
          source: 'scanner',
          rule_id: 'gitleaks:generic-api-key',
          severity: 'critical',
          status: 'open',
          owner: ownerElena,
          title: 'Synthetic settlement signing token committed in migration fixture',
          description:
            'Gitleaks identified a high-entropy credential literal committed in a fixture script.',
          remediation:
            'Revoke the credential, move secret injection to a 0400 mounted secret file, and scrub history.',
          location: {
            repository: 'northwind-ledger/core-api',
            workspace: 'apps/ledger-api',
            path: 'scripts/local-settlement.sh',
            line: 19,
          },
          evidence: { engine: 'gitleaks', verified_redacted: true },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
        {
          key: 'kingfisher-stripe',
          asset: 'repo:northwind-ledger/web-console',
          source: 'scanner',
          rule_id: 'kingfisher:payment-restricted-token',
          severity: 'high',
          status: 'triaged',
          owner: ownerMarcus,
          title: 'Payment webhook verification token exposed in staging env template',
          description:
            'Kingfisher matched a payment gateway secret pattern inside a tracked staging config file.',
          remediation: 'Rotate the restricted token and reference a server-side secret file path.',
          location: {
            repository: 'northwind-ledger/web-console',
            workspace: 'apps/web-console',
            path: 'config/staging.example.env',
            line: 12,
          },
          evidence: { engine: 'kingfisher', entropy: 4.8 },
          seen_on: { main: demoCommitSha('web-console-main') },
        },
        {
          key: 'trivy-container-root',
          asset: 'image:ghcr.io/northwind-ledger/core-api:2026.12',
          source: 'scanner',
          rule_id: 'trivy_config:ksv-014-root-filesystem',
          severity: 'high',
          status: 'open',
          owner: adminId,
          title: 'Container workload mounts writable root filesystem in production deployment',
          description:
            'Trivy misconfiguration scan flagged readOnlyRootFilesystem unset on ledger-api container.',
          remediation:
            'Set securityContext.readOnlyRootFilesystem: true and mount bounded /tmp emptyDir.',
          location: {
            repository: 'northwind-ledger/infra-k8s',
            workspace: 'infra/k8s-prod',
            path: 'manifests/ledger-api.yaml',
            line: 47,
          },
          evidence: { engine: 'trivy', avd_id: 'AVD-KSV-0014' },
          seen_on: { main: demoCommitSha('infra-k8s-main') },
        },
        {
          key: 'syft-sbom-license',
          asset: 'repo:northwind-ledger/web-console',
          source: 'intel',
          rule_id: 'supply:unpinned-transitive-package',
          severity: 'medium',
          status: 'open',
          owner: ownerMarcus,
          title: 'Syft CycloneDX 1.7 SBOM detected floating transitive crypto helper version',
          description:
            'Syft inventory recorded an unpinned transitive package with missing integrity digest.',
          remediation:
            'Pin exact version in pnpm-lock.yaml and re-verify CycloneDX 1.7 SBOM digest.',
          location: {
            repository: 'northwind-ledger/web-console',
            workspace: 'apps/web-console',
            path: 'pnpm-lock.yaml',
            line: 412,
          },
          evidence: { engine: 'syft', format: 'cyclonedx_1_7' },
          seen_on: { main: demoCommitSha('web-console-main') },
        },
        {
          key: 'osv-kev-vuln',
          asset: 'pkg:npm/northwind-jwt@2.1.4',
          source: 'intel',
          rule_id: 'osv:GHSA-demo-2026-0042',
          severity: 'critical',
          status: 'open',
          owner: ownerElena,
          title: 'Algorithm confusion vulnerability in northwind-jwt 2.1.4 (KEV listed)',
          description:
            'OSV-Scanner matched northwind-jwt 2.1.4 against a known exploited token verification flaw.',
          remediation: 'Upgrade northwind-jwt to 2.4.0 and pin allowed asymmetric algorithms.',
          location: {
            repository: 'northwind-ledger/core-api',
            workspace: 'apps/ledger-api',
            path: 'package.json',
            line: 28,
          },
          evidence: { engine: 'osv', kev: true, epss: 0.94, fixed_version: '2.4.0' },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
        {
          key: 'zizmor-actions',
          asset: 'repo:northwind-ledger/core-api',
          source: 'scanner',
          rule_id: 'zizmor:unpinned-uses',
          severity: 'high',
          status: 'open',
          owner: adminId,
          title: 'GitHub Actions workflow references third-party action by mutable tag',
          description:
            'Zizmor flagged mutable tag pin in production release workflow with write-all token permissions.',
          remediation:
            'Pin all uses: entries to full 40-character commit SHAs and scope permissions read-only.',
          location: {
            repository: 'northwind-ledger/core-api',
            workspace: 'apps/ledger-api',
            path: '.github/workflows/deploy.yml',
            line: 31,
          },
          evidence: { engine: 'zizmor', audit_rule: 'unpinned-uses' },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
        {
          key: 'actionlint-expr',
          asset: 'repo:northwind-ledger/infra-k8s',
          source: 'scanner',
          rule_id: 'actionlint:untrusted-pr-title-shell',
          severity: 'medium',
          status: 'open',
          owner: ownerMarcus,
          title: 'Actionlint flagged untrusted PR title interpolation in shell run block',
          description:
            'Actionlint detected github.event.pull_request.title interpolated inside run: shell command.',
          remediation:
            'Pass event fields via quoted environment variables instead of inline expressions.',
          location: {
            repository: 'northwind-ledger/infra-k8s',
            workspace: 'infra/k8s-prod',
            path: '.github/workflows/plan.yml',
            line: 54,
          },
          evidence: { engine: 'actionlint' },
          seen_on: { main: demoCommitSha('infra-k8s-main') },
        },
        {
          key: 'nuclei-passive-headers',
          asset: 'domain:api.acme.example',
          source: 'posture',
          rule_id: 'nuclei_passive:missing-csp-frame-ancestors',
          severity: 'medium',
          status: 'open',
          owner: ownerMarcus,
          title:
            'Passive header check noted missing frame-ancestors directive on legacy callback route',
          description:
            'Nuclei passive template observed X-Frame-Options without CSP frame-ancestors on api.acme.example.',
          remediation:
            'Add Content-Security-Policy: frame-ancestors none across edge reverse proxy routes.',
          location: { domain: 'api.acme.example', path: '/v1/status' },
          evidence: { engine: 'nuclei_passive', passive_only: true },
          seen_on: { production: 'api.acme.example' },
        },
        {
          key: 'pqc-rsa-2048',
          asset: 'repo:northwind-ledger/core-api',
          source: 'pqc',
          rule_id: 'pqc:rsa-2048-long-lived-signing',
          severity: 'high',
          status: 'open',
          owner: ownerElena,
          title:
            'RSA-2048 signing key used for 10-year archival ledger receipts (CNSA 2.0 2030 risk)',
          description:
            'Panoptes PQC CBOM scanner detected classical RSA-2048 signature generation on archival audit bundles.',
          remediation:
            'Adopt hybrid ML-DSA-65 / Ed25519 signing profile ahead of NSA CNSA 2.0 2030 deadline.',
          location: {
            repository: 'northwind-ledger/core-api',
            workspace: 'apps/ledger-api',
            path: 'src/crypto/receipt-signer.ts',
            line: 42,
          },
          evidence: { engine: 'pqc', algorithm: 'RSA-2048', cnsa2_target: 'ML-DSA-65' },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
        {
          key: 'cspm-s3-public',
          asset: 'bucket:northwind-settlement-vault',
          source: 'cloud_posture',
          rule_id: 'cspm:aws:s3_public_read_acl',
          severity: 'critical',
          status: 'open',
          owner: adminId,
          title: 'Settlement reconciliation bucket allows authenticated-users ACL read',
          description:
            'CSPM read-only collector detected permissive bucket ACL on northwind-settlement-vault.',
          remediation:
            'Enable S3 Block Public Access account-wide and enforce private bucket policy with KMS.',
          location: { provider: 'aws', resource: 'arn:aws:s3:::northwind-settlement-vault' },
          evidence: { engine: 'cloud_posture', exposure: 'public', crown_jewel: true },
          seen_on: { production: 'aws-northwind-prod' },
        },
        {
          key: 'kspm-privileged',
          asset: 'k8s:northwind-prod-eks',
          source: 'cloud_posture',
          rule_id: 'kspm:privileged_pod_security',
          severity: 'high',
          status: 'open',
          owner: adminId,
          title:
            'Kubernetes sidecar runs with allowPrivilegeEscalation enabled in payments namespace',
          description:
            'KSPM collector found log-shipper sidecar missing Restricted Pod Security Standard controls.',
          remediation: 'Drop ALL Linux capabilities and set allowPrivilegeEscalation: false.',
          location: {
            cluster: 'northwind-prod-eks',
            namespace: 'payments',
            workload: 'ledger-api-prod',
          },
          evidence: { engine: 'k8s_posture' },
          seen_on: { production: 'k8s-northwind-prod' },
        },
        {
          key: 'host-cis-sshd',
          asset: 'host:bastion-01.acme.example',
          source: 'cloud_posture',
          rule_id: 'host_cis:sshd_max_auth_tries',
          severity: 'high',
          status: 'open',
          owner: adminId,
          title: 'Bastion SSHD permits MaxAuthTries above CIS Benchmark threshold (6 > 4)',
          description:
            'Host CIS read-only assessment detected /etc/ssh/sshd_config MaxAuthTries set to 6.',
          remediation: 'Set MaxAuthTries 3 and enforce hardware-backed SSH certificates.',
          location: { host: 'bastion-01.acme.example', path: '/etc/ssh/sshd_config' },
          evidence: { engine: 'host_posture', cis_control: '5.2.7' },
          seen_on: { production: 'host-northwind-bastion' },
        },
        {
          key: 'ptaas-idor',
          asset: 'domain:api.acme.example',
          source: 'pentest',
          rule_id: 'pentest:idor-ledger-export',
          severity: 'critical',
          status: 'open',
          owner: ownerElena,
          title: 'PTaaS Finding: Cross-tenant ledger export missing workspace ownership check',
          description:
            'Q4 2026 Gray-Box Assessment identified missing tenant scope verification on bulk CSV export.',
          remediation:
            'Bind export query to authenticated session workspace_id and add automated regression test.',
          location: { domain: 'api.acme.example', path: 'src/routes/exports.ts', line: 118 },
          evidence: { engagement: 'Q4 2026 Northwind Ledger Core API', owasp: 'A01:2021' },
          seen_on: { production: 'api.acme.example' },
        },
        {
          key: 'ptaas-fixed-csrf',
          asset: 'domain:api.acme.example',
          source: 'pentest',
          rule_id: 'pentest:csrf-webhook-rotate',
          severity: 'high',
          status: 'fixed',
          owner: ownerElena,
          title:
            'PTaaS Finding: Webhook secret rotation accepted missing Origin header (Verified Fixed)',
          description:
            'Fixed in commit b94f21c with strict same-origin enforcement and SameSite=Strict session cookie.',
          remediation: 'Verified fixed via Panoptes static scan retest.',
          location: { domain: 'api.acme.example', path: 'src/routes/webhooks.ts', line: 64 },
          evidence: { engagement: 'Q4 2026 Northwind Ledger Core API', retest: 'verified_fixed' },
          seen_on: { production: 'api.acme.example' },
        },
        {
          key: 'mcp-ssrf-boundary',
          asset: 'mcp:northwind-ledger-tools',
          source: 'posture',
          rule_id: 'mcp_guard:mcp04_transport_ssrf_boundary',
          severity: 'high',
          status: 'open',
          owner: ownerMarcus,
          title:
            'OWASP LLM/MCP: Tool proxy lacks explicit outbound host allowlist for metadata IPs',
          description:
            'Defensive MCP guardrail check flagged tool transport without pinned DNS lookup.',
          remediation:
            'Enforce HTTPS allowlist and private IP blocklist on all MCP outbound connectors.',
          location: { repository: 'northwind-ledger/core-api', path: 'src/mcp/tools.ts', line: 51 },
          evidence: { engine: 'owasp_llm_mcp', owasp_llm: 'LLM07' },
          seen_on: { main: demoCommitSha('core-api-main') },
        },
      ];

      const findingIds = {};
      for (const f of findingDefs) {
        const fid = demoUuid(`finding:${f.key}`);
        const fp = `demo:northwind:${f.key}`;
        const resolvedAt = f.status === 'fixed' ? hoursAgo(6) : null;
        await tx`
          insert into findings (
            id, asset_id, fingerprint, source, rule_id, severity, title, status,
            owner_account_id, first_seen_at, last_seen_at, resolved_at,
            description, remediation, location, evidence, seen_on
          )
          values (
            ${fid}, ${assetIds[f.asset]}, ${fp}, ${f.source}, ${f.rule_id}, ${f.severity},
            ${f.title}, ${f.status}, ${f.owner}, ${daysAgo(5)}, ${hoursAgo(1)}, ${resolvedAt},
            ${f.description}, ${f.remediation}, ${tx.json(f.location)}, ${tx.json(f.evidence)},
            ${tx.json(f.seen_on)}
          )
          on conflict (fingerprint) do nothing`;
        const [row] = await tx`select id from findings where fingerprint = ${fp}`;
        findingIds[f.key] = row.id;
      }

      // 7. Detections + Open Incident Cases + Alerts + Case Notes
      const detectionDefs = [
        ['role_then_export', 'Privilege elevation followed by bulk export', 'critical', true],
        ['agent_key_anomaly_burst', 'API token burst from unfamiliar network', 'high', true],
        ['unfamiliar_region', 'Sign-in from unfamiliar region', 'medium', true],
        [
          'live_catalog_posture_drift',
          'Live PostgreSQL RLS or catalog posture drift',
          'high',
          true,
        ],
        [
          'deployment_frequency',
          'Unexpected production deployment outside change window',
          'medium',
          true,
        ],
        ['share_token_probing', 'High-rate share link probing', 'medium', true],
        ['repeated_exports', 'Repeated bulk exports within 30 minutes', 'high', true],
        ['webhook_failure_burst', 'Alert webhook delivery failure burst', 'medium', true],
        ['membership_loss', 'Administrator or member access removal', 'high', true],
        ['cron_job_modified', 'Scheduled database or host job modified', 'high', false],
      ];
      const detectionIds = {};
      for (const [key, title, severity, enabled] of detectionDefs) {
        const did = demoUuid(`detection:${key}`);
        await tx`
          insert into detections (
            id, key, title, description, severity, enabled, enabled_at,
            kind, version, builtin, definition, last_run_at, created_by, created_at, updated_at
          )
          values (
            ${did}, ${key}, ${title}, ${`Synthetic demo rule for ${title}`}, ${severity},
            ${enabled}, ${enabled ? daysAgo(10) : null}, 'code', null, true,
            ${tx.json({ source: 'demo', key })}, ${enabled ? hoursAgo(1) : null},
            'system', ${daysAgo(14)}, ${hoursAgo(1)}
          )
          on conflict (key) do nothing`;
        const [row] = await tx`select id from detections where key = ${key}`;
        detectionIds[key] = row.id;
      }

      const case1Id = demoUuid('case:bulk-export-after-role');
      const case2Id = demoUuid('case:api-token-burst');
      await tx`
        insert into cases (
          id, title, severity, status, verdict, opened_at, updated_at, last_alert_at,
          written_by_kind, written_by_id, assignee_account_id, identity_keys, network_keys,
          evidence, timeline, recommended_action
        )
        values (
          ${case1Id},
          'Bulk ledger export following role elevation on api.acme.example',
          'critical', 'open', 'suspicious', ${hoursAgo(5)}, ${hoursAgo(1)}, ${hoursAgo(2)},
          'account', ${adminId}, ${ownerElena},
          ${['user:svc-settlement-ops@acme.example']},
          ${['198.51.100.42']},
          ${tx.json([{ kind: 'alert', summary: 'Role escalated to billing_export 4 minutes before 48k-row export.' }])},
          ${tx.json([{ at: hoursAgo(5).toISOString(), event: 'Case opened automatically from role_then_export alert.' }])},
          ${tx.json({ action: 'review_and_revoke_session', target: 'svc-settlement-ops@acme.example' })}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into cases (
          id, title, severity, status, verdict, opened_at, updated_at, last_alert_at,
          written_by_kind, written_by_id, assignee_account_id, identity_keys, network_keys,
          evidence, timeline, recommended_action
        )
        values (
          ${case2Id},
          'High-rate API token burst targeting staging settlement webhook',
          'high', 'open', 'undetermined', ${hoursAgo(9)}, ${hoursAgo(3)}, ${hoursAgo(4)},
          'account', ${adminId}, ${ownerMarcus},
          ${['api_key:nw_tok_settlement_ci']},
          ${['203.0.113.88']},
          ${tx.json([{ kind: 'alert', summary: '412 rejected requests in 60s from TEST-NET-3 address.' }])},
          ${tx.json([{ at: hoursAgo(9).toISOString(), event: 'Case opened from agent_key_anomaly_burst.' }])},
          ${tx.json({ action: 'rotate_ci_token', target: 'nw_tok_settlement_ci' })}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into alerts (
          id, detection_id, case_id, at, severity, state, actor_kind, actor_id, network,
          event_ids, first_event_at, last_event_at, event_count, summary, evidence, updated_at
        )
        values (
          ${demoUuid('alert:case1')}, ${detectionIds.role_then_export}, ${case1Id},
          ${hoursAgo(5)}, 'critical', 'investigating', 'user', 'svc-settlement-ops@acme.example',
          '198.51.100.42', ${[]}, ${hoursAgo(5)}, ${hoursAgo(4)}, 14,
          'Role changed to billing_export followed by 48,200-row ledger export on api.acme.example',
          ${tx.json({ rows_exported: 48200, service: 'Northwind Ledger Core API' })}, ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into alerts (
          id, detection_id, case_id, at, severity, state, actor_kind, actor_id, network,
          event_ids, first_event_at, last_event_at, event_count, summary, evidence, updated_at
        )
        values (
          ${demoUuid('alert:case2')}, ${detectionIds.agent_key_anomaly_burst}, ${case2Id},
          ${hoursAgo(9)}, 'high', 'new', 'api_key', 'nw_tok_settlement_ci',
          '203.0.113.88', ${[]}, ${hoursAgo(9)}, ${hoursAgo(8)}, 412,
          '412 failed API token calls in 60 seconds against /v1/settlement/hooks',
          ${tx.json({ status_401_count: 412, service: 'Northwind Ledger Core API' })}, ${hoursAgo(4)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into case_notes (id, case_id, body, author_id, author_kind, created_at)
        values (
          ${demoUuid('case-note:1')}, ${case1Id},
          'Confirmed with Finance Ops that no scheduled export was requested for 14:00 UTC. Preparing token revocation and audit receipt.',
          ${ownerElena}, 'account', ${hoursAgo(3)}
        )
        on conflict (id) do nothing`;

      // 8. Attack Path Graph (nodes, edges, crown-jewel target marks, open chains) + CTEM Blast Radius
      const nodeDefs = [
        {
          id: demoUuid('gnode:entry-export'),
          kind: 'edge_function',
          key: 'northwind-ledger/core-api|main|edge_function:settlement-export',
          natural_key: 'northwind-ledger/core-api|edge_function:settlement-export',
          label: 'HTTPS /v1/ledger/export (api.acme.example)',
          repo: 'northwind-ledger/core-api',
          branch: 'main',
          attrs: { exposure: 'public', auth: 'jwt' },
        },
        {
          id: demoUuid('gnode:jwt-verifier'),
          kind: 'package',
          key: 'northwind-ledger/core-api|main|package:northwind-jwt@2.1.4',
          natural_key: 'northwind-ledger/core-api|package:northwind-jwt@2.1.4',
          label: 'northwind-jwt@2.1.4 (KEV GHSA-demo-2026-0042)',
          repo: 'northwind-ledger/core-api',
          branch: 'main',
          attrs: { kev: true, epss: 0.94 },
        },
        {
          id: demoUuid('gnode:iam-export'),
          kind: 'role',
          key: 'northwind-ledger/core-api|main|role:ledger_export_worker',
          natural_key: 'northwind-ledger/core-api|role:ledger_export_worker',
          label: 'Role ledger_export_worker (BYPASSRLS)',
          repo: 'northwind-ledger/core-api',
          branch: 'main',
          attrs: { bypass_rls: true },
        },
        {
          id: demoUuid('gnode:table-ledger'),
          kind: 'table',
          key: 'northwind-ledger/core-api|main|table:public.ledger_accounts',
          natural_key: 'northwind-ledger/core-api|table:public.ledger_accounts',
          label: 'Crown Jewel: public.ledger_accounts (Financial PII)',
          repo: 'northwind-ledger/core-api',
          branch: 'main',
          attrs: { crown_jewel: true, data_class: 'financial' },
        },
        {
          id: demoUuid('gnode:k8s-pod'),
          kind: 'k8s_workload',
          key: 'northwind-ledger/infra-k8s|main|k8s_workload:payments/ledger-api-prod',
          natural_key: 'northwind-ledger/infra-k8s|k8s_workload:payments/ledger-api-prod',
          label: 'K8s Workload payments/ledger-api-prod',
          repo: 'northwind-ledger/infra-k8s',
          branch: 'main',
          attrs: { allow_privilege_escalation: true },
        },
        {
          id: demoUuid('gnode:bucket-vault'),
          kind: 'bucket',
          key: 'northwind-ledger/infra-k8s|main|bucket:northwind-settlement-vault',
          natural_key: 'northwind-ledger/infra-k8s|bucket:northwind-settlement-vault',
          label: 'Crown Jewel: s3://northwind-settlement-vault',
          repo: 'northwind-ledger/infra-k8s',
          branch: 'main',
          attrs: { crown_jewel: true, exposure: 'public' },
        },
      ];
      const nodeIds = {};
      for (const n of nodeDefs) {
        await tx`
          insert into graph_nodes (
            id, kind, key, label, attrs, source, updated_at, natural_key, repo, branch, first_seen_at, last_seen_at
          )
          values (
            ${n.id}, ${n.kind}, ${n.key}, ${n.label}, ${tx.json(n.attrs)},
            'scanner', ${hoursAgo(1)}, ${n.natural_key}, ${n.repo}, ${n.branch}, ${daysAgo(7)}, ${hoursAgo(1)}
          )
          on conflict (key) do nothing`;
        const [row] = await tx`select id from graph_nodes where key = ${n.key}`;
        nodeIds[n.key] = row.id;
      }

      const nEntry = nodeIds['northwind-ledger/core-api|main|edge_function:settlement-export'];
      const nJwt = nodeIds['northwind-ledger/core-api|main|package:northwind-jwt@2.1.4'];
      const nRole = nodeIds['northwind-ledger/core-api|main|role:ledger_export_worker'];
      const nTable = nodeIds['northwind-ledger/core-api|main|table:public.ledger_accounts'];
      const nPod = nodeIds['northwind-ledger/infra-k8s|main|k8s_workload:payments/ledger-api-prod'];
      const nBucket = nodeIds['northwind-ledger/infra-k8s|main|bucket:northwind-settlement-vault'];

      const edgeDefs = [
        [
          'uses_package',
          nEntry,
          nJwt,
          'northwind-ledger/core-api',
          { path: 'src/routes/exports.ts', line: 22 },
          0.95,
        ],
        [
          'assumes_role',
          nJwt,
          nRole,
          'northwind-ledger/core-api',
          { path: 'src/auth/jwt.ts', line: 71 },
          0.9,
        ],
        [
          'reads_table',
          nRole,
          nTable,
          'northwind-ledger/core-api',
          { path: 'migrations/0012_export_role.sql', line: 14 },
          1.0,
        ],
        [
          'reads_bucket',
          nPod,
          nBucket,
          'northwind-ledger/infra-k8s',
          { path: 'manifests/ledger-api.yaml', line: 89 },
          0.92,
        ],
      ];
      const edgeIds = [];
      for (const [kind, fromId, toId, repo, ev, strength] of edgeDefs) {
        await tx`
          insert into graph_edges (
            id, kind, from_node, to_node, attrs, source, updated_at, repo, branch, evidence, inferred, strength, last_seen_at
          )
          values (
            ${demoUuid(`gedge:${kind}:${fromId}:${toId}`)}, ${kind}, ${fromId}, ${toId},
            ${tx.json({})}, 'scanner', ${hoursAgo(1)}, ${repo}, 'main', ${tx.json(ev)}, false, ${strength}, ${hoursAgo(1)}
          )
          on conflict (kind, from_node, to_node) do nothing`;
        const [row] = await tx`
          select id from graph_edges where kind = ${kind} and from_node = ${fromId} and to_node = ${toId}`;
        edgeIds.push(row.id);
      }

      // Mark Crown Jewels
      for (const [nk, reason] of [
        [
          'northwind-ledger/core-api|table:public.ledger_accounts',
          'Core financial settlement ledger table (SOC 2 restricted).',
        ],
        [
          'northwind-ledger/infra-k8s|bucket:northwind-settlement-vault',
          'Daily settlement reconciliation archive bucket.',
        ],
      ]) {
        await tx`
          insert into graph_target_marks (natural_key, target, reason, marked_by_kind, marked_by_id, marked_at)
          values (${nk}, true, ${reason}, 'account', ${adminId}, ${daysAgo(6)})
          on conflict (natural_key) do nothing`;
      }

      // Chains (Attack Paths)
      await tx`
        insert into chains (
          id, key, entry_node, target_node, path, weakest_edge, score, status, computed_at,
          repo, branch, kind, rule, severity, title, steps, first_seen_at, last_seen_at,
          live_state, live_reason, live_checked_at
        )
        values (
          ${demoUuid('chain:public-jwt-to-ledger')},
          'northwind-ledger/core-api|main|path:export-to-ledger-accounts',
          ${nEntry}, ${nTable},
          ${tx.json([nEntry, nJwt, nRole, nTable])},
          ${edgeIds[1]}, 96.4, 'open', ${hoursAgo(1)},
          'northwind-ledger/core-api', 'main', 'path', 'public_to_crown_jewel', 'critical',
          'Internet-facing /v1/ledger/export -> KEV JWT bypass -> ledger_export_worker -> public.ledger_accounts',
          ${tx.json([
            {
              node: 'HTTPS /v1/ledger/export (api.acme.example)',
              edge: 'uses_package',
              evidence: 'src/routes/exports.ts:22',
            },
            {
              node: 'northwind-jwt@2.1.4 (KEV GHSA-demo-2026-0042)',
              edge: 'assumes_role',
              evidence: 'src/auth/jwt.ts:71',
            },
            {
              node: 'Role ledger_export_worker (BYPASSRLS)',
              edge: 'reads_table',
              evidence: 'migrations/0012_export_role.sql:14',
            },
            {
              node: 'Crown Jewel: public.ledger_accounts',
              edge: null,
              evidence: 'Marked crown jewel',
            },
          ])},
          ${daysAgo(4)}, ${hoursAgo(1)},
          'confirmed', 'Live catalog confirmed role ledger_export_worker holds SELECT on public.ledger_accounts.', ${hoursAgo(1)}
        )
        on conflict (key) do nothing`;

      await tx`
        insert into chains (
          id, key, entry_node, target_node, path, weakest_edge, score, status, computed_at,
          repo, branch, kind, rule, severity, title, steps, first_seen_at, last_seen_at,
          live_state, live_reason, live_checked_at
        )
        values (
          ${demoUuid('chain:k8s-to-settlement-vault')},
          'northwind-ledger/infra-k8s|main|path:k8s-pod-to-settlement-vault',
          ${nPod}, ${nBucket},
          ${tx.json([nPod, nBucket])},
          ${edgeIds[3]}, 88.5, 'open', ${hoursAgo(1)},
          'northwind-ledger/infra-k8s', 'main', 'combination', 'privileged_workload_to_bucket', 'high',
          'Privileged K8s workload payments/ledger-api-prod -> public-ACL bucket northwind-settlement-vault',
          ${tx.json([
            {
              node: 'K8s Workload payments/ledger-api-prod',
              edge: 'reads_bucket',
              evidence: 'manifests/ledger-api.yaml:89',
            },
            {
              node: 'Crown Jewel: s3://northwind-settlement-vault',
              edge: null,
              evidence: 'Marked crown jewel',
            },
          ])},
          ${daysAgo(3)}, ${hoursAgo(1)},
          'not_checked', 'Static manifest + cloud posture correlation.', null
        )
        on conflict (key) do nothing`;

      // CTEM Risk Scores
      const ctemRows = [
        [
          'osv-kev-vuln',
          97.5,
          4,
          2,
          2.5,
          2.0,
          hoursAgo(12),
          true,
          { kev: true, epss: 0.94, internet_exposed: true, direct_crown_jewel: true },
        ],
        [
          'cspm-s3-public',
          95.0,
          3,
          1,
          2.5,
          2.2,
          hoursAgo(6),
          true,
          { internet_exposed: true, direct_crown_jewel: true, sla_breached: true },
        ],
        [
          'ptaas-idor',
          93.2,
          4,
          1,
          2.2,
          2.0,
          hoursFromNow(18),
          false,
          { internet_exposed: true, live_in_prod: true, direct_crown_jewel: true },
        ],
        [
          'opengrep-ssrf',
          90.4,
          3,
          1,
          2.0,
          1.8,
          hoursFromNow(24),
          false,
          { internet_exposed: true, live_in_prod: true },
        ],
        [
          'gitleaks-key',
          88.0,
          2,
          1,
          2.0,
          1.5,
          hoursFromNow(36),
          false,
          { is_secret: true, live_in_prod: true },
        ],
        [
          'pqc-rsa-2048',
          74.5,
          2,
          1,
          1.5,
          1.2,
          hoursFromNow(240),
          false,
          { is_pqc: true, pqc_harvest_bonus: 10 },
        ],
        ['kspm-privileged', 81.0, 2, 1, 1.8, 1.4, hoursFromNow(120), false, { live_in_prod: true }],
        [
          'host-cis-sshd',
          72.0,
          1,
          0,
          1.2,
          1.5,
          hoursFromNow(180),
          false,
          { internet_exposed: true },
        ],
      ];
      for (const [fkey, score, nodes, jewels, jw, expM, slaDue, breached, factors] of ctemRows) {
        await tx`
          insert into ctem_risk_scores (
            finding_id, composite_score, blast_radius_nodes, reachable_crown_jewels,
            crown_jewel_weight, exposure_multiplier, sla_due_at, sla_breached, factors, computed_at
          )
          values (
            ${findingIds[fkey]}, ${score}, ${nodes}, ${jewels}, ${jw}, ${expM},
            ${slaDue}, ${breached}, ${tx.json(factors)}, ${hoursAgo(1)}
          )
          on conflict (finding_id) do nothing`;
      }

      // 9. Cloud Accounts, Resources & Posture Checks (CSPM / KSPM / Host CIS / Trivy / OWASP LLM)
      const cloudDefs = [
        {
          id: demoUuid('cloud-acct:aws'),
          provider: 'aws',
          key: 'aws-northwind-prod',
          name: 'Acme Cloud AWS Production',
          env: 'production',
          scope: { account_alias: 'northwind-prod', regions: ['us-east-1', 'us-west-2'] },
        },
        {
          id: demoUuid('cloud-acct:k8s'),
          provider: 'kubernetes',
          key: 'k8s-northwind-prod',
          name: 'Northwind Ledger EKS Production',
          env: 'production',
          scope: { cluster: 'northwind-prod-eks', namespaces: ['payments', 'edge'] },
        },
        {
          id: demoUuid('cloud-acct:host'),
          provider: 'ssh_host',
          key: 'host-northwind-bastion',
          name: 'Northwind Bastion Fleet',
          env: 'production',
          scope: { host: 'bastion-01.acme.example', profile: 'CIS-Ubuntu-24.04-L1' },
        },
      ];
      const cloudAcctIds = {};
      for (const ca of cloudDefs) {
        await tx`
          insert into cloud_accounts (
            id, provider, account_key, display_name, environment, scope_config,
            enabled, last_scanned_at, last_status, created_by, created_at, updated_at
          )
          values (
            ${ca.id}, ${ca.provider}, ${ca.key}, ${ca.name}, ${ca.env}, ${tx.json(ca.scope)},
            true, ${hoursAgo(1)}, 'ok', ${adminId}, ${daysAgo(10)}, ${hoursAgo(1)}
          )
          on conflict (provider, account_key) do nothing`;
        const [row] = await tx`
          select id from cloud_accounts where provider = ${ca.provider} and account_key = ${ca.key}`;
        cloudAcctIds[ca.key] = row.id;
      }

      const resDefs = [
        {
          id: demoUuid('cloud-res:bucket'),
          acct: 'aws-northwind-prod',
          asset: 'bucket:northwind-settlement-vault',
          provider: 'aws',
          kind: 'storage_bucket',
          uid: 'arn:aws:s3:::northwind-settlement-vault',
          name: 'northwind-settlement-vault',
          region: 'us-east-1',
          exposure: 'public',
          crownJewel: true,
        },
        {
          id: demoUuid('cloud-res:rds'),
          acct: 'aws-northwind-prod',
          asset: 'cloud:aws:northwind-prod',
          provider: 'aws',
          kind: 'database_instance',
          uid: 'arn:aws:rds:us-east-1:000000000000:db:northwind-ledger-pg17',
          name: 'northwind-ledger-pg17',
          region: 'us-east-1',
          exposure: 'private',
          crownJewel: true,
        },
        {
          id: demoUuid('cloud-res:k8s-workload'),
          acct: 'k8s-northwind-prod',
          asset: 'k8s:northwind-prod-eks',
          provider: 'kubernetes',
          kind: 'k8s_workload',
          uid: 'k8s://northwind-prod-eks/payments/deployment/ledger-api-prod',
          name: 'payments/ledger-api-prod',
          region: 'us-east-1',
          exposure: 'authenticated',
          crownJewel: true,
        },
        {
          id: demoUuid('cloud-res:host-os'),
          acct: 'host-northwind-bastion',
          asset: 'host:bastion-01.acme.example',
          provider: 'ssh_host',
          kind: 'host_os',
          uid: 'host://bastion-01.acme.example',
          name: 'bastion-01.acme.example (Ubuntu 24.04)',
          region: 'us-east-1',
          exposure: 'public',
          crownJewel: false,
        },
      ];
      const cloudResIds = {};
      for (const r of resDefs) {
        await tx`
          insert into cloud_resources (
            id, cloud_account_id, asset_id, provider, resource_kind, resource_uid, name,
            region, exposure, crown_jewel, tags, posture_attrs, first_seen_at, last_seen_at
          )
          values (
            ${r.id}, ${cloudAcctIds[r.acct]}, ${assetIds[r.asset]}, ${r.provider}, ${r.kind},
            ${r.uid}, ${r.name}, ${r.region}, ${r.exposure}, ${r.crownJewel},
            ${tx.json({ org: DEMO_ORG_NAME, env: 'production' })},
            ${tx.json({ encrypted: true })}, ${daysAgo(8)}, ${hoursAgo(1)}
          )
          on conflict (cloud_account_id, resource_kind, resource_uid) do nothing`;
        const [row] = await tx`
          select id from cloud_resources
          where cloud_account_id = ${cloudAcctIds[r.acct]} and resource_kind = ${r.kind} and resource_uid = ${r.uid}`;
        cloudResIds[r.uid] = row.id;
      }

      const postureDefs = [
        [
          'cspm-s3-fail',
          'aws-northwind-prod',
          'arn:aws:s3:::northwind-settlement-vault',
          null,
          'cspm',
          'cspm:aws:s3_public_read_acl',
          'S3 bucket blocks public ACL read access',
          'critical',
          'fail',
          'cspm-s3-public',
          { acl: 'AuthenticatedUsers:READ' },
        ],
        [
          'cspm-rds-pass',
          'aws-northwind-prod',
          'arn:aws:rds:us-east-1:000000000000:db:northwind-ledger-pg17',
          null,
          'cspm',
          'cspm:aws:rds_encryption_at_rest',
          'RDS PostgreSQL 17 cluster enforces KMS encryption at rest',
          'high',
          'pass',
          null,
          { kms_encrypted: true },
        ],
        [
          'cspm-imds-pass',
          'aws-northwind-prod',
          null,
          null,
          'cspm',
          'cspm:aws:imdsv2_required',
          'EC2 instances enforce IMDSv2 session tokens',
          'high',
          'pass',
          null,
          { checked_instances: 12 },
        ],
        [
          'kspm-priv-fail',
          'k8s-northwind-prod',
          'k8s://northwind-prod-eks/payments/deployment/ledger-api-prod',
          infraRepoId,
          'kspm',
          'kspm:privileged_pod_security',
          'Payments namespace workloads disable allowPrivilegeEscalation',
          'high',
          'fail',
          'kspm-privileged',
          { container: 'log-shipper' },
        ],
        [
          'kspm-netpol-pass',
          'k8s-northwind-prod',
          'k8s://northwind-prod-eks/payments/deployment/ledger-api-prod',
          infraRepoId,
          'kspm',
          'kspm:network_policy_default_deny',
          'Default-deny ingress NetworkPolicy attached to payments namespace',
          'medium',
          'pass',
          null,
          { policy: 'payments-default-deny' },
        ],
        [
          'host-sshd-fail',
          'host-northwind-bastion',
          'host://bastion-01.acme.example',
          null,
          'host_cis',
          'host_cis:sshd_max_auth_tries',
          'CIS 5.2.7: SSHD MaxAuthTries is 4 or fewer',
          'high',
          'fail',
          'host-cis-sshd',
          { observed: 6, expected: 4 },
        ],
        [
          'host-ufw-pass',
          'host-northwind-bastion',
          'host://bastion-01.acme.example',
          null,
          'host_cis',
          'host_cis:firewall_active',
          'CIS 3.5.1: Host firewall active with default-deny inbound',
          'medium',
          'pass',
          null,
          { firewall: 'nftables', active: true },
        ],
        [
          'trivy-ro-fail',
          null,
          null,
          infraRepoId,
          'trivy_config',
          'trivy_config:ksv-014-root-filesystem',
          'Container defines readOnlyRootFilesystem: true',
          'high',
          'fail',
          'trivy-container-root',
          { manifest: 'manifests/ledger-api.yaml' },
        ],
        [
          'llm-mcp-warn',
          null,
          null,
          coreRepoId,
          'owasp_llm_mcp',
          'mcp_guard:mcp04_transport_ssrf_boundary',
          'MCP server outbound connectors enforce HTTPS and private-IP blocklists',
          'high',
          'warn',
          'mcp-ssrf-boundary',
          { tool: 'ledger_webhook_preview' },
        ],
      ];
      for (const [
        key,
        acctKey,
        resUid,
        rid,
        engine,
        checkId,
        title,
        sev,
        status,
        fkey,
        ev,
      ] of postureDefs) {
        await tx`
          insert into posture_checks (
            id, cloud_account_id, cloud_resource_id, repo_id, engine, check_id,
            title, severity, status, finding_id, evidence, checked_at
          )
          values (
            ${demoUuid(`posture:${key}`)},
            ${acctKey ? cloudAcctIds[acctKey] : null},
            ${resUid ? cloudResIds[resUid] : null},
            ${rid}, ${engine}, ${checkId}, ${title}, ${sev}, ${status},
            ${fkey ? findingIds[fkey] : null}, ${tx.json(ev)}, ${hoursAgo(1)}
          )
          on conflict (id) do nothing`;
      }

      // 10. Domains, PQC CBOM Assets, Live TLS 1.3 X25519MLKEM768 Probes & SBOM/CBOM Snapshots
      const domainNames = ['acme.example', 'api.acme.example', 'ledger.acme.example'];
      const domainIds = {};
      for (const dname of domainNames) {
        await tx`
          insert into domains (id, name, added_by_kind, added_by_id, created_at, check_state)
          values (
            ${demoUuid(`domain:${dname}`)}, ${dname}, 'account', ${adminId}, ${daysAgo(10)},
            ${tx.json({ checked_at: hoursAgo(1).toISOString(), status: 200, hsts: true, tls: 'TLSv1.3' })}
          )
          on conflict (name) do nothing`;
        const [row] = await tx`select id from domains where name = ${dname}`;
        domainIds[dname] = row.id;
      }

      const pqcAssets = [
        [
          coreRepoId,
          'main',
          'src/tls/edge-config.ts',
          18,
          'protocol',
          'X25519MLKEM768',
          768,
          'kem',
          'hybrid_ready',
          'ML-KEM-1024 (2030)',
          null,
          null,
        ],
        [
          coreRepoId,
          'main',
          'src/crypto/vault.ts',
          33,
          'algorithm',
          'AES-256-GCM',
          256,
          'symmetric',
          'quantum_safe',
          'CNSA 2.0 Compliant',
          null,
          null,
        ],
        [
          coreRepoId,
          'main',
          'src/crypto/digest.ts',
          12,
          'algorithm',
          'SHA-384',
          384,
          'hash',
          'quantum_safe',
          'CNSA 2.0 Compliant',
          null,
          null,
        ],
        [
          coreRepoId,
          'main',
          'src/crypto/receipt-signer.ts',
          42,
          'key',
          'RSA-2048',
          2048,
          'signature',
          'vulnerable_2030',
          'ML-DSA-65 / ML-DSA-87',
          'pqc:rsa-2048-long-lived-signing',
          'pqc-rsa-2048',
        ],
        [
          webRepoId,
          'main',
          'src/auth/token-verify.ts',
          64,
          'jwt',
          'ES256 (ECDSA P-256)',
          256,
          'signature',
          'vulnerable_2030',
          'ML-DSA-65',
          null,
          null,
        ],
        [
          coreRepoId,
          'main',
          'src/legacy/hmac-v1.ts',
          9,
          'algorithm',
          'SHA-1',
          160,
          'hash',
          'deprecated_now',
          'SHA-384',
          null,
          null,
        ],
      ];
      for (const [
        rid,
        br,
        spath,
        line,
        atype,
        alg,
        bits,
        prim,
        pstat,
        target,
        ruleId,
        fkey,
      ] of pqcAssets) {
        await tx`
          insert into pqc_crypto_assets (
            id, repo_id, branch, source_path, line_number, asset_type, algorithm,
            key_size_bits, primitive, pqc_status, cnsa2_target, rule_id, finding_id, observed_at
          )
          values (
            ${demoUuid(`pqc:${spath}:${alg}`)}, ${rid}, ${br}, ${spath}, ${line}, ${atype}, ${alg},
            ${bits}, ${prim}, ${pstat}, ${target}, ${ruleId}, ${fkey ? findingIds[fkey] : null}, ${hoursAgo(1)}
          )
          on conflict (repo_id, branch, source_path, asset_type, algorithm) do nothing`;
      }

      const tlsProbes = [
        [
          'api.acme.example',
          'TLSv1.3',
          'TLS_AES_256_GCM_SHA384',
          'X25519MLKEM768',
          4588,
          true,
          'ecdsa-with-SHA384',
          'EC',
          384,
          'hybrid_ready',
        ],
        [
          'acme.example',
          'TLSv1.3',
          'TLS_AES_256_GCM_SHA384',
          'X25519MLKEM768',
          4588,
          true,
          'ecdsa-with-SHA384',
          'EC',
          384,
          'hybrid_ready',
        ],
        [
          'ledger.acme.example',
          'TLSv1.3',
          'TLS_AES_256_GCM_SHA384',
          'X25519',
          29,
          false,
          'sha256WithRSAEncryption',
          'RSA',
          2048,
          'classical_only',
        ],
      ];
      for (const [host, ver, suite, group, code, hybrid, csig, ckey, cbits, verdict] of tlsProbes) {
        await tx`
          insert into pqc_tls_probes (
            id, domain_id, hostname, port, tls_version, cipher_suite,
            key_exchange_group, key_exchange_code, pqc_hybrid_negotiated,
            cert_sig_alg, cert_key_alg, cert_key_bits, cnsa2_verdict, probed_at
          )
          values (
            ${demoUuid(`tls-probe:${host}`)}, ${domainIds[host]}, ${host}, 443, ${ver}, ${suite},
            ${group}, ${code}, ${hybrid}, ${csig}, ${ckey}, ${cbits}, ${verdict}, ${hoursAgo(1)}
          )
          on conflict (id) do nothing`;
      }

      const sbomDoc = {
        bomFormat: 'CycloneDX',
        specVersion: '1.7',
        metadata: { component: { name: 'northwind-ledger/core-api', version: '2026.12' } },
        components: [
          {
            name: 'northwind-jwt',
            version: '2.1.4',
            type: 'library',
            licenses: [{ license: { id: 'MIT' } }],
          },
          {
            name: 'pg-wire-pool',
            version: '4.3.0',
            type: 'library',
            licenses: [{ license: { id: 'MIT' } }],
          },
        ],
      };
      await tx`
        insert into sbom_snapshots (
          id, repo_id, branch, commit_sha, format, generator, generator_version,
          digest_sha256, component_count, license_summary, vuln_summary, document, created_at
        )
        values (
          ${demoUuid('sbom:core-api-cdx')}, ${coreRepoId}, 'main', ${demoCommitSha('core-api-main')},
          'cyclonedx_1_7', 'syft', '1.26.1', ${sha256Hex(JSON.stringify(sbomDoc))}, 42,
          ${tx.json({ MIT: 34, 'Apache-2.0': 6, 'BSD-3-Clause': 2 })},
          ${tx.json({ critical: 1, high: 2, medium: 3, low: 4 })},
          ${tx.json(sbomDoc)}, ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      const cbomDoc = {
        bomFormat: 'CycloneDX',
        specVersion: '1.7',
        metadata: { component: { name: 'northwind-ledger/core-api-cbom', version: '2026.12' } },
        components: [
          {
            name: 'X25519MLKEM768',
            type: 'cryptographic-asset',
            cryptoProperties: { assetType: 'protocol' },
          },
          {
            name: 'AES-256-GCM',
            type: 'cryptographic-asset',
            cryptoProperties: { assetType: 'algorithm' },
          },
          {
            name: 'RSA-2048',
            type: 'cryptographic-asset',
            cryptoProperties: { assetType: 'related-crypto-material' },
          },
        ],
      };
      await tx`
        insert into sbom_snapshots (
          id, repo_id, branch, commit_sha, format, generator, generator_version,
          digest_sha256, component_count, license_summary, vuln_summary, document, created_at
        )
        values (
          ${demoUuid('sbom:core-api-cbom')}, ${coreRepoId}, 'main', ${demoCommitSha('core-api-main')},
          'cbom_cyclonedx_1_7', 'panoptes_pqc', '1.0.0', ${sha256Hex(JSON.stringify(cbomDoc))}, 6,
          ${tx.json({})},
          ${tx.json({ quantum_safe: 2, hybrid_ready: 1, vulnerable_2030: 2, deprecated_now: 1 })},
          ${tx.json(cbomDoc)}, ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      // 11. Compliance Frameworks (all 7 frameworks) + SLA rules + Evidence Export
      const complianceMappings = [
        [
          'soc2',
          'CC6.1',
          'Logical Access Controls and Secret Hygiene',
          'CC6.1',
          'gitleaks:',
          'scanner',
        ],
        ['iso27001', 'A.8.24', 'Use of Cryptography and Key Management', 'A.8.24', 'pqc:', 'pqc'],
        [
          'nist_csf_2',
          'PR.DS-01',
          'Data-at-Rest Cloud Storage Protection',
          'PR.DS-01',
          'cspm:aws:s3',
          'cloud_posture',
        ],
        [
          'cis',
          'CIS-4.1',
          'Secure Configuration of Enterprise Assets and Hosts',
          'CIS-4.1',
          'host_cis:',
          'cloud_posture',
        ],
        [
          'owasp_asvs',
          'V13.2',
          'Server-Side Request Forgery Prevention',
          'ASVS-13.2',
          'opengrep:panoptes-ts-ssrf',
          'scanner',
        ],
        [
          'owasp_llm',
          'LLM07',
          'Insecure Plugin and MCP Tool Boundary Controls',
          'LLM-07',
          'mcp_guard:',
          'posture',
        ],
        [
          'cnsa2_pqc',
          'CNSA-2.0-TLS',
          'Hybrid Post-Quantum TLS 1.3 (X25519MLKEM768) Adoption',
          'CNSA-TLS',
          'pqc:',
          'pqc',
        ],
      ];
      for (const [fw, cid, title, deskId, prefix, fsrc] of complianceMappings) {
        await tx`
          insert into control_rule_mappings (
            id, framework, control_id, control_title, desk_control_id, rule_prefix,
            finding_source, enabled, notes, updated_by, created_at, updated_at
          )
          values (
            ${demoUuid(`crm:${fw}:${cid}:${prefix}`)}, ${fw}, ${cid}, ${title}, ${deskId},
            ${prefix}, ${fsrc}, true, 'Synthetic Northwind Ledger compliance mapping.',
            ${adminId}, ${daysAgo(7)}, ${hoursAgo(2)}
          )
          on conflict (framework, control_id, rule_prefix) do nothing`;
      }

      const slaOverrides = [
        ['soc2', 'critical', 48, 24, 75],
        ['soc2', 'high', 168, 48, 80],
        ['cnsa2_pqc', 'high', 720, 168, 80],
      ];
      for (const [fw, sev, remH, retH, escPct] of slaOverrides) {
        await tx`
          insert into compliance_sla_rules (
            id, framework, severity, remediate_within_hours, retest_within_hours, escalate_at_pct, updated_by, updated_at
          )
          values (
            ${demoUuid(`sla:${fw}:${sev}`)}, ${fw}, ${sev}, ${remH}, ${retH}, ${escPct}, ${adminId}, ${daysAgo(5)}
          )
          on conflict (framework, severity) do nothing`;
      }

      const exportSummary = {
        organization: DEMO_ORG_NAME,
        frameworks_evaluated: 7,
        passed_controls: 18,
        failed_controls: 7,
        warn_controls: 3,
        not_run_controls: 2,
      };
      await tx`
        insert into compliance_evidence_exports (id, framework, format, digest_sha256, summary, created_by, created_at)
        values (
          ${demoUuid('compliance-export:all')}, 'all', 'oscal_summary',
          ${sha256Hex(JSON.stringify(exportSummary))}, ${tx.json(exportSummary)}, ${adminId}, ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      // 12. MITRE ATT&CK Coverage Snapshot + Defensive STRIDE Threat Model
      const mitreMatrix = {
        framework_version: 'enterprise-v16',
        url: 'https://attack.mitre.org/versions/v16/',
        total_rules_yaml: 86,
        enabled_rules_count: 9,
        total_techniques: 28,
        covered_techniques: 14,
        partial_techniques: 9,
        blind_spot_techniques: 5,
        coverage_pct: 66.1,
        tactics: [
          {
            id: 'TA0001',
            name: 'Initial Access',
            short_name: 'initial-access',
            total_techniques: 4,
            covered: 3,
            partial: 1,
            blind_spot: 0,
            coverage_pct: 87.5,
          },
          {
            id: 'TA0004',
            name: 'Privilege Escalation',
            short_name: 'privilege-escalation',
            total_techniques: 3,
            covered: 2,
            partial: 1,
            blind_spot: 0,
            coverage_pct: 83.3,
          },
          {
            id: 'TA0006',
            name: 'Credential Access',
            short_name: 'credential-access',
            total_techniques: 4,
            covered: 2,
            partial: 2,
            blind_spot: 0,
            coverage_pct: 75.0,
          },
          {
            id: 'TA0010',
            name: 'Exfiltration',
            short_name: 'exfiltration',
            total_techniques: 2,
            covered: 2,
            partial: 0,
            blind_spot: 0,
            coverage_pct: 100.0,
          },
        ],
        techniques: [
          {
            id: 'T1078',
            name: 'Valid Accounts',
            tactics: ['TA0001', 'TA0004'],
            status: 'covered',
            active_rules: 1,
            installed_rules: 1,
            posture_signals: 2,
            rules: [
              {
                key: 'unfamiliar_region',
                title: 'Sign-in from unfamiliar region',
                severity: 'medium',
                installed: true,
                enabled: true,
                last_run_at: hoursAgo(1).toISOString(),
              },
            ],
            recommendation: 'Maintain Okta and OIDC sign-in anomaly monitoring.',
          },
          {
            id: 'T1098',
            name: 'Account Manipulation',
            tactics: ['TA0003', 'TA0004'],
            status: 'covered',
            active_rules: 1,
            installed_rules: 1,
            posture_signals: 2,
            rules: [
              {
                key: 'role_then_export',
                title: 'Privilege elevation followed by bulk export',
                severity: 'critical',
                installed: true,
                enabled: true,
                last_run_at: hoursAgo(1).toISOString(),
              },
            ],
            recommendation: 'Retain mandatory admin approval on role elevation.',
          },
          {
            id: 'T1552.001',
            name: 'Unsecured Credentials: Credentials In Files',
            tactics: ['TA0006'],
            status: 'partial',
            active_rules: 0,
            installed_rules: 0,
            posture_signals: 2,
            rules: [],
            recommendation:
              'Pair Gitleaks/Kingfisher static checks with runtime secret-use anomaly rules.',
          },
          {
            id: 'T1059',
            name: 'Command and Scripting Interpreter',
            tactics: ['TA0002'],
            status: 'blind_spot',
            active_rules: 0,
            installed_rules: 0,
            posture_signals: 0,
            rules: [],
            recommendation: 'Enable read-only container/host process execution audit telemetry.',
          },
        ],
        blind_spot_recommendations: [
          {
            technique_id: 'T1059',
            technique_name: 'Command and Scripting Interpreter',
            tactics: ['TA0002'],
            recommendation: 'Add read-only host auditd or Kubernetes runtime telemetry.',
          },
        ],
        unmapped_rules: [],
      };
      await tx`
        insert into mitre_coverage_snapshots (
          id, framework_version, covered_techniques, partial_techniques, blind_spot_techniques, matrix, created_at
        )
        values (
          ${demoUuid('mitre:enterprise-v16')}, 'enterprise-v16', 14, 9, 5,
          ${tx.json(mitreMatrix)}, ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      const strideMatrix = {
        Spoofing: {
          threats: ['Forged JWT algorithm confusion on northwind-jwt 2.1.4'],
          mitigations: ['OIDC PKCE S256 with strict iss/aud/nonce verification'],
          gaps: ['Upgrade northwind-jwt to 2.4.0 on apps/ledger-api'],
        },
        Tampering: {
          threats: ['Mutable GitHub Actions tag compromise in deploy.yml'],
          mitigations: ['Append-only audit_log and SHA-256 migration ledger'],
          gaps: ['Pin all GitHub Actions to 40-char commit SHAs'],
        },
        Repudiation: {
          threats: ['Unattributed bulk ledger exports'],
          mitigations: ['Every write capability records actor and redacted args in audit_log'],
          gaps: ['Add immutable export receipt digest signing with ML-DSA-65'],
        },
        'Information Disclosure': {
          threats: ['Cross-tenant IDOR on /v1/ledger/export and permissive S3 ACL'],
          mitigations: ['Row-level security on ledger tables and TLS 1.3 X25519MLKEM768'],
          gaps: ['Remove AuthenticatedUsers ACL on northwind-settlement-vault'],
        },
        'Denial of Service': {
          threats: ['API token burst saturating settlement webhook handler'],
          mitigations: ['Per-peer authentication rate limits and request body ceilings'],
          gaps: ['Add per-tenant export concurrency quota'],
        },
        'Elevation of Privilege': {
          threats: ['Privileged sidecar container in payments namespace'],
          mitigations: ['Least-privilege panoptes_app and panoptes_scanner DB roles'],
          gaps: ['Enforce Restricted Pod Security Standard on payments namespace'],
        },
      };
      const tabletopScenarios = [
        {
          title: 'Defensive Tabletop: Role Elevation to Bulk Financial Export',
          hypothesis:
            'An unauthorized role change precedes a high-volume export from public.ledger_accounts.',
          detection_check:
            'Verify role_then_export and repeated_exports rules fire within 5 minutes on synthetic replay.',
          expected_alert:
            'Critical alert linking identity, network tag, and target service Northwind Ledger Core API.',
          hardening_action: 'Require dual-control approval for billing_export role grants.',
        },
        {
          title: 'Defensive Tabletop: Harvest-Now Decrypt-Later TLS Audit',
          hypothesis:
            'Legacy TLS endpoints negotiate classical X25519 without post-quantum hybrid KEM.',
          detection_check:
            'Run Panoptes PQC TLS probe across acme.example domains and verify X25519MLKEM768 negotiation.',
          expected_alert:
            'Classical-only verdict surfaced on ledger.acme.example in PQC Readiness screen.',
          hardening_action:
            'Enable hybrid X25519MLKEM768 key exchange on ledger.acme.example edge proxy.',
        },
      ];
      const llmMcpAudit = {
        score_pct: 83,
        checks: [
          {
            check_id: 'mcp_guard:mcp01_token_scope',
            title: 'Scoped least-privilege MCP bearer tokens',
            status: 'pass',
          },
          {
            check_id: 'mcp_guard:mcp02_untrusted_framing',
            title: 'Untrusted data framing preserved across prompts',
            status: 'pass',
          },
          {
            check_id: 'mcp_guard:mcp04_transport_ssrf_boundary',
            title: 'MCP outbound SSRF private-IP blocklist',
            status: 'warn',
          },
        ],
      };
      await tx`
        insert into threat_model_snapshots (
          id, scope_kind, scope_key, generator, stride_matrix, tabletop_scenarios,
          llm_mcp_audit, evidence_hash, created_by, created_at
        )
        values (
          ${demoUuid('threat-model:northwind-core')}, 'service', 'northwind-ledger-core-api',
          'deterministic', ${tx.json(strideMatrix)}, ${tx.json(tabletopScenarios)},
          ${tx.json(llmMcpAudit)}, ${sha256Hex(JSON.stringify(strideMatrix))}, ${adminId}, ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      // 13. PTaaS Engagement & Proof-of-Fix Retests
      const engagementId = demoUuid('pentest:q4-2026');
      await tx`
        insert into pentest_engagements (
          id, title, vendor_or_team, methodology, scope_summary, target_repos, target_domains,
          status, started_at, ended_at, report_digest_sha256, intake_report_id, created_by, created_at, updated_at
        )
        values (
          ${engagementId},
          'Q4 2026 Northwind Ledger Core API & Cloud Assessment',
          'Northwind Internal Security Team',
          'gray_box',
          'Authorized gray-box assessment of Northwind Ledger API authorization, webhook SSRF boundaries, and Acme Cloud posture.',
          ${['northwind-ledger/core-api', 'northwind-ledger/infra-k8s']},
          ${['api.acme.example', 'ledger.acme.example']},
          'retesting', ${daysAgo(14)}, ${daysAgo(4)},
          ${sha256Hex('demo-pentest-report-q4-2026')},
          ${reportIds['northwind-ledger/core-api:apps/ledger-api']},
          ${adminId}, ${daysAgo(14)}, ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into pentest_retests (
          id, engagement_id, finding_id, verification_mode, status,
          requested_by, verified_by, evidence_summary, evidence_digest_sha256,
          requested_at, completed_at
        )
        values (
          ${demoUuid('retest:csrf-verified')}, ${engagementId}, ${findingIds['ptaas-fixed-csrf']},
          'static_scan', 'verified_fixed', ${ownerElena}, ${adminId},
          'Static scan confirmed assertBrowserWrite enforces strict Origin header and SameSite=Strict cookies on webhook rotation.',
          ${sha256Hex('retest-csrf-verified-fixed')}, ${daysAgo(2)}, ${hoursAgo(6)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into pentest_retests (
          id, engagement_id, finding_id, verification_mode, status,
          requested_by, evidence_summary, requested_at
        )
        values (
          ${demoUuid('retest:idor-requested')}, ${engagementId}, ${findingIds['ptaas-idor']},
          'passive_probe', 'requested', ${ownerElena},
          'Awaiting tenant-scope patch deployment on api.acme.example before running defensive retest verification.',
          ${hoursAgo(3)}
        )
        on conflict (id) do nothing`;

      // 14. Provider Feeds (Read-Only Checkpoints)
      const feedDefs = [
        [
          'provider-github',
          'github',
          'northwind-ledger/core-api',
          124,
          'success',
          'production',
          demoCommitSha('core-api-main'),
        ],
        ['provider-aws', 'aws', 'Acme Cloud AWS Production (CloudTrail)', 842, null, null, null],
        [
          'provider-cloudflare',
          'cloudflare',
          'acme.example Edge & Access Audit',
          310,
          null,
          null,
          null,
        ],
        ['provider-okta', 'okta', 'Northwind Ledger Workforce Identity', 196, null, null, null],
        [
          'provider-stripe',
          'stripe',
          'Northwind Settlement Events (Test Mode)',
          58,
          null,
          null,
          null,
        ],
      ];
      for (const [source, provider, label, total, depState, depEnv, sha] of feedDefs) {
        await tx`
          insert into provider_feeds (
            source, provider, label, current_scope, configured, created_at,
            next_attempt_at, last_attempt_at, last_ok_at, collected_through, last_usable_at,
            last_received, last_inserted, inserted_total,
            deployment_state, deployment_environment, deployment_at, commit_sha
          )
          values (
            ${source}, ${provider}, ${label}, true, true, ${daysAgo(10)},
            ${hoursFromNow(1)}, ${hoursAgo(1)}, ${hoursAgo(1)}, ${hoursAgo(1)}, ${hoursAgo(1)},
            12, 12, ${total}, ${depState}, ${depEnv}, ${depState ? hoursAgo(3) : null}, ${sha}
          )
          on conflict (source) do nothing`;
      }

      // 15. CIEM & DSPM Data Classifications (for /access-data screen)
      const ciemSnapId = demoUuid('ciem:core-api-snap');
      await tx`
        insert into ciem_snapshots (id, repo_id, branch, commit_sha, source, summary, created_at)
        values (
          ${ciemSnapId}, ${coreRepoId}, 'main', ${demoCommitSha('core-api-main')}, 'combined',
          ${tx.json({ principals: 6, overly_permissive: 2, bypass_rls: 1 })}, ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      const [existingCiemEntries] = await tx`
        select count(*)::int as n from ciem_access_entries where snapshot_id = ${ciemSnapId}`;
      if ((existingCiemEntries?.n ?? 0) === 0) {
        await tx`
          insert into ciem_access_entries (
            id, snapshot_id, repo_id, branch, principal, principal_kind, resource_kind,
            resource_name, privilege, overly_permissive, risk_reason, source_path, observed_at
          )
          values (
            ${demoUuid('ciem-entry:1')}, ${ciemSnapId}, ${coreRepoId}, 'main',
            'ledger_export_worker', 'role', 'table', 'public.ledger_accounts',
            'bypass_rls', true, 'Role bypasses row-level security on financial ledger table.',
            'migrations/0012_export_role.sql', ${hoursAgo(1)}
          )
          on conflict (id) do nothing`;
      }

      const dspmRows = [
        [
          'table',
          'public.ledger_accounts',
          'financial',
          'private',
          'encrypted',
          'asset:repo:core-api',
          'Core settlement account balances and wire instructions.',
        ],
        [
          'bucket',
          's3://northwind-settlement-vault',
          'financial',
          'public',
          'encrypted',
          'asset:bucket:settlement',
          'Daily settlement reconciliation exports (remediation open).',
        ],
        [
          'table',
          'public.customer_profiles',
          'pii',
          'authenticated',
          'encrypted',
          'asset:repo:core-api',
          'Synthetic customer contact records protected by RLS.',
        ],
      ];
      for (const [rkind, rkey, dclass, exp, enc, assetKeyName, reason] of dspmRows) {
        const assetMap = {
          'asset:repo:core-api': assetIds['repo:northwind-ledger/core-api'],
          'asset:bucket:settlement': assetIds['bucket:northwind-settlement-vault'],
        };
        await tx`
          insert into data_classifications (
            id, asset_id, repo_id, resource_kind, resource_key, data_class,
            exposure, encryption, owner_account_id, source, reason, classified_at, updated_at
          )
          values (
            ${demoUuid(`dspm:${rkind}:${rkey}`)}, ${assetMap[assetKeyName]}, ${coreRepoId},
            ${rkind}, ${rkey}, ${dclass}, ${exp}, ${enc}, ${ownerElena}, 'scanner',
            ${reason}, ${daysAgo(5)}, ${hoursAgo(1)}
          )
          on conflict (resource_kind, resource_key) do nothing`;
      }

      const signinUrl = new URL('/signin', publicUrl);
      signinUrl.searchParams.set('token', signinToken);

      return {
        adminEmail: DEMO_ADMIN_EMAIL,
        adminId,
        signinUrl: signinUrl.toString(),
        signinExpiresAt: signinExpiresAt.toISOString(),
        seeded: {
          repos: repoDefs.length,
          assets: assetDefs.length,
          services: serviceDefs.length,
          findings: findingDefs.length,
          cases: 2,
          chains: 2,
          ctemRiskScores: ctemRows.length,
          cloudAccounts: cloudDefs.length,
          postureChecks: postureDefs.length,
          pqcCryptoAssets: pqcAssets.length,
          pqcTlsProbes: tlsProbes.length,
          complianceMappings: complianceMappings.length,
          pentestEngagements: 1,
          pentestRetests: 2,
          providerFeeds: feedDefs.length,
        },
      };
    });

    return result;
  } finally {
    await sql.end({ timeout: 5 });
  }
}

if (isCommand(import.meta)) {
  try {
    const config = resolveDemoSeedConfig(process.env);
    const outcome = await seedDemoDatabase(config);
    process.stdout.write(
      [
        `Panoptes live demo data seeded for ${DEMO_ORG_NAME} (${DEMO_DOMAIN}).`,
        `Admin account: ${outcome.adminEmail}`,
        `One-time sign-in URL (valid 15 minutes):`,
        `  ${outcome.signinUrl}`,
        `Seeded counts: ${outcome.seeded.repos} repos, ${outcome.seeded.services} services, ${outcome.seeded.findings} findings across 10 engines, ${outcome.seeded.cases} open cases, ${outcome.seeded.chains} attack paths, ${outcome.seeded.postureChecks} posture checks, ${outcome.seeded.pqcTlsProbes} PQC TLS probes.`,
        '',
      ].join('\n')
    );
  } catch (error) {
    process.stderr.write(`demo-seed: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}
