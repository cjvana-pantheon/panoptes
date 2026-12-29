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

      // 16. Behavioral Intelligence v2: 48-feature profiles, multi-actor campaign, and explainable ML insights
      const behavioralModelVersion = 'panoptes-behavioral-v2.0.0';
      const buildDemoFeatures = (overrides) => ({
        event_count_log1p: 2.4,
        window_duration_hours: 24,
        events_per_hour_log1p: 0.7,
        baseline_velocity_ratio: 1.0,
        baseline_mad_zscore: 0.2,
        peer_velocity_ratio: 1.0,
        has_baseline_history: 1,
        failure_ratio: 0.02,
        denied_ratio: 0.01,
        auth_failure_count_log1p: 0,
        distinct_actions_ratio: 0.25,
        action_entropy: 0.35,
        target_entropy: 0.28,
        distinct_targets_log1p: 1.38,
        distinct_networks_log1p: 0.69,
        distinct_countries_log1p: 0.69,
        distinct_asns_log1p: 0.69,
        distinct_user_agents_log1p: 0.69,
        novel_country_ratio: 0,
        novel_asn_ratio: 0,
        novel_network_ratio: 0,
        threat_list_hit_ratio: 0,
        circadian_anomaly_score: 0.05,
        off_hours_ratio: 0.04,
        inter_arrival_cv: 0.9,
        beaconing_regularity: 0.1,
        burstiness_fano: 1.2,
        impossible_travel_score: 0,
        markov_transition_surprise: 0.08,
        kill_chain_depth: 0,
        priv_action_ratio: 0,
        exfil_action_ratio: 0,
        persistence_action_ratio: 0,
        evasion_destructive_ratio: 0,
        is_privileged_actor: 0,
        cross_actor_campaign_signal: 0,
        fft_beaconing_power: 0.08,
        inter_arrival_entropy: 0.72,
        ewma_velocity_acceleration: 0.15,
        session_ja3_ua_drift: 0.02,
        waf_block_to_bypass_ratio: 0,
        edr_runtime_alert_density: 0,
        edr_priv_or_escape_signal: 0,
        siem_ioc_hit_ratio: 0,
        siem_k8s_or_cloud_admin_ratio: 0,
        target_sensitivity_weighted_ratio: 0.12,
        peer_group_cosine_distance: 0.08,
        dwell_time_persistence_score: 0,
        ...overrides,
      });

      const behavioralProfiles = [
        {
          id: demoUuid('behavioral-profile:ci-api-key'),
          source: 'provider-aws',
          subject_kind: 'api_key',
          subject_id: 'nw_tok_settlement_ci',
          window_name: '24h',
          anomaly_score: 94,
          ml_pattern_class: 'privilege_escalation_chain',
          ml_confidence: 0.93,
          autoencoder_error: 4.82,
          epistemic_uncertainty: 0.042,
          mahalanobis_distance: 13.84,
          counterfactuals: [
            {
              feature: 'priv_action_ratio',
              current_value: 0.32,
              target_value: 0.02,
              projected_score: 61,
              score_delta: -33,
              summary:
                'Nudging priv_action_ratio from 0.32 toward benign baseline 0.02 lowers anomaly score from 94 to 61 (-33).',
            },
            {
              feature: 'threat_list_hit_ratio',
              current_value: 0.85,
              target_value: 0,
              projected_score: 44,
              score_delta: -50,
              summary:
                'Eliminating threat_list_hit_ratio (0.85 -> 0) lowers anomaly score from 94 to 44 (-50).',
            },
          ],
          feature_vector: buildDemoFeatures({
            event_count_log1p: 6.04,
            events_per_hour_log1p: 2.91,
            baseline_velocity_ratio: 7.4,
            baseline_mad_zscore: 11.2,
            failure_ratio: 0.61,
            denied_ratio: 0.48,
            auth_failure_count_log1p: 5.1,
            novel_network_ratio: 1.0,
            threat_list_hit_ratio: 0.85,
            off_hours_ratio: 0.92,
            markov_transition_surprise: 0.91,
            kill_chain_depth: 0.5,
            priv_action_ratio: 0.32,
            exfil_action_ratio: 0.27,
            is_privileged_actor: 1,
            cross_actor_campaign_signal: 0.89,
            siem_ioc_hit_ratio: 0.62,
            siem_k8s_or_cloud_admin_ratio: 0.41,
            target_sensitivity_weighted_ratio: 0.88,
            peer_group_cosine_distance: 0.79,
          }),
          top_attributions: [
            {
              feature: 'priv_action_ratio',
              value: 0.32,
              attribution: 0.41,
              direction: 'risk_up',
            },
            {
              feature: 'baseline_mad_zscore',
              value: 11.2,
              attribution: 0.33,
              direction: 'risk_up',
            },
            {
              feature: 'threat_list_hit_ratio',
              value: 0.85,
              attribution: 0.24,
              direction: 'risk_up',
            },
          ],
          baseline_deviations: {
            velocity_ratio: 7.4,
            mad_zscore: 11.2,
            off_hours_ratio: 0.92,
            novel_network_ratio: 1.0,
          },
          event_count: 418,
        },
        {
          id: demoUuid('behavioral-profile:settlement-ops'),
          source: 'provider-okta',
          subject_kind: 'user',
          subject_id: 'svc-settlement-ops@acme.example',
          window_name: '24h',
          anomaly_score: 86,
          ml_pattern_class: 'data_exfiltration_staging',
          ml_confidence: 0.89,
          autoencoder_error: 3.41,
          epistemic_uncertainty: 0.068,
          mahalanobis_distance: 11.25,
          counterfactuals: [
            {
              feature: 'exfil_action_ratio',
              current_value: 0.44,
              target_value: 0.01,
              projected_score: 52,
              score_delta: -34,
              summary:
                'Nudging exfil_action_ratio from 0.44 toward benign baseline 0.01 lowers anomaly score from 86 to 52 (-34).',
            },
          ],
          feature_vector: buildDemoFeatures({
            event_count_log1p: 5.11,
            events_per_hour_log1p: 2.05,
            baseline_velocity_ratio: 5.2,
            baseline_mad_zscore: 8.6,
            novel_country_ratio: 0.5,
            novel_network_ratio: 0.88,
            circadian_anomaly_score: 0.87,
            off_hours_ratio: 0.89,
            markov_transition_surprise: 0.82,
            kill_chain_depth: 0.33,
            exfil_action_ratio: 0.44,
            is_privileged_actor: 1,
            cross_actor_campaign_signal: 0.84,
            target_sensitivity_weighted_ratio: 0.91,
            peer_group_cosine_distance: 0.74,
            dwell_time_persistence_score: 0.43,
          }),
          top_attributions: [
            {
              feature: 'exfil_action_ratio',
              value: 0.44,
              attribution: 0.38,
              direction: 'risk_up',
            },
            {
              feature: 'circadian_anomaly_score',
              value: 0.87,
              attribution: 0.29,
              direction: 'risk_up',
            },
            {
              feature: 'cross_actor_campaign_signal',
              value: 0.84,
              attribution: 0.22,
              direction: 'risk_up',
            },
          ],
          baseline_deviations: {
            velocity_ratio: 5.2,
            mad_zscore: 8.6,
            off_hours_ratio: 0.89,
            novel_network_ratio: 0.88,
          },
          event_count: 164,
        },
        {
          id: demoUuid('behavioral-profile:waf-evasion-edge'),
          source: 'provider-cloudflare',
          subject_kind: 'network',
          subject_id: '198.51.100.42',
          window_name: '24h',
          anomaly_score: 91,
          ml_pattern_class: 'waf_evasion_origin_probe',
          ml_confidence: 0.95,
          autoencoder_error: 5.14,
          epistemic_uncertainty: 0.031,
          mahalanobis_distance: 15.62,
          counterfactuals: [
            {
              feature: 'waf_block_to_bypass_ratio',
              current_value: 0.64,
              target_value: 0,
              projected_score: 48,
              score_delta: -43,
              summary:
                'Nudging waf_block_to_bypass_ratio from 0.64 toward benign baseline 0 lowers anomaly score from 91 to 48 (-43).',
            },
            {
              feature: 'edr_runtime_alert_density',
              current_value: 2.1,
              target_value: 0,
              projected_score: 29,
              score_delta: -62,
              summary:
                'Removing correlated edr_runtime_alert_density (2.1 -> 0) lowers anomaly score from 91 to 29 (-62).',
            },
          ],
          feature_vector: buildDemoFeatures({
            event_count_log1p: 4.92,
            events_per_hour_log1p: 2.4,
            baseline_velocity_ratio: 6.1,
            baseline_mad_zscore: 9.4,
            failure_ratio: 0.42,
            denied_ratio: 0.35,
            novel_network_ratio: 1.0,
            threat_list_hit_ratio: 0.72,
            session_ja3_ua_drift: 0.68,
            waf_block_to_bypass_ratio: 0.64,
            edr_runtime_alert_density: 2.1,
            siem_ioc_hit_ratio: 0.54,
            target_sensitivity_weighted_ratio: 0.76,
          }),
          top_attributions: [
            {
              feature: 'waf_block_to_bypass_ratio',
              value: 0.64,
              attribution: 0.46,
              direction: 'risk_up',
            },
            {
              feature: 'session_ja3_ua_drift',
              value: 0.68,
              attribution: 0.27,
              direction: 'risk_up',
            },
            {
              feature: 'edr_runtime_alert_density',
              value: 2.1,
              attribution: 0.21,
              direction: 'risk_up',
            },
          ],
          baseline_deviations: {
            velocity_ratio: 6.1,
            mad_zscore: 9.4,
            waf_block_to_bypass_ratio: 0.64,
            novel_network_ratio: 1.0,
          },
          event_count: 136,
        },
        {
          id: demoUuid('behavioral-profile:mcp-agent-token'),
          source: 'panoptes-mcp',
          subject_kind: 'api_key',
          subject_id: 'nw_mcp_billing_agent_01',
          window_name: '24h',
          anomaly_score: 88,
          ml_pattern_class: 'ai_agent_mcp_abuse',
          ml_confidence: 0.94,
          autoencoder_error: 4.35,
          epistemic_uncertainty: 0.028,
          mahalanobis_distance: 12.91,
          counterfactuals: [
            {
              feature: 'target_sensitivity_weighted_ratio',
              current_value: 0.89,
              target_value: 0.12,
              projected_score: 49,
              score_delta: -39,
              summary:
                'Nudging target_sensitivity_weighted_ratio from 0.89 toward benign baseline 0.12 lowers anomaly score from 88 to 49 (-39).',
            },
            {
              feature: 'ewma_velocity_acceleration',
              current_value: 8.4,
              target_value: 0.2,
              projected_score: 36,
              score_delta: -52,
              summary:
                'Nudging ewma_velocity_acceleration from 8.4 toward benign baseline 0.2 lowers anomaly score from 88 to 36 (-52).',
            },
          ],
          feature_vector: buildDemoFeatures({
            event_count_log1p: 5.42,
            events_per_hour_log1p: 3.85,
            baseline_velocity_ratio: 8.9,
            baseline_mad_zscore: 9.1,
            denied_ratio: 0.24,
            distinct_actions_ratio: 0.58,
            action_entropy: 0.88,
            target_entropy: 0.92,
            distinct_targets_log1p: 3.4,
            is_privileged_actor: 0.5,
            ewma_velocity_acceleration: 8.4,
            target_sensitivity_weighted_ratio: 0.89,
            peer_group_cosine_distance: 0.78,
          }),
          top_attributions: [
            {
              feature: 'target_sensitivity_weighted_ratio',
              value: 0.89,
              attribution: 0.42,
              direction: 'risk_up',
            },
            {
              feature: 'ewma_velocity_acceleration',
              value: 8.4,
              attribution: 0.34,
              direction: 'risk_up',
            },
            {
              feature: 'peer_group_cosine_distance',
              value: 0.78,
              attribution: 0.23,
              direction: 'risk_up',
            },
          ],
          baseline_deviations: {
            velocity_ratio: 8.9,
            mad_zscore: 9.1,
            ewma_velocity_acceleration: 8.4,
            peer_group_cosine_distance: 0.78,
          },
          event_count: 224,
        },
        {
          id: demoUuid('behavioral-profile:benign-elena'),
          source: 'provider-github',
          subject_kind: 'user',
          subject_id: 'elena.park@northwind.example',
          window_name: '7d',
          anomaly_score: 8,
          ml_pattern_class: 'benign_routine',
          ml_confidence: 0.99,
          autoencoder_error: 0.14,
          epistemic_uncertainty: 0.004,
          mahalanobis_distance: 3.92,
          counterfactuals: [],
          feature_vector: buildDemoFeatures({
            event_count_log1p: 4.5,
            window_duration_hours: 168,
            events_per_hour_log1p: 0.42,
            baseline_velocity_ratio: 1.04,
            baseline_mad_zscore: 0.15,
            circadian_anomaly_score: 0.04,
            off_hours_ratio: 0.02,
          }),
          top_attributions: [
            {
              feature: 'has_baseline_history',
              value: 1,
              attribution: -0.26,
              direction: 'risk_down',
            },
            {
              feature: 'circadian_anomaly_score',
              value: 0.04,
              attribution: -0.18,
              direction: 'risk_down',
            },
          ],
          baseline_deviations: {
            velocity_ratio: 1.04,
            mad_zscore: 0.15,
            off_hours_ratio: 0.02,
            novel_network_ratio: 0,
          },
          event_count: 89,
        },
      ];
      for (const prof of behavioralProfiles) {
        await tx`
          insert into behavioral_profiles (
            id, source, subject_kind, subject_id, window_name, anomaly_score,
            ml_pattern_class, ml_confidence, autoencoder_error,
            epistemic_uncertainty, mahalanobis_distance, counterfactuals,
            feature_vector, top_attributions, baseline_deviations,
            model_version, event_count, computed_at
          )
          values (
            ${prof.id}, ${prof.source}, ${prof.subject_kind}, ${prof.subject_id}, ${prof.window_name},
            ${prof.anomaly_score}, ${prof.ml_pattern_class}, ${prof.ml_confidence},
            ${prof.autoencoder_error}, ${prof.epistemic_uncertainty}, ${prof.mahalanobis_distance},
            ${tx.json(prof.counterfactuals)}, ${tx.json(prof.feature_vector)},
            ${tx.json(prof.top_attributions)}, ${tx.json(prof.baseline_deviations)},
            ${behavioralModelVersion}, ${prof.event_count}, ${hoursAgo(1)}
          )
          on conflict (source, subject_kind, subject_id, window_name) do nothing`;
      }

      const behavioralCampaignKey = 'demo:northwind:campaign:settlement-exfil-wave';
      await tx`
        insert into behavioral_campaigns (
          id, campaign_key, source, pattern_class, severity, status, title, summary,
          confidence, shared_indicators, actor_keys, insight_count,
          first_seen_at, last_seen_at, updated_at
        )
        values (
          ${demoUuid('behavioral-campaign:settlement-exfil')},
          ${behavioralCampaignKey},
          'provider-okta',
          'data_exfiltration_staging',
          'critical',
          'active',
          'Coordinated settlement token abuse and off-hours ledger export staging',
          'Two Northwind Ledger identities (svc-settlement-ops@acme.example and nw_tok_settlement_ci) operated across shared RFC 5737 TEST-NET prefixes (198.51.100.0/24 and 203.0.113.0/24) targeting /v1/ledger/export and s3://northwind-settlement-vault outside normal operating hours.',
          0.91,
          ${tx.json({
            networks: ['198.51.100.0/24', '203.0.113.0/24'],
            targets: ['api.acme.example:/v1/ledger/export', 's3://northwind-settlement-vault'],
            user_agents: ['NorthwindSync/0.9-unverified'],
          })},
          ${['user:svc-settlement-ops@acme.example', 'api_key:nw_tok_settlement_ci']},
          2,
          ${hoursAgo(9)},
          ${hoursAgo(1)},
          ${hoursAgo(1)}
        )
        on conflict (campaign_key) do nothing`;
      const [campaignRow] = await tx`
        select id from behavioral_campaigns where campaign_key = ${behavioralCampaignKey}`;
      const behavioralCampaignId = campaignRow.id;

      const behavioralInsights = [
        {
          id: demoUuid('behavioral-insight:priv-esc'),
          fingerprint: 'demo:northwind:behavioral:priv-esc-chain',
          source: 'provider-okta',
          subject_kind: 'user',
          subject_id: 'svc-settlement-ops@acme.example',
          pattern_class: 'privilege_escalation_chain',
          severity: 'critical',
          status: 'open',
          anomaly_score: 94,
          ml_confidence: 0.93,
          autoencoder_error: 4.82,
          epistemic_uncertainty: 0.042,
          mahalanobis_distance: 13.84,
          markov_surprise: 0.91,
          beaconing_score: 0.18,
          kill_chain_stages: ['initial_access', 'privilege_escalation', 'collection'],
          mitre_techniques: ['T1098', 'T1078'],
          title: 'Privilege escalation chain followed by off-hours ledger export',
          summary:
            'svc-settlement-ops@acme.example elevated into billing_export from unfamiliar TEST-NET-2 prefix 198.51.100.0/24 and exported 48,200 rows from public.ledger_accounts (MAD z-score 11.2, autoencoder OOD residual 4.82, Mahalanobis 13.84).',
          feature_attributions: [
            {
              feature: 'priv_action_ratio',
              value: 0.32,
              attribution: 0.41,
              direction: 'risk_up',
            },
            {
              feature: 'markov_transition_surprise',
              value: 0.91,
              attribution: 0.34,
              direction: 'risk_up',
            },
            {
              feature: 'novel_network_ratio',
              value: 0.88,
              attribution: 0.25,
              direction: 'risk_up',
            },
          ],
          counterfactuals: [
            {
              feature: 'priv_action_ratio',
              current_value: 0.32,
              target_value: 0.02,
              projected_score: 61,
              score_delta: -33,
              summary:
                'Nudging priv_action_ratio from 0.32 toward benign baseline 0.02 lowers anomaly score from 94 to 61 (-33).',
            },
          ],
          evidence: {
            network: '198.51.100.0/24',
            rows_exported: 48200,
            service: 'Northwind Ledger Core API',
          },
          case_id: case1Id,
          campaign_id: behavioralCampaignId,
          first_seen_at: hoursAgo(5),
          last_seen_at: hoursAgo(1),
          reviewed_by_account_id: null,
          reviewed_at: null,
          review_note: null,
        },
        {
          id: demoUuid('behavioral-insight:waf-evasion-probe'),
          fingerprint: 'demo:northwind:behavioral:waf-evasion-origin-probe',
          source: 'provider-cloudflare',
          subject_kind: 'network',
          subject_id: '198.51.100.42',
          pattern_class: 'waf_evasion_origin_probe',
          severity: 'critical',
          status: 'open',
          anomaly_score: 91,
          ml_confidence: 0.95,
          autoencoder_error: 5.14,
          epistemic_uncertainty: 0.031,
          mahalanobis_distance: 15.62,
          markov_surprise: 0.84,
          beaconing_score: 0.22,
          kill_chain_stages: ['initial_access', 'execution'],
          mitre_techniques: ['T1190', 'T1552.005'],
          title: 'WAF audit probe wave bypassing to origin IMDS SSRF on api.acme.example',
          summary:
            'Source 198.51.100.42 exhibited waf_block_to_bypass_ratio=0.64 with session JA3/UA drift (0.68) correlated with eBPF IMDS runtime alert density 2.1 on northwind-api-prod-01.',
          feature_attributions: [
            {
              feature: 'waf_block_to_bypass_ratio',
              value: 0.64,
              attribution: 0.46,
              direction: 'risk_up',
            },
            {
              feature: 'session_ja3_ua_drift',
              value: 0.68,
              attribution: 0.27,
              direction: 'risk_up',
            },
            {
              feature: 'edr_runtime_alert_density',
              value: 2.1,
              attribution: 0.21,
              direction: 'risk_up',
            },
          ],
          counterfactuals: [
            {
              feature: 'waf_block_to_bypass_ratio',
              current_value: 0.64,
              target_value: 0,
              projected_score: 48,
              score_delta: -43,
              summary:
                'Nudging waf_block_to_bypass_ratio from 0.64 toward benign baseline 0 lowers anomaly score from 91 to 48 (-43).',
            },
          ],
          evidence: {
            network: '198.51.100.0/24',
            host: 'api.acme.example',
            route: '/v1/webhooks/dispatch',
            waf_rule_ref: 'cf-rule-nw-ssrf-001',
          },
          case_id: case1Id,
          campaign_id: behavioralCampaignId,
          first_seen_at: hoursAgo(4),
          last_seen_at: hoursAgo(1),
          reviewed_by_account_id: null,
          reviewed_at: null,
          review_note: null,
        },
        {
          id: demoUuid('behavioral-insight:ai-agent-mcp-abuse'),
          fingerprint: 'demo:northwind:behavioral:ai-agent-mcp-abuse',
          source: 'panoptes-mcp',
          subject_kind: 'api_key',
          subject_id: 'nw_mcp_billing_agent_01',
          pattern_class: 'ai_agent_mcp_abuse',
          severity: 'high',
          status: 'open',
          anomaly_score: 88,
          ml_confidence: 0.94,
          autoencoder_error: 4.35,
          epistemic_uncertainty: 0.028,
          mahalanobis_distance: 12.91,
          markov_surprise: 0.87,
          beaconing_score: 0.41,
          kill_chain_stages: ['discovery', 'credential_access'],
          mitre_techniques: ['T1552.001', 'T1552.007'],
          title: 'AI agent MCP token ramping tool burst across sensitive secret targets',
          summary:
            'API key nw_mcp_billing_agent_01 accelerated 8.9x over baseline (EWMA acceleration 8.4) invoking high-entropy MCP tool chains against crown-jewel secret targets (peer cosine distance 0.78).',
          feature_attributions: [
            {
              feature: 'target_sensitivity_weighted_ratio',
              value: 0.89,
              attribution: 0.42,
              direction: 'risk_up',
            },
            {
              feature: 'ewma_velocity_acceleration',
              value: 8.4,
              attribution: 0.34,
              direction: 'risk_up',
            },
            {
              feature: 'peer_group_cosine_distance',
              value: 0.78,
              attribution: 0.23,
              direction: 'risk_up',
            },
          ],
          counterfactuals: [
            {
              feature: 'target_sensitivity_weighted_ratio',
              current_value: 0.89,
              target_value: 0.12,
              projected_score: 49,
              score_delta: -39,
              summary:
                'Nudging target_sensitivity_weighted_ratio from 0.89 toward benign baseline 0.12 lowers anomaly score from 88 to 49 (-39).',
            },
          ],
          evidence: {
            mcp_server: 'northwind-ledger-tools',
            ewma_acceleration: 8.4,
            distinct_sensitive_targets: 28,
          },
          case_id: case2Id,
          campaign_id: null,
          first_seen_at: hoursAgo(3),
          last_seen_at: hoursAgo(1),
          reviewed_by_account_id: null,
          reviewed_at: null,
          review_note: null,
        },
        {
          id: demoUuid('behavioral-insight:exfil-staging'),
          fingerprint: 'demo:northwind:behavioral:exfil-staging',
          source: 'provider-aws',
          subject_kind: 'api_key',
          subject_id: 'nw_tok_settlement_ci',
          pattern_class: 'data_exfiltration_staging',
          severity: 'high',
          status: 'open',
          anomaly_score: 86,
          ml_confidence: 0.89,
          autoencoder_error: 3.41,
          epistemic_uncertainty: 0.068,
          mahalanobis_distance: 11.25,
          markov_surprise: 0.82,
          beaconing_score: 0.34,
          kill_chain_stages: ['collection', 'exfiltration'],
          mitre_techniques: ['T1530', 'T1567'],
          title: 'Compromised CI API key staging bulk reads from northwind-settlement-vault',
          summary:
            'API key nw_tok_settlement_ci issued 7.4x baseline velocity from 203.0.113.88 against /v1/settlement/hooks and northwind-settlement-vault in coordination with campaign settlement-exfil-wave.',
          feature_attributions: [
            {
              feature: 'exfil_action_ratio',
              value: 0.44,
              attribution: 0.38,
              direction: 'risk_up',
            },
            {
              feature: 'baseline_velocity_ratio',
              value: 7.4,
              attribution: 0.31,
              direction: 'risk_up',
            },
            {
              feature: 'cross_actor_campaign_signal',
              value: 0.89,
              attribution: 0.24,
              direction: 'risk_up',
            },
          ],
          counterfactuals: [
            {
              feature: 'exfil_action_ratio',
              current_value: 0.44,
              target_value: 0.01,
              projected_score: 52,
              score_delta: -34,
              summary:
                'Nudging exfil_action_ratio from 0.44 toward benign baseline 0.01 lowers anomaly score from 86 to 52 (-34).',
            },
          ],
          evidence: {
            network: '203.0.113.0/24',
            bucket: 's3://northwind-settlement-vault',
            campaign_key: behavioralCampaignKey,
          },
          case_id: case2Id,
          campaign_id: behavioralCampaignId,
          first_seen_at: hoursAgo(9),
          last_seen_at: hoursAgo(2),
          reviewed_by_account_id: null,
          reviewed_at: null,
          review_note: null,
        },
        {
          id: demoUuid('behavioral-insight:automated-probe'),
          fingerprint: 'demo:northwind:behavioral:automated-probing',
          source: 'provider-cloudflare',
          subject_kind: 'network',
          subject_id: '192.0.2.0/24',
          pattern_class: 'automated_scraping_beaconing',
          severity: 'medium',
          status: 'acknowledged',
          anomaly_score: 64,
          ml_confidence: 0.81,
          autoencoder_error: 1.95,
          epistemic_uncertainty: 0.094,
          mahalanobis_distance: 8.12,
          markov_surprise: 0.45,
          beaconing_score: 0.88,
          kill_chain_stages: ['reconnaissance', 'collection'],
          mitre_techniques: ['T1119', 'T1071'],
          title: 'Periodic automated endpoint probing from TEST-NET-1 network prefix',
          summary:
            'Regular 60-second cadence probing observed across api.acme.example public metadata routes (beaconing regularity 0.88, spectral FFT power 0.79).',
          feature_attributions: [
            {
              feature: 'beaconing_regularity',
              value: 0.88,
              attribution: 0.37,
              direction: 'risk_up',
            },
            {
              feature: 'distinct_targets_log1p',
              value: 3.1,
              attribution: 0.19,
              direction: 'risk_up',
            },
          ],
          counterfactuals: [
            {
              feature: 'beaconing_regularity',
              current_value: 0.88,
              target_value: 0.15,
              projected_score: 26,
              score_delta: -38,
              summary:
                'Nudging beaconing_regularity from 0.88 toward benign baseline 0.15 lowers anomaly score from 64 to 26 (-38).',
            },
          ],
          evidence: {
            network: '192.0.2.0/24',
            cadence_seconds: 60,
            host: 'api.acme.example',
          },
          case_id: null,
          campaign_id: null,
          first_seen_at: hoursAgo(12),
          last_seen_at: hoursAgo(3),
          reviewed_by_account_id: ownerMarcus,
          reviewed_at: hoursAgo(2),
          review_note:
            'Acknowledged synthetic periodic probe from TEST-NET-1; edge rate limit verified.',
        },
      ];
      for (const ins of behavioralInsights) {
        await tx`
          insert into behavioral_insights (
            id, fingerprint, source, subject_kind, subject_id, pattern_class, severity, status,
            anomaly_score, ml_confidence, autoencoder_error,
            epistemic_uncertainty, mahalanobis_distance,
            markov_surprise, beaconing_score,
            kill_chain_stages, mitre_techniques, title, summary,
            feature_attributions, counterfactuals, evidence,
            event_ids, model_version, case_id, campaign_id, first_seen_at, last_seen_at,
            reviewed_by_account_id, reviewed_at, review_note, created_at, updated_at
          )
          values (
            ${ins.id}, ${ins.fingerprint}, ${ins.source}, ${ins.subject_kind}, ${ins.subject_id},
            ${ins.pattern_class}, ${ins.severity}, ${ins.status},
            ${ins.anomaly_score}, ${ins.ml_confidence}, ${ins.autoencoder_error},
            ${ins.epistemic_uncertainty}, ${ins.mahalanobis_distance},
            ${ins.markov_surprise}, ${ins.beaconing_score},
            ${ins.kill_chain_stages}, ${ins.mitre_techniques}, ${ins.title}, ${ins.summary},
            ${tx.json(ins.feature_attributions)}, ${tx.json(ins.counterfactuals)}, ${tx.json(ins.evidence)},
            ${[]}, ${behavioralModelVersion}, ${ins.case_id}, ${ins.campaign_id},
            ${ins.first_seen_at}, ${ins.last_seen_at},
            ${ins.reviewed_by_account_id}, ${ins.reviewed_at}, ${ins.review_note},
            ${ins.first_seen_at}, ${ins.last_seen_at}
          )
          on conflict (fingerprint) do nothing`;
      }

      // 17. Temporary Smart WAF Mitigations (Cloudflare, AWS WAF, Fastly VCL, Envoy) + Paired Root-Cause Remediation Follow-Ups
      const cfMitigationId = demoUuid('mitigation:cf-ssrf-audit');
      const awsMitigationId = demoUuid('mitigation:aws-csrf-enforcing');
      const fastlyMitigationId = demoUuid('mitigation:fastly-mcp-ssrf-audit');
      const envoyMitigationId = demoUuid('mitigation:envoy-headers-audit');
      const cfRuleRef = 'cf-rule-nw-ssrf-001';
      const awsRuleName = 'panoptes-temp-csrf-webhook-rotate';

      await tx`
        insert into finding_mitigations (
          id, finding_id, case_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, coverage_gaps, rollout_notes,
          deployed_reference, deployed_at, expires_at, retired_at, retirement_reason,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${cfMitigationId},
          ${findingIds['opengrep-ssrf']},
          ${case1Id},
          'waf_rule',
          'cloudflare',
          'panoptes-temp-ssrf-webhook-dispatch',
          '(http.host eq "api.acme.example" and http.request.uri.path eq "/v1/webhooks/dispatch" and (http.request.body.raw contains "169.254.169.254" or http.request.body.raw contains "127.0.0.1" or http.request.body.raw contains "metadata.google.internal"))',
          'audit_only',
          'api.acme.example POST /v1/webhooks/dispatch',
          'low',
          ${tx.json([
            'Temporary edge mitigation only: does not fix the underlying application SSRF sink in src/webhooks/dispatch.ts.',
            'Cannot inspect DNS rebinding targets or indirect HTTP 302 redirects from external webhook hosts.',
          ])},
          'Deployed in Cloudflare Log (audit_only) mode to observe live traffic and verify zero false positives before optional enforcement. Retire immediately once the DNS-pinned SSRF guard merges.',
          ${cfRuleRef},
          ${daysAgo(2)},
          ${hoursFromNow(12 * 24)},
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(2)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into finding_mitigations (
          id, finding_id, case_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, coverage_gaps, rollout_notes,
          deployed_reference, deployed_at, expires_at, retired_at, retirement_reason,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${awsMitigationId},
          ${findingIds['ptaas-fixed-csrf']},
          null,
          'waf_rule',
          'aws_waf',
          ${awsRuleName},
          ${JSON.stringify({
            Name: awsRuleName,
            Priority: 120,
            Action: { Block: {} },
            Statement: {
              AndStatement: {
                Statements: [
                  {
                    ByteMatchStatement: {
                      SearchString: '/v1/webhooks/rotate',
                      FieldToMatch: { UriPath: {} },
                      TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                      PositionalConstraint: 'STARTS_WITH',
                    },
                  },
                  {
                    NotStatement: {
                      Statement: {
                        ByteMatchStatement: {
                          SearchString: 'https://acme.example',
                          FieldToMatch: { SingleHeader: { Name: 'origin' } },
                          TextTransformations: [{ Priority: 0, Type: 'LOWERCASE' }],
                          PositionalConstraint: 'EXACTLY',
                        },
                      },
                    },
                  },
                ],
              },
            },
          })},
          'enforcing',
          'api.acme.example POST /v1/webhooks/rotate',
          'low',
          ${tx.json([
            'Temporary edge mitigation only: application-layer Origin validation and SameSite=Strict cookies are now verified fixed; retire this temporary AWS WAFv2 rule to prevent rule drift.',
          ])},
          'Root-cause fix verified in commit b94f21c; pending operator retirement of this temporary AWS WAFv2 rule.',
          'arn:aws:wafv2:us-east-1:000000000000:regional/webacl/northwind-edge/rule-csrf-002',
          ${daysAgo(4)},
          ${hoursFromNow(5 * 24)},
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(4)},
          ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into finding_mitigations (
          id, finding_id, case_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, coverage_gaps, rollout_notes,
          deployed_reference, deployed_at, expires_at, retired_at, retirement_reason,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${fastlyMitigationId},
          ${findingIds['mcp-ssrf-boundary']},
          ${case2Id},
          'waf_rule',
          'fastly',
          'panoptes-temp-fastly-mcp-ssrf-guard',
          'if (req.url.path ~ "^/mcp" && req.url.qs ~ "(169\\.254\\.169\\.254|metadata\\.google\\.internal)") { log "panoptes_audit=fastly_mcp_ssrf"; }',
          'audit_only',
          'api.acme.example POST /mcp',
          'low',
          ${tx.json([
            'Temporary Fastly VCL edge mitigation only: cannot inspect JSON body targets inside encrypted tool payloads or DNS rebinding.',
            'Does not close mcp_guard:mcp04_transport_ssrf_boundary; DNS-pinned SSRF guard in src/mcp/tools.ts remains mandatory.',
          ])},
          'Staged as Fastly VCL log-only snippet for 7-day telemetry verification while engineering implements pinned DNS validation in src/mcp/tools.ts.',
          'fastly-vcl-nw-mcp-003',
          ${daysAgo(1)},
          ${hoursFromNow(10 * 24)},
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(1)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into finding_mitigations (
          id, finding_id, case_id, mitigation_kind, provider, rule_name, rule_expression,
          rule_mode, target_scope, false_positive_risk, coverage_gaps, rollout_notes,
          deployed_reference, deployed_at, expires_at, retired_at, retirement_reason,
          created_by_kind, created_by_id, created_at, updated_at
        )
        values (
          ${envoyMitigationId},
          ${findingIds['nuclei-passive-headers']},
          null,
          'edge_block',
          'envoy',
          'panoptes-temp-envoy-status-frame-guard',
          'name: envoy.filters.http.rbac\ntyped_config:\n  shadow_rules:\n    policies:\n      panoptes-temp-frame-audit:\n        permissions:\n          - url_path: { path: { prefix: "/v1/status" } }',
          'audit_only',
          'api.acme.example GET /v1/status',
          'low',
          ${tx.json([
            'Temporary Envoy shadow_rules filter only: observes framing probes while reverse-proxy CSP frame-ancestors header fix rolls out.',
          ])},
          'Deployed in Envoy shadow_rules (audit_only) mode in payments mesh ingress; retire once Content-Security-Policy frame-ancestors none ships.',
          'envoy-filter-nw-status-004',
          ${daysAgo(1)},
          ${hoursFromNow(14 * 24)},
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(1)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into remediation_followups (
          id, finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, status, priority, owner_account_id,
          due_at, tracking_ref, verification_evidence, waf_cleanup_required, waf_retired_at,
          completed_at, verified_at, verified_by_account_id, created_by_kind, created_by_id,
          created_at, updated_at
        )
        values (
          ${demoUuid('followup:ssrf-root-cause')},
          ${findingIds['opengrep-ssrf']},
          ${cfMitigationId},
          'Implement DNS-pinned SSRF guard and HTTPS host allowlist in src/webhooks/dispatch.ts',
          'User-controlled settlement callback URLs reach outbound fetch without private, loopback, or cloud IMDS IP blocking.',
          '1. Route webhook delivery through the shared DNS-pinned SSRF guard. 2. Block loopback, RFC 1918, link-local, and 169.254.169.254 on initial connect and redirect hops. 3. Add automated regression tests and retire the temporary Cloudflare audit rule.',
          'Unit tests reject 169.254.169.254 and 127.0.0.1 callbacks; OpenGrep SAST passes with zero SSRF findings on northwind-ledger/core-api.',
          'code_fix',
          'in_progress',
          'p0_immediate',
          ${ownerElena},
          ${hoursFromNow(4 * 24)},
          'https://github.com/northwind-ledger/core-api/pull/418',
          null,
          true,
          null,
          null,
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(2)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into remediation_followups (
          id, finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, status, priority, owner_account_id,
          due_at, tracking_ref, verification_evidence, waf_cleanup_required, waf_retired_at,
          completed_at, verified_at, verified_by_account_id, created_by_kind, created_by_id,
          created_at, updated_at
        )
        values (
          ${demoUuid('followup:csrf-verified-cleanup')},
          ${findingIds['ptaas-fixed-csrf']},
          ${awsMitigationId},
          'Enforce strict Origin check and SameSite=Strict cookies on /v1/webhooks/rotate',
          'Webhook secret rotation accepted requests without verifying Origin against allowed browser origins.',
          'Enforce assertBrowserWrite Origin verification and SameSite=Strict session cookies on /v1/webhooks/rotate, verify via static scan retest, and retire temporary AWS WAFv2 rule.',
          'Panoptes PTaaS retest verified_fixed on commit b94f21c; temporary AWS WAFv2 rule panoptes-temp-csrf-webhook-rotate retired from northwind-edge WebACL.',
          'code_fix',
          'verified_fixed',
          'p1_urgent',
          ${ownerElena},
          ${daysAgo(1)},
          'https://github.com/northwind-ledger/core-api/pull/409',
          ${tx.json({ commit: demoCommitSha('core-api-csrf-fix'), retest_status: 'verified_fixed' })},
          true,
          null,
          ${hoursAgo(8)},
          ${hoursAgo(6)},
          ${adminId},
          'account',
          ${adminId},
          ${daysAgo(4)},
          ${hoursAgo(6)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into remediation_followups (
          id, finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, status, priority, owner_account_id,
          due_at, tracking_ref, verification_evidence, waf_cleanup_required, waf_retired_at,
          completed_at, verified_at, verified_by_account_id, created_by_kind, created_by_id,
          created_at, updated_at
        )
        values (
          ${demoUuid('followup:idor-standalone')},
          ${findingIds['ptaas-idor']},
          null,
          'Enforce authenticated workspace_id scoping on /v1/ledger/export queries',
          'Bulk CSV export handler in src/routes/exports.ts trusted caller-supplied workspace filter without binding to the authenticated session tenant.',
          '1. Bind every ledger export SQL query to session.workspace_id. 2. Add dual-principal cross-tenant authorization integration test. 3. Re-run PTaaS passive verification.',
          'Cross-tenant export returns HTTP 403 for unowned workspace IDs and dual-principal authorization tests pass in CI.',
          'code_fix',
          'open',
          'p0_immediate',
          ${ownerElena},
          ${hoursFromNow(5 * 24)},
          'https://github.com/northwind-ledger/core-api/issues/421',
          null,
          false,
          null,
          null,
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(1)},
          ${hoursAgo(2)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into remediation_followups (
          id, finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, status, priority, owner_account_id,
          due_at, tracking_ref, verification_evidence, waf_cleanup_required, waf_retired_at,
          completed_at, verified_at, verified_by_account_id, created_by_kind, created_by_id,
          created_at, updated_at
        )
        values (
          ${demoUuid('followup:mcp-ssrf-fastly')},
          ${findingIds['mcp-ssrf-boundary']},
          ${fastlyMitigationId},
          'Pin DNS resolution and block private/IMDS IP ranges in MCP outbound tool proxy',
          'MCP tool transport in src/mcp/tools.ts accepts arbitrary outbound URLs without resolving DNS or blocking link-local metadata endpoints.',
          '1. Enforce HTTPS host allowlist and DNS-pinned private IP blocklist in src/mcp/tools.ts. 2. Add unit tests rejecting 169.254.169.254 and redirect hops. 3. Retire temporary Fastly VCL rule fastly-vcl-nw-mcp-003.',
          'MCP tool outbound SSRF regression suite passes and temporary Fastly VCL snippet is retired.',
          'code_fix',
          'in_progress',
          'p1_urgent',
          ${ownerMarcus},
          ${hoursFromNow(6 * 24)},
          'https://github.com/northwind-ledger/core-api/pull/424',
          null,
          true,
          null,
          null,
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(1)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      await tx`
        insert into remediation_followups (
          id, finding_id, mitigation_id, title, root_cause_summary, fix_plan,
          verification_criteria, remediation_kind, status, priority, owner_account_id,
          due_at, tracking_ref, verification_evidence, waf_cleanup_required, waf_retired_at,
          completed_at, verified_at, verified_by_account_id, created_by_kind, created_by_id,
          created_at, updated_at
        )
        values (
          ${demoUuid('followup:csp-headers-envoy')},
          ${findingIds['nuclei-passive-headers']},
          ${envoyMitigationId},
          'Add Content-Security-Policy frame-ancestors none header on legacy /v1/status route',
          'Legacy callback route omits CSP frame-ancestors directive in edge reverse proxy configuration.',
          '1. Set Content-Security-Policy: frame-ancestors none across ingress routes. 2. Verify passive header scan passes. 3. Retire temporary Envoy shadow rule.',
          'Passive header check reports CSP frame-ancestors none on api.acme.example/v1/status and Envoy filter is removed.',
          'config_hardening',
          'open',
          'p2_scheduled',
          ${ownerMarcus},
          ${hoursFromNow(14 * 24)},
          'https://github.com/northwind-ledger/infra-k8s/issues/92',
          null,
          true,
          null,
          null,
          null,
          null,
          'account',
          ${adminId},
          ${daysAgo(1)},
          ${hoursAgo(1)}
        )
        on conflict (id) do nothing`;

      // 18. eBPF Kernel EDR Sensors, Partitioned Events, and Runtime Detections
      await tx`select public.ensure_telemetry_partitions((timezone('UTC', ${hoursAgo(4)}::timestamptz))::date, 3)`;

      const edrSensors = [
        {
          id: demoUuid('edr-sensor:api-prod-01'),
          sensor_key: 'demo:northwind-api-prod-01:panoptes_ebpf',
          producer: 'panoptes_ebpf',
          hostname: 'northwind-api-prod-01',
          os_kernel: 'Linux 6.8.0-49-generic',
          arch: 'x86_64',
          sensor_version: '1.0.0',
          status: 'online',
          ebpf_programs: [
            'tracepoint/sched/sched_process_exec',
            'lsm/bprm_check_security',
            'kprobe/tcp_v4_connect',
            'tracepoint/syscalls/sys_enter_ptrace',
            'tracepoint/syscalls/sys_enter_bpf',
            'tracepoint/syscalls/sys_enter_io_uring_setup',
          ],
          events_ingested: 14820,
          events_dropped: 0,
          labels: {
            org: DEMO_ORG_NAME,
            env: 'production',
            service: 'northwind-ledger-core-api',
            role: 'api-node',
          },
        },
        {
          id: demoUuid('edr-sensor:k8s-worker-02'),
          sensor_key: 'demo:northwind-k8s-worker-02:tetragon',
          producer: 'tetragon',
          hostname: 'northwind-k8s-worker-02',
          os_kernel: 'Linux 6.6.52-eks',
          arch: 'arm64',
          sensor_version: '1.2.0',
          status: 'online',
          ebpf_programs: [
            'tracingpolicy/execve-drift',
            'tracingpolicy/k8s-imds-egress',
            'tracingpolicy/tmp-exec',
          ],
          events_ingested: 9310,
          events_dropped: 0,
          labels: {
            org: DEMO_ORG_NAME,
            env: 'production',
            cluster: 'northwind-prod-eks',
            namespace: 'payments',
          },
        },
      ];
      const edrSensorIds = {};
      for (const sensor of edrSensors) {
        await tx`
          insert into edr_sensors (
            id, sensor_key, producer, hostname, os_kernel, arch, sensor_version,
            status, ebpf_programs, events_ingested, events_dropped, labels,
            last_heartbeat_at, created_at, updated_at
          )
          values (
            ${sensor.id}, ${sensor.sensor_key}, ${sensor.producer}, ${sensor.hostname},
            ${sensor.os_kernel}, ${sensor.arch}, ${sensor.sensor_version},
            ${sensor.status}, ${sensor.ebpf_programs}, ${sensor.events_ingested},
            ${sensor.events_dropped}, ${tx.json(sensor.labels)},
            ${hoursAgo(0.1)}, ${daysAgo(7)}, ${hoursAgo(0.1)}
          )
          on conflict (sensor_key) do nothing`;
        const [row] = await tx`select id from edr_sensors where sensor_key = ${sensor.sensor_key}`;
        edrSensorIds[sensor.hostname] = row.id;
      }

      const apiSensorId = edrSensorIds['northwind-api-prod-01'];
      const k8sSensorId = edrSensorIds['northwind-k8s-worker-02'];
      const ledgerImageDigest = `sha256:${sha256Hex('core-api-image')}`;
      const minsAgo = (m) => new Date(ts.getTime() - m * 60_000);

      const edrEventDefs = [
        {
          key: 'lineage-1-node',
          observed_at: minsAgo(52),
          sensor_id: apiSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          severity: 'info',
          hostname: 'northwind-api-prod-01',
          pid: 4102,
          ppid: 1,
          uid: 1000,
          gid: 1000,
          comm: 'node',
          exe: '/usr/local/bin/node',
          cmdline: '/usr/local/bin/node /srv/ledger-api/dist/server.js',
          sha256: sha256Hex('demo:bin:node'),
          cgroup_id: 'kubepods-burstable-pod7f8a9.slice',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: null,
          dest_port: null,
          syscall: 'execve',
          mitre_techniques: [],
          attrs: { service: 'northwind-ledger-core-api', lineage_root: true },
        },
        {
          key: 'lineage-2-sh',
          observed_at: minsAgo(50),
          sensor_id: apiSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          severity: 'high',
          hostname: 'northwind-api-prod-01',
          pid: 4218,
          ppid: 4102,
          uid: 1000,
          gid: 1000,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline:
            '/bin/sh -c curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
          sha256: sha256Hex('demo:bin:sh'),
          cgroup_id: 'kubepods-burstable-pod7f8a9.slice',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: null,
          dest_port: null,
          syscall: 'execve',
          mitre_techniques: ['T1059.004'],
          attrs: { parent_comm: 'node', trigger: 'webhook_ssrf_probe' },
        },
        {
          key: 'lineage-3-curl-exec',
          observed_at: minsAgo(49),
          sensor_id: apiSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'process_exec',
          severity: 'critical',
          hostname: 'northwind-api-prod-01',
          pid: 4219,
          ppid: 4218,
          uid: 1000,
          gid: 1000,
          comm: 'curl',
          exe: '/usr/bin/curl',
          cmdline: 'curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
          sha256: sha256Hex('demo:bin:curl'),
          cgroup_id: 'kubepods-burstable-pod7f8a9.slice',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: null,
          dest_port: null,
          syscall: 'execve',
          mitre_techniques: ['T1552.005'],
          attrs: { parent_comm: 'sh', grandparent_comm: 'node' },
        },
        {
          key: 'lineage-4-curl-imds-connect',
          observed_at: minsAgo(49),
          sensor_id: apiSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'network_connect',
          severity: 'critical',
          hostname: 'northwind-api-prod-01',
          pid: 4219,
          ppid: 4218,
          uid: 1000,
          gid: 1000,
          comm: 'curl',
          exe: '/usr/bin/curl',
          cmdline: 'curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
          sha256: sha256Hex('demo:bin:curl'),
          cgroup_id: 'kubepods-burstable-pod7f8a9.slice',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: '169.254.169.254',
          dest_port: 80,
          syscall: 'connect',
          mitre_techniques: ['T1552.005'],
          attrs: { protocol: 'tcp', imds_endpoint: '169.254.169.254:80' },
        },
        {
          key: 'k8s-tmp-binary-exec',
          observed_at: minsAgo(36),
          sensor_id: k8sSensorId,
          producer: 'tetragon',
          event_kind: 'container_drift',
          severity: 'high',
          hostname: 'northwind-k8s-worker-02',
          pid: 8821,
          ppid: 8700,
          uid: 0,
          gid: 0,
          comm: 'diag-helper',
          exe: '/tmp/diag-helper',
          cmdline: '/tmp/diag-helper --dump-env',
          sha256: sha256Hex('demo:bin:diag-helper'),
          cgroup_id: 'kubepods-burstable-pod4a5b6.slice',
          container_id: 'ctr-log-shipper-4a5b6c7d8e9f',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: '/tmp/diag-helper',
          dest_ip: null,
          dest_port: null,
          syscall: 'execve',
          mitre_techniques: ['T1059', 'T1204.002'],
          attrs: { writable_root_fs: true, container_drift: true },
        },
        {
          key: 'k8s-bpf-prog-load',
          observed_at: minsAgo(34),
          sensor_id: k8sSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'bpf_load',
          severity: 'critical',
          hostname: 'northwind-k8s-worker-02',
          pid: 8830,
          ppid: 8821,
          uid: 0,
          gid: 0,
          comm: 'diag-helper',
          exe: '/tmp/diag-helper',
          cmdline: '/tmp/diag-helper --attach-bpf',
          sha256: sha256Hex('demo:bin:diag-helper'),
          cgroup_id: 'kubepods-burstable-pod4a5b6.slice',
          container_id: 'ctr-log-shipper-4a5b6c7d8e9f',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: null,
          dest_port: null,
          syscall: 'bpf',
          mitre_techniques: ['T1014'],
          attrs: { bpf_cmd: 5, flags: ['BPF_PROG_LOAD'] },
        },
        {
          key: 'api-io-uring-setup',
          observed_at: minsAgo(48),
          sensor_id: apiSensorId,
          producer: 'panoptes_ebpf',
          event_kind: 'io_uring_setup',
          severity: 'high',
          hostname: 'northwind-api-prod-01',
          pid: 4225,
          ppid: 4218,
          uid: 1000,
          gid: 1000,
          comm: 'sh',
          exe: '/bin/sh',
          cmdline: '/bin/sh -c /tmp/ring-probe',
          sha256: sha256Hex('demo:bin:sh'),
          cgroup_id: 'kubepods-burstable-pod7f8a9.slice',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          k8s_namespace: 'payments',
          k8s_pod: 'ledger-api-prod-7f8a9',
          target_path: null,
          dest_ip: null,
          dest_port: null,
          syscall: 'io_uring_setup',
          mitre_techniques: ['T1562.001'],
          attrs: { entries: 64, evasion_channel: true },
        },
      ];
      const edrDigests = edrEventDefs.map((e) => sha256Hex(`demo:northwind:edr-event:${e.key}`));
      const existingEdrRows = await tx`
        select raw_digest from edr_events where raw_digest = any(${edrDigests}::text[])`;
      const existingEdrSet = new Set(existingEdrRows.map((r) => r.raw_digest));
      for (let i = 0; i < edrEventDefs.length; i += 1) {
        const ev = edrEventDefs[i];
        const rawDigest = edrDigests[i];
        if (existingEdrSet.has(rawDigest)) continue;
        await tx`
          insert into edr_events (
            observed_at, received_at, sensor_id, producer, event_kind, severity,
            hostname, pid, ppid, uid, gid, comm, exe, cmdline, sha256,
            cgroup_id, container_id, image_digest, k8s_namespace, k8s_pod,
            target_path, dest_ip, dest_port, syscall, mitre_techniques, attrs, raw_digest
          )
          values (
            ${ev.observed_at}, ${ev.observed_at}, ${ev.sensor_id}, ${ev.producer}, ${ev.event_kind},
            ${ev.severity}, ${ev.hostname}, ${ev.pid}, ${ev.ppid}, ${ev.uid}, ${ev.gid},
            ${ev.comm}, ${ev.exe}, ${ev.cmdline}, ${ev.sha256},
            ${ev.cgroup_id}, ${ev.container_id}, ${ev.image_digest}, ${ev.k8s_namespace},
            ${ev.k8s_pod}, ${ev.target_path}, ${ev.dest_ip}::inet, ${ev.dest_port},
            ${ev.syscall}, ${ev.mitre_techniques}, ${tx.json(ev.attrs)}, ${rawDigest}
          )
          on conflict (observed_at, raw_digest) do nothing`;
      }

      const edrDetections = [
        {
          id: demoUuid('edr-detection:cloud-imds'),
          fingerprint: 'demo:northwind:edr:cloud-imds-metadata-access',
          rule_id: 'edr:cloud_imds_metadata_access',
          sensor_id: apiSensorId,
          hostname: 'northwind-api-prod-01',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          severity: 'critical',
          status: 'open',
          title: 'Cloud instance metadata service (IMDS) accessed via node -> sh -> curl',
          summary:
            'Process curl (pid 4219) spawned under node -> sh on northwind-api-prod-01 connected to cloud metadata endpoint 169.254.169.254:80, correlating directly with open SSRF finding opengrep:panoptes-ts-ssrf.',
          mitre_techniques: ['T1552.005', 'T1059.004'],
          process_chain: [
            {
              pid: 4102,
              ppid: 1,
              uid: 1000,
              comm: 'node',
              exe: '/usr/local/bin/node',
              cmdline: '/usr/local/bin/node /srv/ledger-api/dist/server.js',
            },
            {
              pid: 4218,
              ppid: 4102,
              uid: 1000,
              comm: 'sh',
              exe: '/bin/sh',
              cmdline:
                '/bin/sh -c curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
            },
            {
              pid: 4219,
              ppid: 4218,
              uid: 1000,
              comm: 'curl',
              exe: '/usr/bin/curl',
              cmdline: 'curl -sS http://169.254.169.254/latest/meta-data/iam/security-credentials/',
            },
          ],
          runtime_evidence: {
            dest_ip: '169.254.169.254',
            dest_port: 80,
            syscall: 'connect',
            correlated_rule: 'opengrep:panoptes-ts-ssrf',
            k8s_namespace: 'payments',
            k8s_pod: 'ledger-api-prod-7f8a9',
          },
          event_count: 3,
          linked_finding_id: findingIds['opengrep-ssrf'],
          case_id: case1Id,
          first_seen_at: minsAgo(50),
          last_seen_at: minsAgo(49),
        },
        {
          id: demoUuid('edr-detection:tmp-binary-exec'),
          fingerprint: 'demo:northwind:edr:tmp-binary-exec',
          rule_id: 'edr:tmp_or_shm_binary_exec',
          sensor_id: k8sSensorId,
          hostname: 'northwind-k8s-worker-02',
          container_id: 'ctr-log-shipper-4a5b6c7d8e9f',
          image_digest: ledgerImageDigest,
          severity: 'high',
          status: 'open',
          title: 'Drifted binary executed from /tmp inside writable Kubernetes container',
          summary:
            'Tetragon observed execution of /tmp/diag-helper (pid 8821) inside container ctr-log-shipper-4a5b6c7d8e9f on northwind-k8s-worker-02 where readOnlyRootFilesystem is unset.',
          mitre_techniques: ['T1059', 'T1204.002'],
          process_chain: [
            {
              pid: 8700,
              ppid: 1,
              uid: 0,
              comm: 'containerd-shim',
              exe: '/usr/bin/containerd-shim-runc-v2',
              cmdline: '/usr/bin/containerd-shim-runc-v2 -namespace k8s.io',
            },
            {
              pid: 8821,
              ppid: 8700,
              uid: 0,
              comm: 'diag-helper',
              exe: '/tmp/diag-helper',
              cmdline: '/tmp/diag-helper --dump-env',
            },
          ],
          runtime_evidence: {
            exe: '/tmp/diag-helper',
            container_drift: true,
            correlated_rule: 'trivy_config:ksv-014-root-filesystem',
            k8s_namespace: 'payments',
            k8s_pod: 'ledger-api-prod-7f8a9',
          },
          event_count: 1,
          linked_finding_id: findingIds['trivy-container-root'],
          case_id: null,
          first_seen_at: minsAgo(36),
          last_seen_at: minsAgo(36),
        },
        {
          id: demoUuid('edr-detection:rogue-bpf-load'),
          fingerprint: 'demo:northwind:edr:rogue-bpf-program-load',
          rule_id: 'edr:rogue_bpf_program_load',
          sensor_id: k8sSensorId,
          hostname: 'northwind-k8s-worker-02',
          container_id: 'ctr-log-shipper-4a5b6c7d8e9f',
          image_digest: ledgerImageDigest,
          severity: 'critical',
          status: 'open',
          title: 'Unauthorized eBPF program load (BPF_PROG_LOAD) from drifted container binary',
          summary:
            'Non-allowlisted process diag-helper (pid 8830) inside container ctr-log-shipper-4a5b6c7d8e9f invoked bpf(BPF_PROG_LOAD) on northwind-k8s-worker-02.',
          mitre_techniques: ['T1014'],
          process_chain: [
            {
              pid: 8700,
              ppid: 1,
              uid: 0,
              comm: 'containerd-shim',
              exe: '/usr/bin/containerd-shim-runc-v2',
              cmdline: '/usr/bin/containerd-shim-runc-v2 -namespace k8s.io',
            },
            {
              pid: 8821,
              ppid: 8700,
              uid: 0,
              comm: 'diag-helper',
              exe: '/tmp/diag-helper',
              cmdline: '/tmp/diag-helper --dump-env',
            },
            {
              pid: 8830,
              ppid: 8821,
              uid: 0,
              comm: 'diag-helper',
              exe: '/tmp/diag-helper',
              cmdline: '/tmp/diag-helper --attach-bpf',
            },
          ],
          runtime_evidence: {
            syscall: 'bpf',
            bpf_cmd: 5,
            correlated_rule: 'kspm:privileged_pod_security',
            k8s_namespace: 'payments',
            k8s_pod: 'ledger-api-prod-7f8a9',
          },
          event_count: 1,
          linked_finding_id: findingIds['kspm-privileged'],
          case_id: case1Id,
          first_seen_at: minsAgo(34),
          last_seen_at: minsAgo(34),
        },
        {
          id: demoUuid('edr-detection:io-uring-evasion'),
          fingerprint: 'demo:northwind:edr:io-uring-evasion-channel',
          rule_id: 'edr:io_uring_evasion_channel',
          sensor_id: apiSensorId,
          hostname: 'northwind-api-prod-01',
          container_id: 'ctr-ledger-api-7f8a9b1c2d3e',
          image_digest: ledgerImageDigest,
          severity: 'high',
          status: 'open',
          title: 'Unexpected io_uring_setup syscall evasion channel initialized under node -> sh',
          summary:
            'Shell process sh (pid 4225) spawned beneath node inside container ctr-ledger-api-7f8a9b1c2d3e called io_uring_setup(entries=64) on northwind-api-prod-01.',
          mitre_techniques: ['T1562.001'],
          process_chain: [
            {
              pid: 4102,
              ppid: 1,
              uid: 1000,
              comm: 'node',
              exe: '/usr/local/bin/node',
              cmdline: '/usr/local/bin/node /srv/ledger-api/dist/server.js',
            },
            {
              pid: 4218,
              ppid: 4102,
              uid: 1000,
              comm: 'sh',
              exe: '/bin/sh',
              cmdline: '/bin/sh -c /tmp/ring-probe',
            },
          ],
          runtime_evidence: {
            syscall: 'io_uring_setup',
            entries: 64,
            correlated_rule: 'opengrep:panoptes-ts-ssrf',
            k8s_namespace: 'payments',
            k8s_pod: 'ledger-api-prod-7f8a9',
          },
          event_count: 1,
          linked_finding_id: findingIds['opengrep-ssrf'],
          case_id: case1Id,
          first_seen_at: minsAgo(48),
          last_seen_at: minsAgo(48),
        },
      ];
      for (const det of edrDetections) {
        await tx`
          insert into edr_detections (
            id, fingerprint, rule_id, sensor_id, hostname, container_id, image_digest,
            severity, status, title, summary, mitre_techniques, process_chain,
            runtime_evidence, event_count, linked_finding_id, case_id,
            first_seen_at, last_seen_at, created_at, updated_at
          )
          values (
            ${det.id}, ${det.fingerprint}, ${det.rule_id}, ${det.sensor_id}, ${det.hostname},
            ${det.container_id}, ${det.image_digest}, ${det.severity}, ${det.status},
            ${det.title}, ${det.summary}, ${det.mitre_techniques}, ${tx.json(det.process_chain)},
            ${tx.json(det.runtime_evidence)}, ${det.event_count}, ${det.linked_finding_id},
            ${det.case_id}, ${det.first_seen_at}, ${det.last_seen_at},
            ${det.first_seen_at}, ${det.last_seen_at}
          )
          on conflict (fingerprint) do nothing`;
      }

      // 19. High-Volume SIEM Events (OCSF, WAF HTTP, K8s Audit, CloudTrail), Hourly Rollups, IOCs, Correlation Rules
      const siemEventDefs = [
        {
          key: 'waf-ssrf-hit-1',
          observed_at: minsAgo(51),
          source_type: 'waf_http',
          source_name: 'northwind-cloudflare-waf',
          category: 'http_waf',
          action: 'waf_audit_match',
          outcome: 'logged',
          severity: 'high',
          host: 'api.acme.example',
          actor: null,
          target: '/v1/webhooks/dispatch',
          src_ip: '198.51.100.42',
          dest_ip: '192.0.2.10',
          src_country: 'US',
          http_method: 'POST',
          http_path: '/v1/webhooks/dispatch?callback=http://169.254.169.254/latest/meta-data/',
          http_status: 200,
          waf_action: 'log',
          waf_rule_id: cfRuleRef,
          user_agent: 'NorthwindSync/0.9-unverified',
          message:
            'Temporary Cloudflare audit rule cf-rule-nw-ssrf-001 matched SSRF IMDS probe on /v1/webhooks/dispatch.',
          tags: ['ssrf', 'attack', 'waf_audit'],
          indicators: ['198.51.100.42', 'imds-probe.attacker.example'],
          mitre_techniques: ['T1190'],
          attrs: { provider: 'cloudflare', mitigation_mode: 'audit_only' },
        },
        {
          key: 'waf-ssrf-hit-2',
          observed_at: minsAgo(44),
          source_type: 'waf_http',
          source_name: 'northwind-cloudflare-waf',
          category: 'http_waf',
          action: 'waf_audit_match',
          outcome: 'logged',
          severity: 'high',
          host: 'api.acme.example',
          actor: null,
          target: '/v1/webhooks/dispatch',
          src_ip: '203.0.113.88',
          dest_ip: '192.0.2.10',
          src_country: 'NL',
          http_method: 'POST',
          http_path: '/v1/webhooks/dispatch?callback=http://169.254.169.254/latest/api/token',
          http_status: 200,
          waf_action: 'log',
          waf_rule_id: cfRuleRef,
          user_agent: 'curl/8.7.1',
          message:
            'Temporary Cloudflare audit rule cf-rule-nw-ssrf-001 matched second IMDS callback attempt from TEST-NET-3.',
          tags: ['ssrf', 'attack', 'waf_audit'],
          indicators: ['203.0.113.88'],
          mitre_techniques: ['T1190'],
          attrs: { provider: 'cloudflare', mitigation_mode: 'audit_only' },
        },
        {
          key: 'waf-ssrf-benign-allow',
          observed_at: minsAgo(40),
          source_type: 'waf_http',
          source_name: 'northwind-cloudflare-waf',
          category: 'http_waf',
          action: 'http_request',
          outcome: 'success',
          severity: 'info',
          host: 'api.acme.example',
          actor: 'svc-partner-sync@acme.example',
          target: '/v1/webhooks/dispatch',
          src_ip: '192.0.2.25',
          dest_ip: '192.0.2.10',
          src_country: 'US',
          http_method: 'POST',
          http_path: '/v1/webhooks/dispatch',
          http_status: 202,
          waf_action: 'allow',
          waf_rule_id: null,
          user_agent: 'NorthwindPartnerClient/2.4',
          message: 'Authorized settlement callback passed edge inspection with zero rule hits.',
          tags: ['benign'],
          indicators: [],
          mitre_techniques: [],
          attrs: { provider: 'cloudflare', content_type: 'application/json' },
        },
        {
          key: 'waf-csrf-enforcing-block',
          observed_at: minsAgo(32),
          source_type: 'waf_http',
          source_name: 'northwind-aws-wafv2',
          category: 'http_waf',
          action: 'waf_block',
          outcome: 'blocked',
          severity: 'high',
          host: 'api.acme.example',
          actor: null,
          target: '/v1/webhooks/rotate',
          src_ip: '203.0.113.88',
          dest_ip: '192.0.2.10',
          src_country: 'NL',
          http_method: 'POST',
          http_path: '/v1/webhooks/rotate',
          http_status: 403,
          waf_action: 'block',
          waf_rule_id: awsRuleName,
          user_agent: 'Mozilla/5.0 (compatible; SyntheticProbe/1.0)',
          message:
            'Temporary AWS WAFv2 rule panoptes-temp-csrf-webhook-rotate blocked missing-Origin POST on /v1/webhooks/rotate (root cause verified fixed; schedule cleanup).',
          tags: ['csrf', 'attack', 'waf_enforcing'],
          indicators: ['203.0.113.88'],
          mitre_techniques: ['T1190'],
          attrs: { provider: 'aws_waf', mitigation_mode: 'enforcing' },
        },
        {
          key: 'cloudtrail-iam-attach',
          observed_at: minsAgo(75),
          source_type: 'cloud_audit',
          source_name: 'northwind-aws-cloudtrail',
          category: 'iam',
          action: 'AttachRolePolicy',
          outcome: 'success',
          severity: 'high',
          host: 'iam.amazonaws.com',
          actor: 'svc-settlement-ops@acme.example',
          target: 'arn:aws:iam::000000000000:role/ledger_export_worker',
          src_ip: '198.51.100.42',
          dest_ip: null,
          src_country: 'US',
          http_method: null,
          http_path: null,
          http_status: null,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'aws-cli/2.17.0',
          message:
            'CloudTrail recorded AttachRolePolicy elevating ledger_export_worker outside change window.',
          tags: ['iam_escalation', 'cloudtrail'],
          indicators: ['198.51.100.42'],
          mitre_techniques: ['T1098'],
          attrs: { region: 'us-east-1', account: 'northwind-prod' },
        },
        {
          key: 'cloudtrail-s3-export',
          observed_at: minsAgo(68),
          source_type: 'cloud_audit',
          source_name: 'northwind-aws-cloudtrail',
          category: 'data_access',
          action: 'GetObject',
          outcome: 'success',
          severity: 'high',
          host: 's3.us-east-1.amazonaws.com',
          actor: 'nw_tok_settlement_ci',
          target: 'arn:aws:s3:::northwind-settlement-vault/exports/ledger-2026-12.parquet',
          src_ip: '198.51.100.42',
          dest_ip: null,
          src_country: 'US',
          http_method: 'GET',
          http_path: '/northwind-settlement-vault/exports/ledger-2026-12.parquet',
          http_status: 200,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'NorthwindSync/0.9-unverified',
          message:
            'High-volume S3 GetObject access on northwind-settlement-vault from TEST-NET-2 source IP.',
          tags: ['s3_export', 'cloudtrail'],
          indicators: ['198.51.100.42'],
          mitre_techniques: ['T1530'],
          attrs: { bucket: 'northwind-settlement-vault', bytes_out: 48200000 },
        },
        {
          key: 'k8s-audit-pod-exec',
          observed_at: minsAgo(38),
          source_type: 'k8s_audit',
          source_name: 'northwind-eks-audit',
          category: 'kubernetes',
          action: 'create:pods/exec',
          outcome: 'success',
          severity: 'high',
          host: 'northwind-prod-eks',
          actor: 'system:serviceaccount:payments:deploy-bot',
          target: 'payments/pod/ledger-api-prod-7f8a9',
          src_ip: '198.51.100.77',
          dest_ip: null,
          src_country: 'US',
          http_method: 'POST',
          http_path: '/api/v1/namespaces/payments/pods/ledger-api-prod-7f8a9/exec',
          http_status: 101,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'kubectl/v1.31.2',
          message:
            'Kubernetes audit logged interactive pods/exec into payments/ledger-api-prod-7f8a9 prior to /tmp binary execution.',
          tags: ['k8s_exec', 'production_namespace'],
          indicators: ['198.51.100.77'],
          mitre_techniques: ['T1609'],
          attrs: { cluster: 'northwind-prod-eks', namespace: 'payments' },
        },
        {
          key: 'ocsf-auth-failure-burst',
          observed_at: minsAgo(25),
          source_type: 'ocsf',
          source_name: 'northwind-ocsf-auth',
          category: 'authentication',
          action: 'api_token_authenticate',
          outcome: 'denied',
          severity: 'medium',
          host: 'api.acme.example',
          actor: 'nw_tok_settlement_ci',
          target: '/v1/settlement/hooks',
          src_ip: '203.0.113.88',
          dest_ip: '192.0.2.10',
          src_country: 'NL',
          http_method: 'POST',
          http_path: '/v1/settlement/hooks',
          http_status: 401,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'NorthwindSync/0.9-unverified',
          message:
            'OCSF Authentication event: repeated rejected bearer token attempts from 203.0.113.88 against /v1/settlement/hooks.',
          tags: ['auth_failure', 'ocsf'],
          indicators: ['203.0.113.88', 'imds-probe.attacker.example'],
          mitre_techniques: ['T1110.003'],
          attrs: { ocsf_class_uid: 3002, rejected_count_60s: 412 },
        },
        {
          key: 'dns-tunnel-high-entropy-1',
          observed_at: minsAgo(22),
          source_type: 'dns_query',
          source_name: 'northwind-route53-dns',
          category: 'dns',
          action: 'dns_query',
          outcome: 'success',
          severity: 'high',
          host: 'northwind-api-prod-01',
          actor: null,
          target: 'a9f4c2e8b7d104a3f92c81e5d6b047a2.c2.tunnel.acme.example',
          src_ip: '198.51.100.42',
          dest_ip: '192.0.2.53',
          src_country: 'US',
          http_method: null,
          http_path: null,
          http_status: null,
          waf_action: null,
          waf_rule_id: null,
          user_agent: null,
          message:
            'High-entropy TXT DNS tunneling suspect query (entropy 4.18) from 198.51.100.42 to c2.tunnel.acme.example.',
          tags: ['dns_query', 'dns_tunneling_suspect'],
          indicators: ['198.51.100.42', 'c2.tunnel.acme.example'],
          mitre_techniques: ['T1071.004'],
          attrs: {
            qtype: 'TXT',
            rcode: 'NOERROR',
            subdomain_entropy: 4.18,
            tunneling_score: 0.92,
          },
        },
        {
          key: 'dns-tunnel-high-entropy-2',
          observed_at: minsAgo(21),
          source_type: 'dns_query',
          source_name: 'northwind-route53-dns',
          category: 'dns',
          action: 'dns_query',
          outcome: 'success',
          severity: 'high',
          host: 'northwind-api-prod-01',
          actor: null,
          target: '7e3b9f1c04d8a2e6b5c914f8a3d720c1.c2.tunnel.acme.example',
          src_ip: '198.51.100.42',
          dest_ip: '192.0.2.53',
          src_country: 'US',
          http_method: null,
          http_path: null,
          http_status: null,
          waf_action: null,
          waf_rule_id: null,
          user_agent: null,
          message:
            'Follow-up high-entropy TXT DNS tunneling suspect query (entropy 4.14) at 60s cadence from 198.51.100.42.',
          tags: ['dns_query', 'dns_tunneling_suspect'],
          indicators: ['198.51.100.42', 'c2.tunnel.acme.example'],
          mitre_techniques: ['T1071.004'],
          attrs: {
            qtype: 'TXT',
            rcode: 'NOERROR',
            subdomain_entropy: 4.14,
            tunneling_score: 0.9,
          },
        },
        {
          key: 'scm-branch-protection-disabled',
          observed_at: minsAgo(18),
          source_type: 'scm_audit',
          source_name: 'northwind-github-audit',
          category: 'scm',
          action: 'protected_branch.destroy',
          outcome: 'success',
          severity: 'critical',
          host: 'northwind-ledger',
          actor: 'nw_tok_settlement_ci',
          target: 'northwind-ledger/core-api',
          src_ip: '203.0.113.88',
          dest_ip: null,
          src_country: 'NL',
          http_method: null,
          http_path: null,
          http_status: null,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'GitHub-CLI/2.62',
          message:
            'GitHub audit recorded protected_branch.destroy removing main branch protection on northwind-ledger/core-api.',
          tags: ['scm_audit', 'github_audit', 'branch_protection_disabled', 'scm_tamper'],
          indicators: ['203.0.113.88'],
          mitre_techniques: ['T1195.002', 'T1562.001'],
          attrs: { scm_provider: 'github', branch: 'main' },
        },
        {
          key: 'scm-direct-push-after-bypass',
          observed_at: minsAgo(17),
          source_type: 'scm_audit',
          source_name: 'northwind-github-audit',
          category: 'scm',
          action: 'git.push',
          outcome: 'success',
          severity: 'high',
          host: 'northwind-ledger',
          actor: 'nw_tok_settlement_ci',
          target: 'northwind-ledger/core-api',
          src_ip: '203.0.113.88',
          dest_ip: null,
          src_country: 'NL',
          http_method: null,
          http_path: null,
          http_status: null,
          waf_action: null,
          waf_rule_id: null,
          user_agent: 'git/2.47.0',
          message:
            'Direct git.push to northwind-ledger/core-api main branch 60 seconds after branch protection removal.',
          tags: ['scm_audit', 'github_audit', 'scm_push'],
          indicators: ['203.0.113.88'],
          mitre_techniques: ['T1195.002'],
          attrs: { scm_provider: 'github', branch: 'main' },
        },
      ];
      const siemDigests = siemEventDefs.map((e) => sha256Hex(`demo:northwind:siem-event:${e.key}`));
      const existingSiemRows = await tx`
        select raw_digest from siem_events where raw_digest = any(${siemDigests}::text[])`;
      const existingSiemSet = new Set(existingSiemRows.map((r) => r.raw_digest));
      for (let i = 0; i < siemEventDefs.length; i += 1) {
        const ev = siemEventDefs[i];
        const rawDigest = siemDigests[i];
        if (existingSiemSet.has(rawDigest)) continue;
        await tx`
          insert into siem_events (
            observed_at, received_at, source_type, source_name, category, action, outcome,
            severity, host, actor, target, src_ip, dest_ip, src_country,
            http_method, http_path, http_status, waf_action, waf_rule_id, user_agent,
            message, tags, indicators, mitre_techniques, attrs, raw_digest
          )
          values (
            ${ev.observed_at}, ${ev.observed_at}, ${ev.source_type}, ${ev.source_name},
            ${ev.category}, ${ev.action}, ${ev.outcome}, ${ev.severity},
            ${ev.host}, ${ev.actor}, ${ev.target},
            ${ev.src_ip}::inet, ${ev.dest_ip}::inet, ${ev.src_country},
            ${ev.http_method}, ${ev.http_path}, ${ev.http_status},
            ${ev.waf_action}, ${ev.waf_rule_id}, ${ev.user_agent},
            ${ev.message}, ${ev.tags}, ${ev.indicators}, ${ev.mitre_techniques},
            ${tx.json(ev.attrs)}, ${rawDigest}
          )
          on conflict (observed_at, raw_digest) do nothing`;
      }

      const hourFloorMs = Math.floor(ts.getTime() / 3_600_000) * 3_600_000;
      const demoRollupSources = [
        'northwind-cloudflare-waf',
        'northwind-aws-cloudtrail',
        'northwind-eks-audit',
        'northwind-ocsf-auth',
        'northwind-route53-dns',
        'northwind-github-audit',
      ];
      const [existingRollups] = await tx`
        select count(*)::int as n from siem_rollups_hourly
        where source_name = any(${demoRollupSources}::text[])`;
      if ((existingRollups?.n ?? 0) === 0) {
        const rollupDefs = [
          [new Date(hourFloorMs), 'waf_http', 'northwind-cloudflare-waf', 1420, 18, 12, 6, 2, 4, 9],
          [
            new Date(hourFloorMs - 3_600_000),
            'cloud_audit',
            'northwind-aws-cloudtrail',
            640,
            5,
            0,
            3,
            3,
            5,
            4,
          ],
          [new Date(hourFloorMs), 'k8s_audit', 'northwind-eks-audit', 310, 4, 1, 2, 2, 3, 2],
          [new Date(hourFloorMs), 'ocsf', 'northwind-ocsf-auth', 890, 412, 0, 2, 2, 6, 3],
          [new Date(hourFloorMs), 'dns_query', 'northwind-route53-dns', 520, 0, 0, 8, 2, 1, 3],
          [new Date(hourFloorMs), 'scm_audit', 'northwind-github-audit', 94, 0, 0, 2, 1, 4, 2],
        ];
        for (const [
          bucketStart,
          stype,
          sname,
          evCount,
          errCount,
          blkCount,
          hcCount,
          dHosts,
          dActors,
          dIps,
        ] of rollupDefs) {
          await tx`
            insert into siem_rollups_hourly (
              bucket_start, source_type, source_name, event_count, error_count,
              blocked_count, high_crit_count, distinct_hosts, distinct_actors,
              distinct_src_ips, updated_at
            )
            values (
              ${bucketStart}, ${stype}, ${sname}, ${evCount}, ${errCount},
              ${blkCount}, ${hcCount}, ${dHosts}, ${dActors}, ${dIps}, ${hoursAgo(0.1)}
            )
            on conflict (bucket_start, source_type, source_name) do nothing`;
        }
      }

      const siemIocDefs = [
        {
          id: demoUuid('siem-ioc:ip-testnet2'),
          ioc_type: 'ip',
          ioc_value: '198.51.100.42',
          severity: 'critical',
          confidence: 95,
          source: 'northwind-threat-intel',
          description:
            'Synthetic RFC 5737 TEST-NET-2 source observed performing IMDS SSRF probing and off-hours S3 staging.',
          tags: ['ssrf', 'exfiltration', 'demo'],
        },
        {
          id: demoUuid('siem-ioc:cidr-testnet3'),
          ioc_type: 'cidr',
          ioc_value: '203.0.113.0/24',
          severity: 'high',
          confidence: 85,
          source: 'northwind-threat-intel',
          description:
            'Synthetic RFC 5737 TEST-NET-3 prefix linked to rejected API token bursts and CSRF probing.',
          tags: ['credential_stuffing', 'waf_probe', 'demo'],
        },
        {
          id: demoUuid('siem-ioc:domain-imds-probe'),
          ioc_type: 'domain',
          ioc_value: 'imds-probe.attacker.example',
          severity: 'high',
          confidence: 90,
          source: 'northwind-threat-intel',
          description:
            'Synthetic attacker callback domain observed in Northwind Ledger webhook SSRF telemetry.',
          tags: ['ssrf', 'callback_domain', 'demo'],
        },
      ];
      for (const ioc of siemIocDefs) {
        await tx`
          insert into siem_iocs (
            id, ioc_type, ioc_value, severity, confidence, source, description,
            tags, active, expires_at, created_by_kind, created_by_id, created_at, updated_at
          )
          values (
            ${ioc.id}, ${ioc.ioc_type}, ${ioc.ioc_value}, ${ioc.severity}, ${ioc.confidence},
            ${ioc.source}, ${ioc.description}, ${ioc.tags}, true, ${hoursFromNow(30 * 24)},
            'account', ${adminId}, ${daysAgo(3)}, ${hoursAgo(1)}
          )
          on conflict (ioc_type, ioc_value) do nothing`;
      }

      const siemRuleDefs = [
        {
          id: demoUuid('siem-rule:waf-probe-origin-5xx'),
          rule_key: 'siem:waf_probe_to_origin_5xx',
          title: 'WAF SQLi/XSS/RCE probe wave followed by origin 5xx spike',
          description:
            'Correlates edge WAF attack probes with subsequent origin HTTP 5xx server error spikes on the same host.',
          severity: 'critical',
          enabled: true,
          builtin: true,
          mitre_techniques: ['T1190'],
          hits_24h: 4,
          definition: {
            mode: 'sequence',
            group_by: ['host'],
            window_seconds: 300,
            steps: [
              {
                where: [
                  { field: 'source_type', equals: 'waf_http' },
                  {
                    field: 'tags',
                    in: ['sqli', 'xss', 'rce', 'ssrf', 'path_traversal', 'attack'],
                  },
                ],
                min_count: 3,
              },
              {
                where: [
                  { field: 'source_type', equals: 'waf_http' },
                  { field: 'http_status', gte: 500 },
                ],
                min_count: 3,
              },
            ],
          },
        },
        {
          id: demoUuid('siem-rule:cloudtrail-iam-trail-stop'),
          rule_key: 'siem:cloudtrail_iam_escalation_and_trail_stop',
          title: 'Cloud IAM privilege escalation followed by audit trail tampering',
          description:
            'Correlates cloud IAM policy/key escalation with CloudTrail StopLogging, DeleteTrail, or UpdateTrail by the same actor.',
          severity: 'critical',
          enabled: true,
          builtin: true,
          mitre_techniques: ['T1098', 'T1562.008'],
          hits_24h: 2,
          definition: {
            mode: 'sequence',
            group_by: ['actor'],
            window_seconds: 1800,
            steps: [
              {
                where: [
                  { field: 'source_type', equals: 'cloud_audit' },
                  {
                    field: 'action',
                    in: [
                      'AttachUserPolicy',
                      'AttachRolePolicy',
                      'PutUserPolicy',
                      'PutRolePolicy',
                      'CreateAccessKey',
                      'SetIamPolicy',
                    ],
                  },
                ],
                min_count: 1,
              },
              {
                where: [
                  { field: 'source_type', equals: 'cloud_audit' },
                  { field: 'action', in: ['StopLogging', 'DeleteTrail', 'UpdateTrail'] },
                ],
                min_count: 1,
              },
            ],
          },
        },
        {
          id: demoUuid('siem-rule:dns-tunneling-burst'),
          rule_key: 'siem:dns_tunneling_high_entropy_burst',
          title: 'High-entropy DNS tunneling query burst from single source IP',
          description:
            'Detects 5 or more DNS tunneling suspect queries across at least 3 distinct high-entropy domains from one source IP within 5 minutes.',
          severity: 'high',
          enabled: true,
          builtin: true,
          mitre_techniques: ['T1071.004'],
          hits_24h: 3,
          definition: {
            mode: 'threshold',
            where: [
              { field: 'source_type', equals: 'dns_query' },
              { field: 'tags', equals: 'dns_tunneling_suspect' },
            ],
            group_by: ['src_ip'],
            window_seconds: 300,
            threshold: 5,
            distinct_field: 'target',
            distinct_threshold: 3,
          },
        },
        {
          id: demoUuid('siem-rule:scm-branch-bypass-push'),
          rule_key: 'siem:scm_branch_protection_disabled_then_push',
          title: 'SCM branch protection disabled followed by direct repository push',
          description:
            'Correlates GitHub or GitLab branch protection removal/override followed by a push to the same repository within 30 minutes.',
          severity: 'critical',
          enabled: true,
          builtin: true,
          mitre_techniques: ['T1195.002'],
          hits_24h: 1,
          definition: {
            mode: 'sequence',
            group_by: ['target'],
            window_seconds: 1800,
            steps: [
              {
                where: [
                  { field: 'source_type', equals: 'scm_audit' },
                  { field: 'tags', equals: 'branch_protection_disabled' },
                ],
                min_count: 1,
              },
              {
                where: [
                  { field: 'source_type', equals: 'scm_audit' },
                  { field: 'tags', equals: 'scm_push' },
                ],
                min_count: 1,
              },
            ],
          },
        },
      ];
      for (const rule of siemRuleDefs) {
        await tx`
          insert into siem_correlation_rules (
            id, rule_key, title, description, severity, enabled, builtin,
            definition, mitre_techniques, last_run_at, hits_24h, created_at, updated_at
          )
          values (
            ${rule.id}, ${rule.rule_key}, ${rule.title}, ${rule.description}, ${rule.severity},
            ${rule.enabled}, ${rule.builtin}, ${tx.json(rule.definition)},
            ${rule.mitre_techniques}, ${hoursAgo(0.5)}, ${rule.hits_24h},
            ${daysAgo(7)}, ${hoursAgo(0.5)}
          )
          on conflict (rule_key) do nothing`;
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
          behavioralProfiles: behavioralProfiles.length,
          behavioralCampaigns: 1,
          behavioralInsights: behavioralInsights.length,
          findingMitigations: 4,
          remediationFollowups: 5,
          edrSensors: edrSensors.length,
          edrEvents: edrEventDefs.length,
          edrDetections: edrDetections.length,
          siemEvents: siemEventDefs.length,
          siemRollupsHourly: 6,
          siemIocs: siemIocDefs.length,
          siemCorrelationRules: siemRuleDefs.length,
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
        `Seeded counts: ${outcome.seeded.repos} repos, ${outcome.seeded.services} services, ${outcome.seeded.findings} findings across 10 engines, ${outcome.seeded.cases} open cases, ${outcome.seeded.chains} attack paths, ${outcome.seeded.postureChecks} posture checks, ${outcome.seeded.pqcTlsProbes} PQC TLS probes, ${outcome.seeded.behavioralInsights} behavioral insights, ${outcome.seeded.findingMitigations} WAF mitigations, ${outcome.seeded.remediationFollowups} remediation follow-ups, ${outcome.seeded.edrSensors} EDR sensors, ${outcome.seeded.edrDetections} EDR detections, ${outcome.seeded.siemEvents} SIEM events.`,
        '',
      ].join('\n')
    );
  } catch (error) {
    process.stderr.write(`demo-seed: ${error instanceof Error ? error.message : 'failed'}\n`);
    process.exitCode = 1;
  }
}
