import { spawnSync } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { withRuntimeTestDb, type Sql } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { DEMO_ADMIN_EMAIL, resolveDemoSeedConfig, seedDemoDatabase } from './demo-seed.mjs';

const SCRIPT_PATH = resolve(import.meta.dirname, 'demo-seed.mjs');

const SEEDED_TABLES = [
  'accounts',
  'repos',
  'assets',
  'intake_reports',
  'services',
  'service_workspaces',
  'inventory_items',
  'findings',
  'detections',
  'cases',
  'alerts',
  'case_notes',
  'graph_nodes',
  'graph_edges',
  'graph_target_marks',
  'chains',
  'ctem_risk_scores',
  'cloud_accounts',
  'cloud_resources',
  'posture_checks',
  'domains',
  'pqc_crypto_assets',
  'pqc_tls_probes',
  'sbom_snapshots',
  'control_rule_mappings',
  'compliance_sla_rules',
  'compliance_evidence_exports',
  'mitre_coverage_snapshots',
  'threat_model_snapshots',
  'pentest_engagements',
  'pentest_retests',
  'provider_feeds',
  'ciem_snapshots',
  'ciem_access_entries',
  'data_classifications',
] as const;

async function snapshotCounts(db: Sql): Promise<Record<string, number>> {
  const counts: Record<string, number> = {};
  for (const table of SEEDED_TABLES) {
    const [row] = await db<{ n: number }[]>`select count(*)::int as n from ${db(table)}`;
    counts[table] = row?.n ?? 0;
  }
  return counts;
}

describe('Panoptes 1-command live demo mode (scripts/demo-seed.mjs)', () => {
  it('refuses to run unless PANOPTES_DEMO_SEED=true is explicitly set in the process environment', () => {
    expect(() => resolveDemoSeedConfig({})).toThrow(/PANOPTES_DEMO_SEED=true/);
    expect(() => resolveDemoSeedConfig({ PANOPTES_DEMO_SEED: 'false' })).toThrow(
      /PANOPTES_DEMO_SEED=true/
    );
    expect(() => resolveDemoSeedConfig({ PANOPTES_DEMO_SEED: '1' })).toThrow(
      /PANOPTES_DEMO_SEED=true/
    );

    // A .env file containing PANOPTES_DEMO_SEED=true must NEVER bypass the explicit shell guard.
    const tmp = mkdtempSync(join(tmpdir(), 'panoptes-demo-guard-'));
    try {
      writeFileSync(
        join(tmp, '.env'),
        'PANOPTES_DEMO_SEED=true\nPANOPTES_APP_DATABASE_URL=postgresql://panoptes_app:test@127.0.0.1:55432/panoptes\n'
      );
      expect(() => resolveDemoSeedConfig({}, tmp)).toThrow(/PANOPTES_DEMO_SEED=true/);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }

    const cliRefusal = spawnSync(process.execPath, [SCRIPT_PATH], {
      env: { PATH: process.env.PATH },
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(cliRefusal.status).toBe(1);
    expect(cliRefusal.stderr).toContain('PANOPTES_DEMO_SEED=true');
  });

  it('seeds synthetic Northwind Ledger (acme.example) data across all tables and is idempotent on second run', async () => {
    await withRuntimeTestDb(async (db, _owner, appUrl) => {
      const first = await seedDemoDatabase({
        databaseUrl: appUrl,
        publicUrl: 'http://127.0.0.1:58080',
      });

      expect(first.adminEmail).toBe(DEMO_ADMIN_EMAIL);
      expect(first.signinUrl).toMatch(
        /^http:\/\/127\.0\.0\.1:58080\/signin\?token=pansl_[0-9a-f]{32}$/
      );

      const countsAfterFirst = await snapshotCounts(db);
      for (const table of SEEDED_TABLES) {
        expect(countsAfterFirst[table], `table ${table} should be populated`).toBeGreaterThan(0);
      }

      // Verify all 7 compliance frameworks are represented.
      const frameworks = await db<{ framework: string }[]>`
        select distinct framework from control_rule_mappings order by framework`;
      expect(frameworks.map((f) => f.framework)).toEqual([
        'cis',
        'cnsa2_pqc',
        'iso27001',
        'nist_csf_2',
        'owasp_asvs',
        'owasp_llm',
        'soc2',
      ]);

      // Verify hybrid PQC TLS 1.3 X25519MLKEM768 probe is seeded.
      const pqcProbes = await db<
        {
          hostname: string;
          key_exchange_group: string;
          pqc_hybrid_negotiated: boolean;
        }[]
      >`select hostname, key_exchange_group, pqc_hybrid_negotiated from pqc_tls_probes order by hostname`;
      expect(
        pqcProbes.some(
          (p) =>
            p.hostname === 'api.acme.example' &&
            p.key_exchange_group === 'X25519MLKEM768' &&
            p.pqc_hybrid_negotiated
        )
      ).toBe(true);

      // Verify findings span all 10 engines + cloud/K8s/host posture + PTaaS.
      const rulePrefixes = await db<{ rule_id: string }[]>`
        select rule_id from findings order by rule_id`;
      const allRules = rulePrefixes.map((r) => r.rule_id);
      for (const prefix of [
        'opengrep:',
        'gitleaks:',
        'kingfisher:',
        'trivy_config:',
        'supply:',
        'osv:',
        'zizmor:',
        'actionlint:',
        'nuclei_passive:',
        'pqc:',
        'cspm:',
        'kspm:',
        'host_cis:',
        'pentest:',
      ]) {
        expect(
          allRules.some((id) => id.startsWith(prefix)),
          `expected finding with rule prefix ${prefix}`
        ).toBe(true);
      }

      // Second run must be 100% idempotent with zero duplicate rows while issuing a fresh link.
      const second = await seedDemoDatabase({
        databaseUrl: appUrl,
        publicUrl: 'http://127.0.0.1:58080',
      });
      expect(second.adminId).toBe(first.adminId);
      expect(second.signinUrl).not.toBe(first.signinUrl);

      const countsAfterSecond = await snapshotCounts(db);
      expect(countsAfterSecond).toEqual(countsAfterFirst);

      // Only one active unused sign-in link remains for demo@northwind.example.
      const activeLinks = await db<{ id: string }[]>`
        select id from signin_links where account_id = ${first.adminId} and used_at is null`;
      expect(activeLinks).toHaveLength(1);

      // Verify direct Node 24 CLI execution (`node scripts/demo-seed.mjs`) succeeds cleanly.
      const cliRun = spawnSync(process.execPath, [SCRIPT_PATH], {
        env: {
          PATH: process.env.PATH,
          PANOPTES_DEMO_SEED: 'true',
          PANOPTES_APP_DATABASE_URL: appUrl,
          PANOPTES_PUBLIC_URL: 'http://127.0.0.1:58080',
        },
        encoding: 'utf8',
        timeout: 20_000,
      });
      expect(cliRun.status, cliRun.stderr).toBe(0);
      expect(cliRun.stdout).toContain('Northwind Ledger (acme.example)');
      expect(cliRun.stdout).toContain('demo@northwind.example');
      expect(cliRun.stdout).toMatch(
        /http:\/\/127\.0\.0\.1:58080\/signin\?token=pansl_[0-9a-f]{32}/
      );

      const countsAfterCli = await snapshotCounts(db);
      expect(countsAfterCli).toEqual(countsAfterFirst);
    });
  });
});
