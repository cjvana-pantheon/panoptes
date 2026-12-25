// Database-backed tests for all 14 standalone Wave 2 scanner capabilities in scanners-v2.ts:
// SBOM/CBOM snapshots, PQC crypto-agility inventory & TLS probes, cloud/K8s/host CIS posture,
// multi-engine status, scope/accountOnly enforcement, adversarial cursors, and naming invariants.

import { randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, encodeCursor, exposedOverMcp, mcpToolName } from './define.js';
import { registry as existingRegistry } from './index.js';
import { invokeWith } from './invoke.js';
import { reposCapabilities } from './repos.js';
import { domainsCapabilities } from './domains.js';
import { scannersV2Capabilities } from './scanners-v2.js';
import { NOW, ctxFor, expectCode, insertAccount, tokenActor } from './test-support.js';

const testRegistry = [...reposCapabilities, ...domainsCapabilities, ...scannersV2Capabilities];

const ADVERSARIAL_CURSORS = [
  '',
  'not-base64!!!',
  encodeCursor(['only-one']),
  encodeCursor(['2026-12-01T00:00:00.000000Z', 'not-a-uuid']),
  encodeCursor(['0000-00-00T00:00:00.000000Z', randomUUID()]),
  'x'.repeat(600),
];

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const readToken = tokenActor(randomUUID(), ['read']);
  const runToken = tokenActor(randomUUID(), ['run']);
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
  return { admin, readToken, runToken, adminToken };
}

describe('scanners-v2 capability contracts', () => {
  it('follows strict area.verb naming and registers cleanly in registry without collisions', () => {
    const seen = new Set<string>();
    const allNames = new Map<string, number>();
    const allMcp = new Map<string, number>();
    for (const cap of existingRegistry) {
      allNames.set(cap.name, (allNames.get(cap.name) ?? 0) + 1);
      if (exposedOverMcp(cap)) {
        const tool = mcpToolName(cap);
        allMcp.set(tool, (allMcp.get(tool) ?? 0) + 1);
      }
    }
    for (const cap of scannersV2Capabilities) {
      expect(cap.name).toMatch(/^[a-z]+\.[a-z0-9_]+$/);
      expect(seen.has(cap.name), cap.name).toBe(false);
      expect(allNames.get(cap.name), `registered once in registry: ${cap.name}`).toBe(1);
      seen.add(cap.name);
      if (exposedOverMcp(cap)) {
        expect(allMcp.get(mcpToolName(cap)), `unique MCP tool name: ${cap.name}`).toBe(1);
      }
    }
    expect(scannersV2Capabilities).toHaveLength(14);
  });

  it('lists, reads, and queues SBOM/CBOM snapshots with pagination and scope guards', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken, adminToken } = await setupActors(owner);
      const call = (name: string, input: object = {}, who: Actor = admin) =>
        invokeWith(testRegistry, ctxFor(app, who, NOW), name, input);

      const repo = (await call('repos.add', {
        name: 'acme/api',
        url: 'https://github.com/acme/api.git',
        branches: ['main', 'staging'],
      })) as { id: string };

      const t1 = new Date('2026-12-10T10:00:00.000Z');
      const t2 = new Date('2026-12-10T11:00:00.000Z');
      const [snap1] = await app<{ id: string }[]>`
        insert into sbom_snapshots
          (repo_id, branch, commit_sha, format, generator, generator_version, digest_sha256,
           component_count, license_summary, vuln_summary, document, created_at)
        values
          (${repo.id}, 'staging', ${'a'.repeat(40)}, 'cyclonedx_1_7', 'syft', '1.58.0',
           ${'1'.repeat(64)}, 42, '{"MIT":40}'::jsonb, '{}'::jsonb, '{"bomFormat":"CycloneDX"}'::jsonb, ${t1})
        returning id`;
      await app`
        insert into sbom_snapshots
          (repo_id, branch, commit_sha, format, generator, generator_version, digest_sha256,
           component_count, license_summary, vuln_summary, document, created_at)
        values
          (${repo.id}, 'staging', ${'b'.repeat(40)}, 'cbom_cyclonedx_1_7', 'panoptes_pqc', '1.0.0',
           ${'2'.repeat(64)}, 9, '{}'::jsonb, '{"readiness_score":72}'::jsonb, '{"bomFormat":"CycloneDX"}'::jsonb, ${t2})`;

      const page1 = (await call(
        'sbom.snapshots_list',
        { repo: 'acme/api', limit: 1 },
        readToken
      )) as {
        items: { id: string; format: string; component_count: number }[];
        next_cursor: string | null;
      };
      expect(page1.items).toHaveLength(1);
      expect(page1.items[0]?.format).toBe('cbom_cyclonedx_1_7');
      expect(page1.next_cursor).not.toBeNull();

      const page2 = (await call(
        'sbom.snapshots_list',
        { repo: 'acme/api', limit: 1, cursor: page1.next_cursor },
        readToken
      )) as { items: { id: string }[]; next_cursor: string | null };
      expect(page2.items).toHaveLength(1);
      expect(page2.items[0]?.id).toBe(snap1!.id);
      expect(page2.next_cursor).toBeNull();

      const fetched = (await call('sbom.snapshot_get', { id: snap1!.id }, readToken)) as {
        id: string;
        document: { untrusted: true; text: string };
      };
      expect(fetched.id).toBe(snap1!.id);
      expect(fetched.document.untrusted).toBe(true);
      expect(fetched.document.text).toContain('CycloneDX');

      // Queuing requires active admin account (accountOnly: true).
      await expectCode(call('sbom.generate_run', { repo: 'acme/api' }, runToken), 'forbidden');
      await expectCode(call('sbom.generate_run', { repo: 'acme/api' }, adminToken), 'forbidden');
      const queued = (await call('sbom.generate_run', { repo: 'acme/api' }, admin)) as {
        jobs: { kind: string; deduplicated: boolean }[];
      };
      expect(queued.jobs).toHaveLength(1);
      expect(queued.jobs[0]?.kind).toBe('sbom.generate');

      for (const bad of ADVERSARIAL_CURSORS) {
        await expectCode(call('sbom.snapshots_list', { cursor: bad }, readToken), 'invalid_input');
      }
    }));

  it('serves PQC inventory, TLS probes, summary readiness score, and scan launch', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const call = (name: string, input: object = {}, who: Actor = admin) =>
        invokeWith(testRegistry, ctxFor(app, who, NOW), name, input);

      const repo = (await call('repos.add', {
        name: 'acme/crypto',
        url: 'https://github.com/acme/crypto.git',
        branches: ['main'],
      })) as { id: string };
      await call('domains.add', { name: 'edge.example.com' });

      await app`
        insert into pqc_crypto_assets
          (repo_id, branch, source_path, line_number, asset_type, algorithm, key_size_bits,
           primitive, pqc_status, cnsa2_target, rule_id, observed_at)
        values
          (${repo.id}, 'main', 'src/a.ts', 5, 'algorithm', 'ML-DSA-87', null, 'signature', 'quantum_safe', 'FIPS 204 ML-DSA-87', 'pqc:ml_dsa_present', ${NOW}),
          (${repo.id}, 'main', 'src/b.ts', 10, 'protocol', 'TLS-1.1', null, 'tls', 'deprecated_now', 'TLS 1.3 + X25519MLKEM768', 'pqc:legacy_tls_protocol', ${NOW})`;

      await app`
        insert into pqc_tls_probes
          (hostname, port, tls_version, cipher_suite, key_exchange_group, key_exchange_code,
           pqc_hybrid_negotiated, cnsa2_verdict, probed_at)
        values
          ('edge.example.com', 443, 'TLSv1.3', 'TLS_AES_256_GCM_SHA384', 'X25519MLKEM768', 4588, true, 'hybrid_ready', ${NOW})`;

      const inv = (await call('pqc.inventory_list', { repo: 'acme/crypto' }, readToken)) as {
        items: { algorithm: { untrusted: true; text: string } }[];
      };
      expect(inv.items).toHaveLength(2);

      const probes = (await call(
        'pqc.tls_probes_list',
        { pqc_hybrid_negotiated: true },
        readToken
      )) as {
        items: { key_exchange_code: number; cnsa2_verdict: string }[];
      };
      expect(probes.items).toHaveLength(1);
      expect(probes.items[0]?.key_exchange_code).toBe(4588);

      const summary = (await call('pqc.summary_get', { repo: 'acme/crypto' }, readToken)) as {
        total_assets: number;
        readiness_score: number;
        traffic_readiness_score: number;
        tls_hybrid_ready: number;
        by_category: {
          traffic_encryption: { total: number; deprecated_now: number; readiness_score: number };
          tls_compatibility_floor: {
            total: number;
            vulnerable_2030: number;
            readiness_score: number;
          };
          non_traffic_primitives: { total: number; quantum_safe: number; readiness_score: number };
        };
      };
      expect(summary).toMatchObject({
        total_assets: 2,
        readiness_score: 50,
        traffic_readiness_score: 0,
        tls_hybrid_ready: 1,
        by_category: {
          traffic_encryption: { total: 1, deprecated_now: 1, readiness_score: 0 },
          tls_compatibility_floor: { total: 0, vulnerable_2030: 0, readiness_score: 100 },
          non_traffic_primitives: { total: 1, quantum_safe: 1, readiness_score: 100 },
        },
      });

      // Adding a TLS 1.2 minimum compatibility floor must land in `tls_compatibility_floor`
      // (weight 0.75) without dragging down `traffic_encryption`.
      await app`
        insert into pqc_crypto_assets
          (repo_id, branch, source_path, line_number, asset_type, algorithm, key_size_bits,
           primitive, pqc_status, cnsa2_target, rule_id, observed_at)
        values
          (${repo.id}, 'main', 'deploy/nginx.conf', 3, 'protocol', 'TLS-1.2', null, 'tls', 'vulnerable_2030', 'TLS 1.3 + X25519MLKEM768', 'pqc:tls_1_2_min_floor', ${NOW})`;
      const withFloor = (await call(
        'pqc.summary_get',
        { repo: 'acme/crypto' },
        readToken
      )) as typeof summary;
      expect(withFloor).toMatchObject({
        total_assets: 3,
        readiness_score: 58,
        traffic_readiness_score: 0,
        by_category: {
          traffic_encryption: { total: 1, deprecated_now: 1, readiness_score: 0 },
          tls_compatibility_floor: { total: 1, vulnerable_2030: 1, readiness_score: 75 },
          non_traffic_primitives: { total: 1, quantum_safe: 1, readiness_score: 100 },
        },
      });

      const run = (await call('pqc.scan_run', { mode: 'all' }, admin)) as {
        jobs: { kind: string }[];
      };
      expect(run.jobs.map((j) => j.kind).sort()).toEqual(['pqc.scan', 'pqc.tls_probe']);
    }));

  it('upserts cloud accounts, lists resources and posture checks, summarizes posture, and reports engine status', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, adminToken } = await setupActors(owner);
      const call = (name: string, input: object = {}, who: Actor = admin) =>
        invokeWith(testRegistry, ctxFor(app, who, NOW), name, input);

      await expectCode(
        call(
          'cloudposture.account_upsert',
          { provider: 'aws', account_key: 'aws-main', display_name: 'Acme AWS' },
          adminToken
        ),
        'forbidden'
      );

      const account = (await call(
        'cloudposture.account_upsert',
        {
          provider: 'aws',
          account_key: 'aws-main',
          display_name: 'Acme AWS Production',
          environment: 'production',
          scope_config: { regions: ['us-east-1'] },
        },
        admin
      )) as { id: string; account_key: string };
      expect(account.account_key).toBe('aws-main');

      // scope_config rejects unknown keys and secret-shaped fields cleanly.
      await expectCode(
        call(
          'cloudposture.account_upsert',
          {
            provider: 'aws',
            account_key: 'aws-bad-field',
            display_name: 'Bad Scope',
            scope_config: { unexpected: true },
          },
          admin
        ),
        'invalid_input'
      );
      await expectCode(
        call(
          'cloudposture.account_upsert',
          {
            provider: 'aws',
            account_key: 'aws-secret-field',
            display_name: 'Secret Scope',
            scope_config: { api_key: 'never-store-in-scope-config' },
          },
          admin
        ),
        'invalid_input'
      );

      const [resRow] = await app<{ id: string }[]>`
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, region, exposure, crown_jewel, last_seen_at)
        values
          (${account.id}, 'aws', 'storage_bucket', 'arn:aws:s3:::acme-vault', 'acme-vault', 'us-east-1', 'public', true, ${NOW})
        returning id`;

      await app`
        insert into posture_checks
          (cloud_account_id, cloud_resource_id, engine, check_id, title, severity, status, checked_at)
        values
          (${account.id}, ${resRow!.id}, 'cspm', 'cspm_aws_s3_public', 'Public S3 bucket', 'critical', 'fail', ${NOW}),
          (${account.id}, ${resRow!.id}, 'cspm', 'cspm_aws_s3_encrypted', 'Encrypted S3 bucket', 'medium', 'pass', ${NOW})`;

      const accounts = (await call(
        'cloudposture.accounts_list',
        { provider: 'aws' },
        readToken
      )) as {
        items: { id: string }[];
      };
      expect(accounts.items).toHaveLength(1);

      const resources = (await call(
        'cloudposture.resources_list',
        { crown_jewel: true, exposure: 'public' },
        readToken
      )) as { items: { id: string }[] };
      expect(resources.items).toHaveLength(1);

      const checks = (await call(
        'cloudposture.checks_list',
        { engine: 'cspm', status: 'fail' },
        readToken
      )) as { items: { check_id: string }[] };
      expect(checks.items.map((c) => c.check_id)).toEqual(['cspm_aws_s3_public']);

      await app`
        insert into cloud_resources
          (cloud_account_id, provider, resource_kind, resource_uid, name, exposure, crown_jewel,
           posture_attrs)
        values (${account.id}, 'aws', 'storage_bucket', 'arn:aws:s3:::acme-gone', 'acme-gone',
                'public', true, '{"panoptes_retired": true}')`;
      const summary = (await call('cloudposture.summary_get', { provider: 'aws' }, readToken)) as {
        accounts_total: number;
        resources_total: number;
        resources_public: number;
        resources_crown_jewel: number;
        pass_rate_pct: number;
      };
      expect(summary).toMatchObject({
        accounts_total: 1,
        resources_total: 1,
        resources_public: 1,
        resources_crown_jewel: 1,
        pass_rate_pct: 50,
      });

      const scanQueued = (await call('cloudposture.scan_run', { lane: 'all' }, admin)) as {
        jobs: { kind: string }[];
      };
      expect(scanQueued.jobs.map((j) => j.kind).sort()).toEqual([
        'posture.cloud',
        'posture.host_cis',
        'posture.k8s',
      ]);

      const engines = (await call('scans.engines_status', {}, readToken)) as {
        engines: {
          engine: string;
          pinned_version: string;
          status: string;
          partial_coverage: boolean;
          last_failure_reason: string | null;
          recent_failures: unknown[];
        }[];
      };
      expect(engines.engines).toHaveLength(13);
      expect(engines.engines.find((e) => e.engine === 'opengrep')?.pinned_version).toBe('2.2.0');
      expect(engines.engines.find((e) => e.engine === 'trivy')?.pinned_version).toBe('0.77.0');
      expect(engines.engines.every((e) => e.status === 'not_run')).toBe(true);
      expect(engines.engines.every((e) => e.partial_coverage === false)).toBe(true);
      expect(engines.engines.every((e) => e.recent_failures.length === 0)).toBe(true);
    }));

  it('never infers code.scan engine health from parent scan_jobs and reports bounded sanitized failures from scan_engine_runs', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const call = (name: string, input: object = {}, who: Actor = admin) =>
        invokeWith(testRegistry, ctxFor(app, who, NOW), name, input);

      const repo = (await call('repos.add', {
        name: 'acme/web',
        url: 'https://github.com/acme/web.git',
        branches: ['main'],
      })) as { id: string };

      const t1 = new Date('2026-12-10T10:00:00.000Z');
      const t2 = new Date('2026-12-10T11:00:00.000Z');
      // Insert legacy completed code.scan + sbom.generate + failed posture.cloud jobs with ZERO scan_engine_runs rows.
      await owner`
        insert into scan_jobs (kind, state, payload, result, attempts, created_at, finished_at)
        values
          ('code.scan', 'done', ${owner.json({ repo: 'acme/web', branch: 'main' })}, '{"complete":1}'::jsonb, 1, ${t1}, ${t1}),
          ('sbom.generate', 'done', ${owner.json({ repo: 'acme/web', branch: 'main' })}, '{"components":10}'::jsonb, 1, ${t1}, ${t1})`;
      await owner`
        insert into scan_jobs (kind, state, payload, error, attempts, created_at, finished_at)
        values
          ('posture.cloud', 'failed', ${owner.json({ repo: 'acme/web' })},
           'failed against https://user:ghp_SecretToken12345678901234567890@cloud.example/api', 1, ${t2}, ${t2})`;

      const legacy = (await call('scans.engines_status', {}, readToken)) as {
        engines: {
          engine: string;
          status: string;
          partial_coverage: boolean;
          last_failure_reason: string | null;
          recent_failures: { repo_name: string | null; branch: string | null; reason: string }[];
        }[];
      };
      const byLegacy = new Map(legacy.engines.map((e) => [e.engine, e]));
      // Generic code.scan job WITHOUT scan_engine_runs rows MUST NOT mark ANY code.scan engine as ok.
      for (const eng of [
        'opengrep',
        'gitleaks',
        'kingfisher',
        'trivy',
        'osv',
        'zizmor',
        'actionlint',
      ]) {
        expect(byLegacy.get(eng)?.status, eng).toBe('not_run');
      }
      // Single-engine legacy job kinds still fall back cleanly with scrubbed failure reasons.
      expect(byLegacy.get('syft')?.status).toBe('ok');
      expect(byLegacy.get('cloud_posture')?.status).toBe('failing');
      expect(byLegacy.get('cloud_posture')?.partial_coverage).toBe(true);
      expect(byLegacy.get('cloud_posture')?.last_failure_reason).not.toContain('ghp_');
      expect(byLegacy.get('cloud_posture')?.last_failure_reason).not.toContain('https://');

      // Insert 7 trivy failures in scan_engine_runs to verify recent_failures is bounded to 5 newest.
      for (let i = 1; i <= 7; i += 1) {
        const at = new Date(t2.getTime() + i * 60_000);
        await app`
          insert into scan_engine_runs
            (job_kind, repo_id, repo_name, branch, engine, outcome, findings_count,
             failure_reason, partial_coverage, started_at, finished_at)
          values
            ('code.scan', ${repo.id}, 'acme/web', 'main', 'trivy', 'failed', 0,
             ${`trivy_exit_${i}`}, false, ${at}, ${at})`;
      }

      const after = (await call('scans.engines_status', {}, readToken)) as typeof legacy;
      const trivy = after.engines.find((e) => e.engine === 'trivy')!;
      expect(trivy.status).toBe('failing');
      expect(trivy.partial_coverage).toBe(true);
      expect(trivy.last_failure_reason).toBe('trivy_exit_7');
      expect(trivy.recent_failures).toHaveLength(5);
      expect(trivy.recent_failures.map((f) => f.reason)).toEqual([
        'trivy_exit_7',
        'trivy_exit_6',
        'trivy_exit_5',
        'trivy_exit_4',
        'trivy_exit_3',
      ]);
    }));
});
