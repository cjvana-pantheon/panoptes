// Which engines the scanner process registers: none unless its own setting is on.

import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { mkdir, mkdtemp, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'esbuild';
import { AUDIT_UNIT_REVIEW } from '@panoptes/capabilities';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { z } from 'zod';
import {
  SCRATCH_PREFIXES,
  handlersFor,
  prepareScratch,
  redactorFor,
  startupBanner,
} from './main.js';
import { readSettings } from './settings.js';
import { tokenSource } from './token.js';

const BASE = { PANOPTES_APP_DATABASE_URL: 'postgresql://panoptes_app:pw@127.0.0.1:5/panoptes' };
const kinds = (env: Record<string, string>): string[] =>
  [...handlersFor(readSettings({ ...BASE, ...env }), tokenSource(undefined)).keys()].sort();

describe('engine registration', () => {
  it('registers no handler by default, and the exact kinds for each engine switched on', () => {
    expect(kinds({})).toEqual([]);
    expect(kinds({ PANOPTES_SCANNER_REDTEAM_ENABLED: 'true' })).toEqual([
      'redteam.agent',
      'redteam.map',
      'redteam.offensive',
      'redteam.test',
    ]);
    expect(kinds({ PANOPTES_SCANNER_REDTEAM_ENABLED: '1' })).toEqual([]);
    expect(kinds({ PANOPTES_SCANNER_POSTURE_ENABLED: 'true' })).toEqual(['dependabot.check']);
    expect(kinds({ PANOPTES_SCANNER_INVENTORY_ENABLED: 'true' })).toEqual(['inventory.sync']);
    expect(kinds({ PANOPTES_SCANNER_INTEL_ENABLED: 'true' })).toEqual([
      'intel.match',
      'intel.refresh',
    ]);
    expect(kinds({ PANOPTES_SCANNER_SUPPLY_ENABLED: 'true' })).toEqual(['supply.check']);
    expect(kinds({ PANOPTES_SCANNER_IMAGES_ENABLED: 'true' })).toEqual(['images.scan']);
    expect(kinds({ PANOPTES_SCANNER_ADDRESSES_ENABLED: 'true' })).toEqual(['addresses.refresh']);
    expect(kinds({ PANOPTES_SCANNER_CODE_ENABLED: 'true' })).toEqual(['code.scan', 'history.scan']);
    expect(kinds({ PANOPTES_SCANNER_PULLS_ENABLED: 'true' })).toEqual(['pulls.scan']);
    expect(kinds({ PANOPTES_SCANNER_SURFACE_ENABLED: 'true' })).toEqual(['surface.check']);
    expect(kinds({ PANOPTES_SCANNER_HOSTS_ENABLED: 'true' })).toEqual(['hosts.resolve']);
    expect(kinds({ PANOPTES_SCANNER_DISCOVERY_ENABLED: 'true' })).toEqual(['repos.discover']);
    expect(kinds({ PANOPTES_SCANNER_MONITOR_ENABLED: 'true' })).toEqual([
      'events.truncate_addresses',
      'monitor.catalog',
      'monitor.collect',
    ]);
    expect(kinds({ PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: 'true' })).toEqual([
      'audit.diff_review',
      'audit.unit_review',
    ]);
    expect(kinds({ PANOPTES_DESKTOP_INTEGRITY_ENABLED: 'true' })).toEqual(['desktop.integrity']);
    expect(kinds({ PANOPTES_SCANNER_SYFT_ENABLED: 'true' })).toEqual(['sbom.generate']);
    expect(kinds({ PANOPTES_SCANNER_PQC_ENABLED: 'true' })).toEqual(['pqc.scan', 'pqc.tls_probe']);
    expect(kinds({ PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'true' })).toEqual(['posture.cloud']);
    expect(kinds({ PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'true' })).toEqual(['posture.k8s']);
    expect(kinds({ PANOPTES_SCANNER_HOST_CIS_ENABLED: 'true' })).toEqual(['posture.host_cis']);
    expect(kinds({ PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'true' })).toEqual([
      'surface.nuclei_passive',
    ]);
    expect(
      kinds({
        PANOPTES_SCANNER_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_INVENTORY_ENABLED: 'true',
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
        PANOPTES_SCANNER_CIEM_ENABLED: 'true',
        PANOPTES_SCANNER_DSPM_ENABLED: 'true',
        PANOPTES_SCANNER_PROBE_ENABLED: 'true',
        PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'true',
        PANOPTES_SCANNER_CRAWL_ENABLED: 'true',
        PANOPTES_SCANNER_LIVENESS_ENABLED: 'true',
        PANOPTES_DESKTOP_INTEGRITY_ENABLED: 'true',
        PANOPTES_SCANNER_SYFT_ENABLED: 'true',
        PANOPTES_SCANNER_PQC_ENABLED: 'true',
        PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_HOST_CIS_ENABLED: 'true',
        PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'true',
      })
    ).toEqual([
      'addresses.refresh',
      'audit.diff_review',
      'audit.unit_review',
      'ciem.scan',
      'code.scan',
      'crawl.site',
      'dependabot.check',
      'desktop.integrity',
      'drift.hosted',
      'dspm.scan',
      'events.truncate_addresses',
      'history.scan',
      'hosts.resolve',
      'images.scan',
      'intel.match',
      'intel.refresh',
      'inventory.sync',
      'monitor.catalog',
      'monitor.collect',
      'posture.cloud',
      'posture.host_cis',
      'posture.k8s',
      'pqc.scan',
      'pqc.tls_probe',
      'probe.functions',
      'pulls.scan',
      'repos.discover',
      'sbom.generate',
      'secrets.liveness',
      'supply.check',
      'surface.check',
      'surface.nuclei_passive',
    ]);
    // Anything but the exact word leaves every engine off.
    expect(
      kinds({
        PANOPTES_SCANNER_POSTURE_ENABLED: '1',
        PANOPTES_SCANNER_INTEL_ENABLED: 'yes',
        PANOPTES_SCANNER_SUPPLY_ENABLED: 'on',
        PANOPTES_SCANNER_IMAGES_ENABLED: 'TRUE',
        PANOPTES_SCANNER_ADDRESSES_ENABLED: '1',
        PANOPTES_SCANNER_CODE_ENABLED: 'yes',
        PANOPTES_SCANNER_PULLS_ENABLED: 'TRUE',
        PANOPTES_SCANNER_SURFACE_ENABLED: '1',
        PANOPTES_SCANNER_HOSTS_ENABLED: 'yes',
        PANOPTES_SCANNER_DISCOVERY_ENABLED: 'TRUE',
        PANOPTES_SCANNER_MONITOR_ENABLED: 'on',
        PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: '1',
        PANOPTES_SCANNER_CIEM_ENABLED: 'yes',
        PANOPTES_SCANNER_DSPM_ENABLED: '1',
        PANOPTES_SCANNER_PROBE_ENABLED: 'on',
        PANOPTES_SCANNER_HOSTED_DRIFT_ENABLED: 'TRUE',
        PANOPTES_SCANNER_CRAWL_ENABLED: '1',
        PANOPTES_SCANNER_LIVENESS_ENABLED: 'yes',
        PANOPTES_DESKTOP_INTEGRITY_ENABLED: '1',
        PANOPTES_SCANNER_SYFT_ENABLED: 'yes',
        PANOPTES_SCANNER_PQC_ENABLED: '1',
        PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'TRUE',
        PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'on',
        PANOPTES_SCANNER_HOST_CIS_ENABLED: '1',
        PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'yes',
      })
    ).toEqual([]);
  });

  it('scrubs the monitor database password in both plain and URL-encoded forms across multi-env sources', () => {
    const pwStaging = 'panoptes+staging/pw=1';
    const pwProd = 'panoptes+prod/pw=2';
    const settings = readSettings({
      ...BASE,
      PANOPTES_SCANNER_MONITOR_ENABLED: 'true',
      PANOPTES_MONITOR_STAGING_DATABASE_URL: `postgresql://monitor:${encodeURIComponent(pwStaging)}@127.0.0.1:5432/staging`,
      PANOPTES_MONITOR_PRODUCTION_DATABASE_URL: `postgresql://monitor:${encodeURIComponent(pwProd)}@127.0.0.1:5433/prod`,
    });
    const redact = redactorFor(settings, tokenSource(undefined));
    expect(
      redact(
        `bad ${pwStaging} ${encodeURIComponent(pwStaging)} ${pwProd} ${encodeURIComponent(pwProd)}`
      )
    ).toBe('bad [redacted] [redacted] [redacted] [redacted]');
  });

  it('scrubs scanner databaseUrl password, OpenRouter/GitHub/panoptes/pansl tokens while preserving commit SHAs, and reaps history- scratch dirs', async () => {
    const appPw = 'ScannerApp+Secret/99';
    const settings = readSettings({
      PANOPTES_APP_DATABASE_URL: `postgresql://panoptes_scanner:${encodeURIComponent(appPw)}@127.0.0.1:5432/panoptes`,
    });
    const redact = redactorFor(settings, tokenSource(undefined));
    const orKey = ['sk', 'or', 'v1', 'AbCdEf1234567890!XYZ'].join('-');
    const ghTok = 'gh' + 'p_' + 'A1b2C3d4E5f6G7h8I9j0K1l2M3n4';
    const ghFine = 'github' + '_pat_' + 'A1b2C3d4E5f6G7h8I9j0_K1l2';
    const panTok = ['panoptes', 'Ab3dE6gH', 'a'.repeat(32)].join('_');
    const panslTok = 'pansl_' + 'b'.repeat(32);
    const sha = 'a'.repeat(40);
    const input = [
      `db=${appPw}`,
      `enc=${encodeURIComponent(appPw)}`,
      `b64=${Buffer.from(appPw, 'utf8').toString('base64')}`,
      `or=${orKey}`,
      `gh=${ghTok}`,
      `pat=${ghFine}`,
      `pan=${panTok}`,
      `sl=${panslTok}`,
      `commit=${sha}`,
    ].join(' ');
    const out = redact(input);
    for (const secret of [
      appPw,
      encodeURIComponent(appPw),
      Buffer.from(appPw, 'utf8').toString('base64'),
      orKey,
      ghTok,
      ghFine,
      panTok,
      panslTok,
    ]) {
      expect(out, secret).not.toContain(secret);
    }
    expect(out).toContain(`commit=${sha}`);

    expect(SCRATCH_PREFIXES).toContain('history-');
    const scratch = await mkdtemp(join(tmpdir(), 'desk-scratch-test-'));
    try {
      await mkdir(join(scratch, 'history-abc123'));
      await mkdir(join(scratch, 'keep-me'));
      await prepareScratch(scratch);
      expect(await readdir(scratch)).toEqual(['keep-me']);
    } finally {
      await rm(scratch, { recursive: true, force: true });
    }
  });

  it('bundles main and parse-worker with the package.json banner without ESM identifier collisions', async () => {
    const manifest = z
      .object({ scripts: z.object({ build: z.string() }) })
      .parse(JSON.parse(readFileSync(resolve(import.meta.dirname, '../package.json'), 'utf8')));
    const banner = manifest.scripts.build.match(/--banner:js="([^"]+)"/)?.[1];
    expect(banner).toBeTruthy();
    if (banner === undefined) throw new Error('missing esbuild banner');
    expect(banner).not.toMatch(/import\s*\{\s*createRequire\s*\}/);

    const outdir = await mkdtemp(join(tmpdir(), 'desk-scanner-bundle-'));
    try {
      await writeFile(join(outdir, 'package.json'), JSON.stringify({ type: 'module' }));
      await build({
        entryPoints: {
          main: resolve(import.meta.dirname, 'main.ts'),
          'parse-worker': resolve(import.meta.dirname, 'inventory/parse-worker.ts'),
        },
        outdir,
        platform: 'node',
        target: 'node24',
        format: 'esm',
        bundle: true,
        banner: { js: banner },
      });
      for (const file of ['main.js', 'parse-worker.js']) {
        const check = spawnSync(process.execPath, ['--check', join(outdir, file)], {
          encoding: 'utf8',
          timeout: 10_000,
        });
        expect(check.status, check.stderr).toBe(0);
      }
      const booted = spawnSync(process.execPath, [join(outdir, 'main.js')], {
        encoding: 'utf8',
        env: { NODE_ENV: 'test' },
        timeout: 10_000,
      });
      expect(booted.status).toBe(1);
      expect(booted.stderr).toContain('PANOPTES_APP_DATABASE_URL is not set');
      const loaded = spawnSync(
        process.execPath,
        [
          '--input-type=module',
          '--eval',
          'import ' + JSON.stringify(pathToFileURL(join(outdir, 'main.js')).href),
        ],
        {
          encoding: 'utf8',
          env: { NODE_ENV: 'test' },
          timeout: 10_000,
        }
      );
      expect(loaded.status, loaded.stderr).toBe(0);
      expect(loaded.stderr).toBe('');
    } finally {
      await rm(outdir, { recursive: true, force: true });
    }
  });

  it('includes all enterprise parity engines in startupBanner', () => {
    const banner = startupBanner(
      readSettings({
        ...BASE,
        PANOPTES_SCANNER_TRIVY_ENABLED: 'true',
        PANOPTES_SCANNER_KINGFISHER_ENABLED: 'true',
        PANOPTES_SCANNER_SYFT_ENABLED: 'true',
        PANOPTES_SCANNER_OSV_ENABLED: 'true',
        PANOPTES_SCANNER_ZIZMOR_ENABLED: 'true',
        PANOPTES_SCANNER_ACTIONLINT_ENABLED: 'true',
        PANOPTES_SCANNER_NUCLEI_PASSIVE_ENABLED: 'true',
        PANOPTES_SCANNER_PQC_ENABLED: 'true',
        PANOPTES_SCANNER_CLOUD_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_K8S_POSTURE_ENABLED: 'true',
        PANOPTES_SCANNER_HOST_CIS_ENABLED: 'true',
      })
    );
    for (const label of [
      'trivy on',
      'kingfisher on',
      'syft on',
      'osv on',
      'zizmor on',
      'actionlint on',
      'nuclei passive on',
      'pqc on',
      'cloud posture on',
      'k8s posture on',
      'host cis on',
    ]) {
      expect(banner).toContain(label);
    }
  });

  it('enforces zdr_enforced via loadActiveModelProvider for deep_audit across providers', async () => {
    await withScannerTestDb(async (scanner, owner) => {
      await owner`update model_settings set enabled = true, active_provider = 'anthropic'`;
      await owner`
        insert into model_provider_secrets
          (provider, key_version, iv, ciphertext, auth_tag, key_masked, key_fingerprint, zdr_enforced)
        values
          ('anthropic', 1, ${Buffer.alloc(12)}, ${Buffer.alloc(8)}, ${Buffer.alloc(16)}, 'sk-ant-...test', ${'0'.repeat(64)}, false)
        on conflict (provider) do update set zdr_enforced = false`;

      const [runRow] = await owner<{ id: string }[]>`
        insert into deep_audit_runs
          (repo, branch, mode, budget_micros, state, skill_commit, skill_version)
        values
          ('acme/api', 'main', 'unit', 100000, 'queued', ${'a'.repeat(40)}, ${'b'.repeat(12)})
        returning id`;

      const settings = readSettings({
        ...BASE,
        PANOPTES_SCANNER_DEEP_AUDIT_ENABLED: 'true',
      });
      const handlers = handlersFor(settings, tokenSource(undefined), undefined, scanner);
      const unitHandler = handlers.get(AUDIT_UNIT_REVIEW);
      expect(unitHandler).toBeDefined();

      const res = await unitHandler!(
        {
          id: '00000000-0000-0000-0000-000000000099',
          kind: AUDIT_UNIT_REVIEW,
          state: 'claimed',
          payload: untrusted(
            JSON.stringify({ run_id: runRow!.id, repo: 'acme/api', branch: 'main' })
          ),
          priority: 0,
          run_after: new Date(),
          attempts: 1,
          max_attempts: 3,
          lease_seconds: 300,
          claimed_by: 'test',
          claimed_at: new Date(),
          heartbeat_at: new Date(),
          finished_at: null,
          result: null,
          error: null,
          dedupe_key: null,
          created_at: new Date(),
        },
        {
          db: scanner,
          signal: new AbortController().signal,
          heartbeat: () => Promise.resolve(),
        }
      );

      expect(res).toMatchObject({
        disabled: true,
        reason: 'zdr_not_enforced',
        provider: 'anthropic',
        model_calls: 0,
      });

      const [updatedRun] = await scanner<{ state: string }[]>`
        select state from deep_audit_runs where id = ${runRow!.id}`;
      expect(updatedRun?.state).toBe('failed');
    });
  });
});
