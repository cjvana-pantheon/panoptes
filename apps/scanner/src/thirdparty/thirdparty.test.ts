// Unit and integration tests for all 7 third-party scanner adapters (Trivy, Kingfisher, Syft,
// OSV-Scanner, Zizmor, Actionlint, strictly passive Nuclei), optional code engine orchestration,
// and all 12 bundled OpenGrep rulepacks (86 rules).

import { chmod, mkdir, mkdtemp, readFile, readdir, rm, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import { untrusted } from '@panoptes/core';
import { withScannerTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { parse as parseYaml } from 'yaml';
import { z } from 'zod';
import { runOptionalCodeEngines } from '../code/engine.js';
import { actionlintArgs, parseActionlintReport, runActionlint } from './actionlint.js';
import { kingfisherArgs, parseKingfisherReport, runKingfisher } from './kingfisher.js';
import {
  NUCLEI_EXCLUDED_INTRUSIVE_TAGS,
  NUCLEI_TRUSTED_TEMPLATES_ROOT,
  buildNucleiPassiveArgs,
  parseNucleiPassiveOutput,
  runNucleiPassive,
  sanitizePassiveTags,
  validateTemplatesDir,
} from './nuclei-passive.js';
import { osvScannerArgs, parseOsvReport, runOsvScanner } from './osv.js';
import { parseSyftSbom, persistSbomSnapshot, runSyft, syftArgs } from './syft.js';
import { parseTrivyReport, runTrivy, trivyFsArgs, trivyImageArgs } from './trivy.js';
import { parseZizmorReport, runZizmor, zizmorArgs } from './zizmor.js';

describe('trivy adapter', () => {
  it('builds offline fs and image CLI arguments cleanly', () => {
    const fsArgs = trivyFsArgs({
      targetDir: '/scan/tree',
      reportPath: '/scan/out/trivy.json',
      cacheDir: '/scan/home/cache',
    });
    expect(fsArgs).toEqual(
      expect.arrayContaining([
        'fs',
        '--scanners',
        'vuln,misconfig',
        '--skip-db-update',
        '--offline-scan',
      ])
    );
    const imgArgs = trivyImageArgs({
      imageRef: 'ghcr.io/acme/app:1.0.0',
      reportPath: '/scan/out/img.json',
      cacheDir: '/scan/home/cache',
    });
    expect(imgArgs[0]).toBe('image');
    expect(imgArgs).toContain('--skip-db-update');
    expect(imgArgs.at(-1)).toBe('ghcr.io/acme/app:1.0.0');
  });

  it('parses CVEs and IaC misconfigurations while skipping PASS rows and traversal paths', () => {
    const report = {
      SchemaVersion: 2,
      Results: [
        {
          Target: 'package-lock.json',
          Type: 'npm',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2026-1001',
              PkgName: 'lodash',
              InstalledVersion: '4.17.20',
              FixedVersion: '4.17.21',
              Severity: 'HIGH',
              Title: 'Prototype pollution in lodash',
            },
          ],
        },
        {
          Target: 'infra/main.tf',
          Type: 'terraform',
          Misconfigurations: [
            {
              ID: 'AVD-AWS-0086',
              AVDID: 'AVD-AWS-0086',
              Title: 'S3 bucket does not block public ACLs',
              Message: 'Public ACLs allowed on S3 bucket.',
              Resolution: 'Set block_public_acls = true.',
              Severity: 'CRITICAL',
              Status: 'FAIL',
              CauseMetadata: { StartLine: 12, EndLine: 20, Resource: 'aws_s3_bucket.assets' },
            },
            {
              ID: 'AVD-AWS-0087',
              Title: 'Passing check',
              Severity: 'LOW',
              Status: 'PASS',
            },
          ],
        },
        {
          Target: '../outside.tf',
          Misconfigurations: [{ ID: 'AVD-AWS-0001', Severity: 'HIGH', Status: 'FAIL' }],
        },
      ],
    };

    const parsed = parseTrivyReport(report, { mode: 'fs' });
    expect(parsed.vulnCount).toBe(1);
    expect(parsed.misconfigCount).toBe(1);
    expect(parsed.malformed).toBe(1);
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.findings[0]).toMatchObject({
      source: 'trivy',
      findingSource: 'scanner',
      namespace: 'trivy_vuln',
      ruleId: 'trivy_vuln:CVE-2026-1001',
      severity: 'high',
      path: 'package-lock.json',
    });
    expect(parsed.findings[1]).toMatchObject({
      source: 'trivy',
      findingSource: 'scanner',
      namespace: 'trivy_config',
      ruleId: 'trivy_config:AVD-AWS-0086',
      severity: 'critical',
      path: 'infra/main.tf',
      startLine: 12,
      endLine: 20,
    });
  });

  it('returns not_run gracefully when the trivy binary is absent', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-trivy-'));
    try {
      const res = await runTrivy({
        command: path.join(dir, 'no-such-trivy'),
        target: dir,
        mode: 'fs',
        home: dir,
        outDir: dir,
        signal: new AbortController().signal,
      });
      expect(res.outcome).toBe('not_run');
      expect(res.reason).toBe('binary_missing');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('kingfisher adapter', () => {
  it('always passes --no-validate and redacts matched secrets completely', () => {
    const args = kingfisherArgs({ targetDir: '/scan/tree', reportPath: '/scan/out/kf.json' });
    expect(args).toContain('--no-validate');
    expect(args).toContain('--no-update-check');

    const fakeSecret = ['fixture', 'secret', 'token', '99887766554433221100'].join('_');
    const parsed = parseKingfisherReport(
      {
        findings: [
          {
            rule: { id: 'aws-access-key', name: 'AWS Access Key' },
            finding: {
              path: '/scan/tree/src/config.ts',
              line: 14,
              end_line: 14,
              secret: fakeSecret,
              entropy: 4.82,
            },
          },
          {
            rule: { id: 'bad-outside' },
            finding: { path: '/etc/passwd', line: 1, secret: 'abcdef1234567890' },
          },
        ],
      },
      '/scan/tree'
    );

    expect(parsed.malformed).toBe(1);
    expect(parsed.findings).toHaveLength(1);
    const serialized = JSON.stringify(parsed);
    expect(serialized).not.toContain(fakeSecret);
    expect(serialized).not.toContain('99887766');
    expect(parsed.findings[0]).toMatchObject({
      source: 'kingfisher',
      ruleId: 'kingfisher:aws-access-key',
      severity: 'high',
      path: 'src/config.ts',
      startLine: 14,
    });
    expect(parsed.findings[0]?.evidence.secret_prefix).toBe('fixt');
    expect(parsed.findings[0]?.evidence.validated_live).toBe(false);
  });

  it('parses Kingfisher v2.23+ snippet and string entropy fields without leaking raw secrets', () => {
    const fakeSecret = ['pat', 'demo', 'token', 'aB9xK2mP7qR4tV8wY1zC'].join('_');
    const parsed = parseKingfisherReport(
      {
        findings: [
          {
            rule: { id: 'betterleaks.github-pat', name: 'github-pat' },
            finding: {
              path: '/scan/tree/config.env',
              line: 2,
              snippet: fakeSecret,
              entropy: '5.22',
            },
          },
        ],
      },
      '/scan/tree'
    );

    expect(parsed.malformed).toBe(0);
    expect(parsed.findings).toHaveLength(1);
    expect(JSON.stringify(parsed)).not.toContain(fakeSecret);
    expect(parsed.findings[0]).toMatchObject({
      ruleId: 'kingfisher:betterleaks.github-pat',
      path: 'config.env',
      startLine: 2,
    });
    expect(parsed.findings[0]?.evidence.entropy).toBe(5.22);
  });

  it('returns not_run when binary is absent', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-kf-'));
    try {
      const res = await runKingfisher({
        command: path.join(dir, 'missing-kingfisher'),
        treeDir: dir,
        home: dir,
        outDir: dir,
        signal: new AbortController().signal,
      });
      expect(res.outcome).toBe('not_run');
      expect(res.reason).toBe('binary_missing');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('syft adapter & sbom_snapshots persistence', () => {
  it('parses CycloneDX 1.5/1.7 and SPDX 2.3 documents and persists snapshots to Postgres', async () => {
    expect(
      syftArgs({ target: 'dir:/scan/tree', format: 'cyclonedx_1_7', outputPath: '/out/sbom.json' })
    ).toEqual([
      'scan',
      'dir:/scan/tree',
      '-o',
      'cyclonedx-json=/out/sbom.json',
      '--scope',
      'squashed',
      '-q',
    ]);

    const cdx = parseSyftSbom(
      {
        bomFormat: 'CycloneDX',
        specVersion: '1.5',
        components: [
          { name: 'zod', version: '4.6.7', licenses: [{ license: { id: 'MIT' } }] },
          { name: 'yaml', version: '2.9.1', licenses: [{ expression: 'ISC' }] },
        ],
      },
      'cyclonedx_1_7'
    );
    expect(cdx.componentCount).toBe(2);
    expect(cdx.licenseSummary).toEqual({ MIT: 1, ISC: 1 });
    expect(cdx.digestSha256).toMatch(/^[0-9a-f]{64}$/);

    const spdx = parseSyftSbom(
      {
        spdxVersion: 'SPDX-2.3',
        packages: [{ name: 'zod', versionInfo: '4.6.7', licenseConcluded: 'MIT' }],
      },
      'spdx_2_3'
    );
    expect(spdx.componentCount).toBe(1);
    expect(spdx.licenseSummary).toEqual({ MIT: 1 });

    await withScannerTestDb(async (scanner, owner) => {
      const [repo] = await owner<{ id: string }[]>`
        insert into repos (name, url, branches) values ('acme/api', 'https://github.com/acme/api', ${['main']})
        returning id`;
      const id = await persistSbomSnapshot(scanner, {
        repoId: repo!.id,
        branch: 'main',
        commitSha: 'a'.repeat(40),
        imageRef: null,
        format: cdx.format,
        generator: 'syft',
        generatorVersion: '1.58.0',
        digestSha256: cdx.digestSha256,
        componentCount: cdx.componentCount,
        licenseSummary: cdx.licenseSummary,
        document: cdx.document,
        createdAt: new Date('2026-12-19T10:00:00.000Z'),
      });
      const rows = await scanner<{ component_count: number; generator: string }[]>`
        select component_count, generator from sbom_snapshots where id = ${id}`;
      expect(rows).toEqual([{ component_count: 2, generator: 'syft' }]);
    });

    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-syft-'));
    try {
      const missing = await runSyft({
        command: path.join(dir, 'missing-syft'),
        target: `dir:${dir}`,
        home: dir,
        outDir: dir,
        signal: new AbortController().signal,
      });
      expect(missing.outcome).toBe('not_run');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('osv-scanner, zizmor, and actionlint adapters', () => {
  it('parses OSV-Scanner vulnerabilities and license violations', () => {
    expect(osvScannerArgs({ targetDir: '/scan/tree', offline: true })).toEqual([
      'scan',
      'source',
      '--format',
      'json',
      '--offline',
      '-r',
      '/scan/tree',
    ]);
    const parsed = parseOsvReport(
      {
        results: [
          {
            source: { path: '/scan/tree/pnpm-lock.yaml', type: 'lockfile' },
            packages: [
              {
                package: { name: 'undici', version: '6.10.0', ecosystem: 'npm' },
                groups: [{ ids: ['GHSA-1111-2222-3333'], max_severity: '7.5' }],
                vulnerabilities: [
                  {
                    id: 'GHSA-1111-2222-3333',
                    summary: 'HTTP request smuggling in undici',
                    aliases: ['CVE-2026-0042'],
                  },
                ],
                licenses: ['MIT'],
                license_violations: ['AGPL-3.0-only'],
              },
            ],
          },
        ],
      },
      '/scan/tree'
    );
    expect(parsed.malformed).toBe(0);
    expect(parsed.licenseCounts).toEqual({ MIT: 1 });
    expect(parsed.findings).toHaveLength(2);
    expect(parsed.findings[0]).toMatchObject({
      source: 'osv_scanner',
      ruleId: 'osv:GHSA-1111-2222-3333',
      severity: 'high',
      path: 'pnpm-lock.yaml',
    });
    expect(parsed.findings[1]).toMatchObject({
      source: 'osv_scanner',
      ruleId: 'osv:license_AGPL-3.0-only',
      severity: 'medium',
    });
  });

  it('parses Zizmor offline JSON findings', () => {
    expect(zizmorArgs({ workflowsDir: '/scan/tree/.github/workflows' })).toContain('--offline');
    const parsed = parseZizmorReport(
      [
        {
          ident: 'template-injection',
          desc: 'Code injection via template expansion',
          url: 'https://docs.zizmor.sh/audits/#template-injection',
          determinations: { confidence: 'High', severity: 'High' },
          locations: [
            {
              symbolic: {
                key: { Local: { given_path: '.github/workflows/ci.yml' } },
                annotation: 'untrusted github.event.pull_request.title expansion',
                location: { start_point: { row: 18 }, end_point: { row: 19 } },
              },
            },
          ],
        },
      ],
      '/scan/tree'
    );
    expect(parsed.malformed).toBe(0);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0]).toMatchObject({
      source: 'zizmor',
      ruleId: 'zizmor:template-injection',
      severity: 'high',
      path: '.github/workflows/ci.yml',
      startLine: 19,
      endLine: 20,
    });

    const v133 = parseZizmorReport(
      [
        {
          ident: 'artipacked',
          desc: 'credential persistence through GitHub Actions artifacts',
          determinations: { confidence: 'Low', severity: 'Medium' },
          locations: [
            {
              symbolic: {
                key: { Local: { verbatim_path: '/scan/tree/.github/workflows/release.yml' } },
                annotation: 'does not set persist-credentials: false',
                kind: 'Primary',
              },
              concrete: {
                location: { start_point: { row: 7 }, end_point: { row: 7 } },
              },
            },
          ],
        },
      ],
      '/scan/tree'
    );
    expect(v133.malformed).toBe(0);
    expect(v133.findings).toHaveLength(1);
    expect(v133.findings[0]).toMatchObject({
      ruleId: 'zizmor:artipacked',
      path: '.github/workflows/release.yml',
      startLine: 8,
      endLine: 8,
    });
  });

  it('parses Actionlint JSON findings', () => {
    expect(actionlintArgs({ workflowFiles: ['.github/workflows/ci.yml'] })).toEqual([
      '-format',
      '{{json .}}',
      '-no-color',
      '-shellcheck=',
      '-pyflakes=',
      '.github/workflows/ci.yml',
    ]);
    const parsed = parseActionlintReport(
      [
        {
          message: 'property "unknown_field" is not defined in object type',
          filepath: '.github/workflows/ci.yml',
          line: 24,
          column: 9,
          kind: 'expression',
        },
      ],
      '/scan/tree'
    );
    expect(parsed.malformed).toBe(0);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0]).toMatchObject({
      source: 'actionlint',
      ruleId: 'actionlint:expression',
      severity: 'medium',
      path: '.github/workflows/ci.yml',
      startLine: 24,
    });
  });

  it('orchestrates optional code engines cleanly via stand-in binaries and degrades gracefully when absent', async () => {
    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-opt-engines-'));
    try {
      const tree = path.join(dir, 'tree');
      const wfDir = path.join(tree, '.github', 'workflows');
      const home = path.join(dir, 'home');
      const out = path.join(dir, 'out');
      await mkdir(wfDir, { recursive: true });
      await mkdir(home, { recursive: true });
      await mkdir(out, { recursive: true });
      await writeFile(path.join(wfDir, 'ci.yml'), 'name: ci\non: push\njobs: {}\n');

      const actionlintStub = path.join(dir, 'actionlint-stub.mjs');
      await writeFile(
        actionlintStub,
        `#!/usr/bin/env node
process.stdout.write(JSON.stringify([{ message: 'bad expr', filepath: '.github/workflows/ci.yml', line: 3, column: 1, kind: 'expression' }]));
process.exit(1);
`
      );
      await chmod(actionlintStub, 0o755);

      const res = await runOptionalCodeEngines(
        {
          trivy: { command: path.join(dir, 'missing-trivy') },
          kingfisher: { command: path.join(dir, 'missing-kingfisher') },
          osv: { command: path.join(dir, 'missing-osv') },
          zizmor: { command: path.join(dir, 'missing-zizmor') },
          actionlint: { command: actionlintStub },
        },
        { tree, home, out },
        { signal: new AbortController().signal, heartbeat: () => Promise.resolve() }
      );
      expect(res.outcomes).toEqual({
        trivy: 'not_run',
        kingfisher: 'not_run',
        osv: 'not_run',
        zizmor: 'not_run',
        actionlint: 'ok',
      });
      expect(res.findings).toHaveLength(1);
      expect(res.findings[0]?.ruleId).toBe('actionlint:expression');

      // Direct missing-binary checks for osv, zizmor, actionlint.
      const sig = new AbortController().signal;
      expect(
        (
          await runOsvScanner({
            command: path.join(dir, 'no-osv'),
            targetDir: tree,
            home,
            signal: sig,
          })
        ).outcome
      ).toBe('not_run');
      expect(
        (
          await runZizmor({
            command: path.join(dir, 'no-zizmor'),
            treeDir: tree,
            home,
            signal: sig,
          })
        ).outcome
      ).toBe('not_run');
      expect(
        (
          await runActionlint({
            command: path.join(dir, 'no-al'),
            treeDir: tree,
            home,
            signal: sig,
          })
        ).outcome
      ).toBe('not_run');
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe('strictly passive nuclei adapter', () => {
  it('stays off by default, refuses private/metadata IPs, strips intrusive tags, and rejects untrusted template dirs', async () => {
    expect(sanitizePassiveTags(['headers', 'sqli', 'fuzz', 'rce', 'tls', 'exploit'])).toEqual([
      'headers',
      'tls',
    ]);
    const args = buildNucleiPassiveArgs({
      targetUrl: 'https://app.example.test/',
      tags: ['headers', 'dos', 'intrusive', 'ssl'],
    });
    expect(args).toContain('-no-interactsh');
    expect(args).toContain('-disable-update-check');
    expect(args).toContain('-disable-redirects');
    expect(args).toContain('-restrict-local-network-access');
    expect(args[args.indexOf('-tags') + 1]).toBe('headers,ssl');
    const etags = args[args.indexOf('-etags') + 1] ?? '';
    for (const banned of NUCLEI_EXCLUDED_INTRUSIVE_TAGS) {
      expect(etags.split(',')).toContain(banned);
    }

    expect(() => validateTemplatesDir('/tmp/evil-templates')).toThrow(/refused/);
    expect(() => validateTemplatesDir(`${NUCLEI_TRUSTED_TEMPLATES_ROOT}/../etc`)).toThrow(
      /refused/
    );
    expect(validateTemplatesDir(`${NUCLEI_TRUSTED_TEMPLATES_ROOT}/tls`)).toBe(
      `${NUCLEI_TRUSTED_TEMPLATES_ROOT}/tls`
    );

    const dir = await mkdtemp(path.join(tmpdir(), 'panoptes-nuclei-'));
    try {
      const sig = new AbortController().signal;
      // Disabled by default -> not_run
      const off = await runNucleiPassive({
        enabled: false,
        command: '/usr/local/bin/nuclei',
        targetUrl: 'https://app.example.test/',
        allowlist: ['app.example.test'],
        home: dir,
        signal: sig,
      });
      expect(off).toMatchObject({ outcome: 'not_run', reason: 'disabled' });

      // Empty allowlist -> not_run
      const noAllow = await runNucleiPassive({
        enabled: true,
        command: '/usr/local/bin/nuclei',
        targetUrl: 'https://app.example.test/',
        allowlist: [],
        home: dir,
        signal: sig,
      });
      expect(noAllow).toMatchObject({ outcome: 'not_run', reason: 'allowlist_empty' });

      // SSRF private/loopback/metadata IPv4 & IPv6 blocked -> not_run
      for (const badIp of ['127.0.0.1', '169.254.169.254', '10.0.0.5', '::1', 'fe80::1']) {
        const blocked = await runNucleiPassive({
          enabled: true,
          command: '/usr/local/bin/nuclei',
          targetUrl: 'https://app.example.test/',
          allowlist: ['app.example.test'],
          resolve: () => Promise.resolve([badIp]),
          home: dir,
          signal: sig,
        });
        expect(blocked, badIp).toMatchObject({ outcome: 'not_run', reason: 'private_ip' });
      }
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });

  it('parses passive JSONL findings and drops any record tagged intrusive or exploit', () => {
    const jsonl = [
      JSON.stringify({
        'template-id': 'http-missing-hsts',
        'matched-at': 'https://app.example.test/',
        'matcher-name': 'strict-transport-security',
        info: {
          name: 'Missing Strict-Transport-Security Header',
          severity: 'low',
          tags: ['headers', 'misconfig'],
          description: 'HSTS header was not returned.',
        },
      }),
      JSON.stringify({
        'template-id': 'active-sqli-probe',
        'matched-at': 'https://app.example.test/',
        info: { name: 'Should be dropped', severity: 'critical', tags: ['sqli', 'intrusive'] },
      }),
      'not-valid-json',
    ].join('\n');

    const parsed = parseNucleiPassiveOutput(jsonl, 'app.example.test');
    expect(parsed.droppedIntrusive).toBe(1);
    expect(parsed.malformed).toBe(1);
    expect(parsed.findings).toHaveLength(1);
    expect(parsed.findings[0]).toMatchObject({
      source: 'nuclei_passive',
      findingSource: 'posture',
      ruleId: 'nuclei_passive:http-missing-hsts',
      severity: 'low',
      path: 'app.example.test',
    });
    void untrusted;
  });
});

describe('bundled OpenGrep rulepacks (rules/opengrep/*.yaml)', () => {
  it('validates all 12 YAML packs (86 rules), pure ASCII, unique panoptes-* IDs, and metadata', async () => {
    const rulesDir = path.join(import.meta.dirname, '..', '..', '..', '..', 'rules', 'opengrep');
    const files = (await readdir(rulesDir)).filter((f) => f.endsWith('.yaml')).sort();
    expect(files).toEqual([
      'docker.yaml',
      'github-actions.yaml',
      'go.yaml',
      'java.yaml',
      'kubernetes.yaml',
      'owasp-web.yaml',
      'pqc.yaml',
      'python.yaml',
      'rust.yaml',
      'sql.yaml',
      'terraform.yaml',
      'typescript.yaml',
    ]);

    const ruleSchema = z.object({
      id: z.string().regex(/^panoptes-[a-z0-9-]{1,80}$/),
      message: z.string().min(1),
      severity: z.enum(['ERROR', 'WARNING', 'INFO']),
      metadata: z
        .object({
          cwe: z
            .string()
            .regex(/^CWE-\d{1,5}$/)
            .optional(),
          remediation: z.string().min(1).optional(),
        })
        .loose(),
    });

    const seen = new Set<string>();
    let total = 0;
    for (const file of files) {
      const raw = await readFile(path.join(rulesDir, file), 'utf8');
      expect(
        [...raw].every((ch) => ch.charCodeAt(0) <= 127),
        `${file} ASCII`
      ).toBe(true);
      const doc = z.object({ rules: z.array(ruleSchema).min(1) }).parse(parseYaml(raw));
      for (const rule of doc.rules) {
        expect(seen.has(rule.id), `duplicate ${rule.id}`).toBe(false);
        seen.add(rule.id);
        total += 1;
      }
    }
    expect(total).toBe(86);
  });
});
