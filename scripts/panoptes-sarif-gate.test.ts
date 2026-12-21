import { spawnSync } from 'node:child_process';
import { createServer } from 'node:http';
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';
import { inspectDocument, reportInput } from '../packages/capabilities/src/intake-document.js';
import { runPrCommentCli, upsertStickyPrComment } from './panoptes-pr-comment.mjs';
import { PR_GATE_STICKY_MARKER } from './panoptes-pr-gate.mjs';
import {
  SARIF_SCHEMA_URI,
  SARIF_VERSION,
  buildSarifDocument,
  deduplicateFindings,
  evaluateAttackDeltaGate,
  evaluateGate,
  formatMarkdownSummary,
  formatPrCommentMarkdown,
  formatSummaryTable,
  normalizeEngineFindings,
  parseAttackDeltaReport,
  parseCliArgs,
  parseEngineStatusRecords,
  redactSecretValue,
  redactSecretsInText,
  runSarifGate,
  sanitizeMarkdownCodeSpan,
  sanitizeMarkdownText,
} from './panoptes-sarif-gate.mjs';

const SYNTHETIC_GH_TOKEN = ['ghp', '_SyntheticNorthwindToken9876543210ABCDE'].join('');
const SYNTHETIC_AWS_KEY = ['AKIA', 'IOSFODNN7EXAMPLE'].join('');
const SYNTHETIC_STRIPE_KEY = ['sk_live', '_SyntheticAcmeKey1234567890abcdef'].join('');

describe('Panoptes SARIF 2.1.0 PR Gate', () => {
  it('validates root action.yml structure, pinned upload-sarif SHA, and safe env passing', () => {
    const raw = readFileSync(new URL('../action.yml', import.meta.url), 'utf8');
    const parsed = parse(raw) as {
      name: string;
      inputs: Record<string, { default?: string }>;
      outputs: Record<string, { value?: string }>;
      runs: {
        using: string;
        steps: Array<{ uses?: string; run?: string; env?: Record<string, string> }>;
      };
    };
    expect(parsed.name).toBe('Panoptes Security Gate');
    expect(parsed.runs.using).toBe('composite');
    expect(parsed.inputs.image?.default).toBe('ghcr.io/eventools-io/panoptes/scanner:latest');
    expect(parsed.inputs.engines?.default).toBe(
      'opengrep,gitleaks,trivy,zizmor,actionlint,pqc,agent-guard,auth-parity,hndl-pqc'
    );
    expect(parsed.inputs['fail-on']?.default).toBe('high');
    expect(parsed.inputs['sarif-output']?.default).toBe('panoptes-results.sarif');
    expect(parsed.inputs['upload-sarif']?.default).toBe('true');
    expect(parsed.inputs['panoptes-url']).toBeDefined();
    expect(parsed.inputs['panoptes-token']).toBeDefined();
    expect(parsed.inputs['attack-delta-path']?.default).toBe('');
    expect(parsed.inputs['fail-on-new-attack-paths']?.default).toBe('false');
    expect(parsed.inputs['fail-on-toxic-combinations']?.default).toBe('false');
    expect(parsed.inputs['base-ref']?.default).toBe('');
    expect(parsed.inputs['diff-base']?.default).toBe('');
    expect(parsed.inputs['post-pr-comment']?.default).toBe('false');
    expect(parsed.inputs['include-fix-hints']?.default).toBe('true');
    expect(parsed.inputs['write-job-summary']?.default).toBe('true');
    expect(parsed.inputs['fail-on-partial-engine']?.default).toBe('false');

    expect(parsed.outputs['sarif-file']?.value).toBe('${{ steps.gate.outputs.sarif-file }}');
    expect(parsed.outputs['sarif-output']?.value).toBe('${{ steps.gate.outputs.sarif-output }}');
    expect(parsed.outputs['partial-engine']?.value).toBe(
      '${{ steps.gate.outputs.partial-engine }}'
    );
    expect(parsed.outputs['partial-engine-count']?.value).toBe(
      '${{ steps.gate.outputs.partial-engine-count }}'
    );
    expect(parsed.outputs['changed-files-scanned']?.value).toBe(
      '${{ steps.gate.outputs.changed-files-scanned }}'
    );

    const uploadStep = parsed.runs.steps.find((step) =>
      step.uses?.startsWith('github/codeql-action/upload-sarif@')
    ) as { uses?: string; if?: string } | undefined;
    expect(uploadStep?.uses).toMatch(/@[0-9a-f]{40}$/);
    expect(uploadStep?.if).toContain(
      'github.event.pull_request.head.repo.full_name == github.repository'
    );

    // Verify P0 fixes, partial-engine tracking, diff-base, fix hints, and opt-in sticky PR comment step.
    const gateStep = parsed.runs.steps[0];
    expect(gateStep?.env?.PANOPTES_WRITE_JOB_SUMMARY).toBe('${{ inputs.write-job-summary }}');
    expect(gateStep?.env?.PANOPTES_FAIL_ON_PARTIAL_ENGINE).toBe(
      '${{ inputs.fail-on-partial-engine }}'
    );
    expect(gateStep?.env?.PANOPTES_DIFF_BASE).toBe('${{ inputs.diff-base }}');
    expect(gateStep?.env?.PANOPTES_POST_PR_COMMENT).toBe('${{ inputs.post-pr-comment }}');
    expect(gateStep?.env?.PANOPTES_INCLUDE_FIX_HINTS).toBe('${{ inputs.include-fix-hints }}');
    expect(gateStep?.run).toContain('size=1536m');
    expect(gateStep?.run).not.toContain('.github/workflows/*.yaml');
    expect(gateStep?.run).toContain('/opt/desk/scanner/bin/scan.js');
    expect(gateStep?.run).toContain('agent-guard|auth-parity|intent-drift|hndl-pqc');
    expect(gateStep?.run).toContain('attack-delta');
    expect(gateStep?.run).toContain('engine-status.jsonl');
    expect(gateStep?.run).toContain('--fail-on-partial-engine');
    expect(gateStep?.run).toContain('--diff-base');
    expect(gateStep?.run).toContain('--include-fix-hints');
    expect(gateStep?.run).toContain('--pr-comment-out');

    const commentStepIndex = parsed.runs.steps.findIndex((step) =>
      step.run?.includes('panoptes-pr-comment.mjs')
    );
    const enforceStepIndex = parsed.runs.steps.findIndex((step) =>
      step.run?.includes('Panoptes security gate failed')
    );
    expect(commentStepIndex).toBeGreaterThan(0);
    expect(enforceStepIndex).toBeGreaterThan(commentStepIndex);
    const commentStep = parsed.runs.steps[commentStepIndex] as
      { if?: string; env?: Record<string, string>; run?: string } | undefined;
    expect(commentStep?.if).toContain("inputs.post-pr-comment == 'true'");
    expect(commentStep?.if).toContain("github.event_name == 'pull_request'");
    expect(commentStep?.if).toContain(
      'github.event.pull_request.head.repo.full_name == github.repository'
    );
    expect(commentStep?.env?.GITHUB_TOKEN).toBe('${{ github.token }}');

    for (const step of parsed.runs.steps) {
      if (step.run) {
        expect(step.run).not.toContain('${{');
        expect(step.run).not.toContain('${{ inputs.');
        expect(step.run).not.toContain('${{ github.event.');
      }
    }
  });

  it('normalizes all 8 supported scanner engines into a valid SARIF 2.1.0 document accepted by Panoptes intake', () => {
    const opengrep = normalizeEngineFindings(
      'opengrep',
      {
        version: '2.2.0',
        results: [
          {
            check_id: 'panoptes-sql-concat',
            path: '/work/apps/api/src/query.ts',
            start: { line: 42, col: 7 },
            end: { line: 42, col: 51 },
            extra: {
              severity: 'ERROR',
              message: 'Unsanitized SQL concatenation detected.',
              metadata: { remediation: 'Use parameterized SQL queries.' },
            },
          },
          {
            check_id: 'panoptes-ignored-rule',
            path: '/work/apps/api/src/ignored.ts',
            start: { line: 10, col: 1 },
            extra: { severity: 'WARNING', is_ignored: true },
          },
        ],
      },
      { rootDir: '/work' }
    );

    const gitleaks = normalizeEngineFindings(
      'gitleaks',
      [
        {
          RuleID: 'github-pat',
          Description: 'GitHub Personal Access Token',
          StartLine: 18,
          EndLine: 18,
          File: '/work/config/ci.env',
          Match: `GITHUB_TOKEN=${SYNTHETIC_GH_TOKEN}`,
          Secret: SYNTHETIC_GH_TOKEN,
        },
      ],
      { rootDir: '/work' }
    );

    const kingfisher = normalizeEngineFindings(
      'kingfisher',
      {
        findings: [
          {
            rule: { id: 'stripe-live-key', name: 'Stripe Live Secret Key' },
            finding: {
              path: '/work/apps/billing/client.ts',
              line: 9,
              secret: SYNTHETIC_STRIPE_KEY,
              snippet: `const key = "${SYNTHETIC_STRIPE_KEY}";`,
            },
          },
        ],
      },
      { rootDir: '/work' }
    );

    const trivy = normalizeEngineFindings(
      'trivy',
      {
        Results: [
          {
            Target: '/work/package-lock.json',
            Vulnerabilities: [
              {
                VulnerabilityID: 'CVE-2026-0001',
                PkgName: 'northwind-parser',
                InstalledVersion: '1.2.3',
                FixedVersion: '1.2.4',
                Severity: 'HIGH',
                Title: 'Prototype pollution in northwind-parser',
              },
            ],
            Misconfigurations: [
              {
                ID: 'DS002',
                AVDID: 'AVD-DS-0002',
                Title: 'Container runs as root',
                Severity: 'MEDIUM',
                Status: 'FAIL',
                CauseMetadata: { StartLine: 12, EndLine: 12 },
              },
              {
                ID: 'DS003',
                Title: 'Passing check ignored',
                Severity: 'LOW',
                Status: 'PASS',
              },
            ],
          },
        ],
      },
      { rootDir: '/work' }
    );

    const osv = normalizeEngineFindings(
      'osv-scanner',
      {
        results: [
          {
            source: { path: '/work/pnpm-lock.yaml' },
            packages: [
              {
                package: { name: 'acme-jwt', version: '0.9.0', ecosystem: 'npm' },
                groups: [{ ids: ['GHSA-demo-1234-5678'], max_severity: '7.5' }],
                vulnerabilities: [
                  {
                    id: 'GHSA-demo-1234-5678',
                    summary: 'Signature confusion in acme-jwt',
                  },
                ],
              },
            ],
          },
        ],
      },
      { rootDir: '/work' }
    );

    const zizmor = normalizeEngineFindings(
      'zizmor',
      [
        {
          ident: 'unpinned-uses',
          desc: 'Action reference is not pinned to a full-length commit SHA',
          url: 'https://docs.zizmor.sh/audits/#unpinned-uses',
          determinations: { severity: 'High', confidence: 'High' },
          locations: [
            {
              symbolic: {
                key: { Local: { given_path: '/work/.github/workflows/deploy.yml' } },
                annotation: 'uses mutable tag',
                location: { start_point: { row: 24 }, end_point: { row: 24 } },
              },
            },
          ],
        },
      ],
      { rootDir: '/work' }
    );

    const actionlint = normalizeEngineFindings(
      'actionlint',
      [
        {
          message: 'expression may allow script injection',
          filepath: '/work/.github/workflows/deploy.yml',
          line: 30,
          column: 11,
          kind: 'expression',
        },
      ],
      { rootDir: '/work' }
    );

    const pqc = normalizeEngineFindings(
      'pqc',
      {
        assets: [
          {
            ruleId: 'pqc:rsa_1024_weak',
            sourcePath: '/work/infra/tls/nginx.conf',
            lineNumber: 14,
            severity: 'high',
            algorithm: 'RSA-1024',
            cnsa2Target: 'FIPS 204 ML-DSA-87',
            description: 'Quantum-vulnerable RSA-1024 key exchange configured.',
          },
        ],
      },
      { rootDir: '/work' }
    );

    const combined = [
      ...opengrep,
      ...gitleaks,
      ...kingfisher,
      ...trivy,
      ...osv,
      ...zizmor,
      ...actionlint,
      ...pqc,
    ];
    expect(combined).toHaveLength(9);

    const sarif = buildSarifDocument(combined, {
      enginesRequested: [
        'opengrep',
        'gitleaks',
        'kingfisher',
        'trivy',
        'osv-scanner',
        'zizmor',
        'actionlint',
        'pqc',
      ],
      enginesExecuted: [
        'opengrep',
        'gitleaks',
        'kingfisher',
        'trivy',
        'osv-scanner',
        'zizmor',
        'actionlint',
        'pqc',
      ],
      enginesNotRun: [],
    });

    expect(sarif.$schema).toBe(SARIF_SCHEMA_URI);
    expect(sarif.version).toBe(SARIF_VERSION);
    expect(sarif.runs).toHaveLength(1);
    const run = sarif.runs[0]!;
    expect(run.results).toHaveLength(9);
    expect(run.tool.driver.rules.length).toBe(9);
    expect(run.invocations[0]?.executionSuccessful).toBe(true);

    // Every result must have valid ruleIndex, relative URI, positive line, and fingerprint.
    for (const res of run.results) {
      expect(run.tool.driver.rules[res.ruleIndex]?.id).toBe(res.ruleId);
      const uri = res.locations[0]?.physicalLocation.artifactLocation.uri ?? '';
      expect(uri.startsWith('/')).toBe(false);
      expect(uri.includes('..')).toBe(false);
      expect(res.locations[0]?.physicalLocation.region.startLine).toBeGreaterThanOrEqual(1);
      expect(res.partialFingerprints.primaryLocationLineHash).toMatch(/^[0-9a-f]{64}$/);
    }

    // Zizmor 0-based row 24 must become 1-based line 25.
    const zizmorResult = run.results.find((r) => r.ruleId === 'zizmor:unpinned-uses');
    expect(zizmorResult?.locations[0]?.physicalLocation.region.startLine).toBe(25);

    // End-to-end verification against Panoptes's real SARIF intake parser.
    const sarifJson = JSON.stringify(sarif);
    const inspected = inspectDocument(
      reportInput.parse({
        repository: 'demo/api-service',
        workspace: '.',
        branch: 'main',
        commit_sha: 'a'.repeat(40),
        report: sarifJson,
      })
    );
    expect(inspected.summary.format).toBe('sarif');
    expect(inspected.summary.count).toBe(9);
    expect(inspected.summary.skipped).toBe(0);
    expect(inspected.summary.duplicates).toBe(0);
  });

  it('strictly redacts secrets from Gitleaks, Kingfisher, and freeform engine messages before emitting SARIF', () => {
    const secretSummary = redactSecretValue(SYNTHETIC_GH_TOKEN);
    expect(secretSummary.prefix).toBe('ghp_');
    expect(secretSummary.prefix.length).toBeLessThanOrEqual(4);
    expect(secretSummary.label).not.toContain(SYNTHETIC_GH_TOKEN);

    const scrubbed = redactSecretsInText(
      `Leaked ${SYNTHETIC_GH_TOKEN}, ${SYNTHETIC_AWS_KEY}, https://alice:SuperSecretPass99@example.com/repo and Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature1234567890`
    );
    expect(scrubbed).not.toContain(SYNTHETIC_GH_TOKEN);
    expect(scrubbed).not.toContain(SYNTHETIC_AWS_KEY);
    expect(scrubbed).not.toContain('SuperSecretPass99');
    expect(scrubbed).not.toContain('signature1234567890');
    expect(scrubbed).toContain('[REDACTED]');

    const findings = [
      ...normalizeEngineFindings('gitleaks', [
        {
          RuleID: 'aws-access-token',
          Description: `Hardcoded key ${SYNTHETIC_AWS_KEY}`,
          StartLine: 7,
          EndLine: 7,
          File: '/work/src/aws.ts',
          Match: `AWS_ACCESS_KEY_ID=${SYNTHETIC_AWS_KEY}`,
          Secret: SYNTHETIC_AWS_KEY,
        },
      ]),
      ...normalizeEngineFindings('kingfisher', [
        {
          rule: { id: 'github-pat', name: 'GitHub Token' },
          finding: {
            path: '/work/src/gh.ts',
            line: 12,
            secret: SYNTHETIC_GH_TOKEN,
            snippet: `const token = "${SYNTHETIC_GH_TOKEN}";`,
          },
        },
      ]),
      ...normalizeEngineFindings('actionlint', [
        {
          message: `inline credential leaked: ${SYNTHETIC_STRIPE_KEY}`,
          filepath: '.github/workflows/ci.yml',
          line: 19,
          kind: 'credentials',
        },
      ]),
    ];

    const sarifText = JSON.stringify(buildSarifDocument(findings));
    expect(sarifText).not.toContain(SYNTHETIC_GH_TOKEN);
    expect(sarifText).not.toContain(SYNTHETIC_AWS_KEY);
    expect(sarifText).not.toContain(SYNTHETIC_STRIPE_KEY);
  });

  it('enforces severity threshold gating accurately across critical, high, medium, low, and none', () => {
    const sample = [
      {
        engine: 'gitleaks',
        ruleId: 'gitleaks:github-pat',
        severity: 'critical' as const,
        path: 'a.ts',
        startLine: 1,
        endLine: 1,
        title: 'Critical',
        message: 'Critical secret',
      },
      {
        engine: 'opengrep',
        ruleId: 'panoptes-xss',
        severity: 'high' as const,
        path: 'b.ts',
        startLine: 2,
        endLine: 2,
        title: 'High',
        message: 'High finding',
      },
      {
        engine: 'actionlint',
        ruleId: 'actionlint:expression',
        severity: 'medium' as const,
        path: 'c.yml',
        startLine: 3,
        endLine: 3,
        title: 'Medium',
        message: 'Medium finding',
      },
      {
        engine: 'actionlint',
        ruleId: 'actionlint:style',
        severity: 'low' as const,
        path: 'd.yml',
        startLine: 4,
        endLine: 4,
        title: 'Low',
        message: 'Low finding',
      },
      {
        engine: 'pqc',
        ruleId: 'pqc:hybrid_kex_present',
        severity: 'info' as const,
        path: 'e.conf',
        startLine: 5,
        endLine: 5,
        title: 'Info',
        message: 'Info baseline',
      },
    ];

    expect(evaluateGate(sample, 'critical')).toMatchObject({
      passed: false,
      exitCode: 1,
      blockingCount: 1,
    });
    expect(evaluateGate(sample, 'high')).toMatchObject({
      passed: false,
      exitCode: 1,
      blockingCount: 2,
    });
    expect(evaluateGate(sample, 'medium')).toMatchObject({
      passed: false,
      exitCode: 1,
      blockingCount: 3,
    });
    expect(evaluateGate(sample, 'low')).toMatchObject({
      passed: false,
      exitCode: 1,
      blockingCount: 4,
    });
    expect(evaluateGate(sample, 'none')).toMatchObject({
      passed: true,
      exitCode: 0,
      blockingCount: 0,
    });

    const mediumAndBelow = sample.filter((f) => f.severity !== 'critical' && f.severity !== 'high');
    expect(evaluateGate(mediumAndBelow, 'high')).toMatchObject({
      passed: true,
      exitCode: 0,
      blockingCount: 0,
    });
    expect(evaluateGate(mediumAndBelow, 'medium')).toMatchObject({
      passed: false,
      exitCode: 1,
      blockingCount: 1,
    });

    const table = formatSummaryTable(evaluateGate(sample, 'high'), [
      { engine: 'opengrep', status: 'executed', findings: 1 },
      { engine: 'trivy', status: 'not_run', findings: 0 },
    ]);
    expect(table).toContain('FAIL (fail-on: high)');
    expect(table).toContain('not_run');
  });

  it('deduplicates overlapping findings across engines and preserves highest severity', () => {
    const gitleaksDup = normalizeEngineFindings('gitleaks', [
      {
        RuleID: 'generic-api-key',
        StartLine: 11,
        EndLine: 11,
        File: '/work/src/config.ts',
        Secret: SYNTHETIC_GH_TOKEN,
      },
    ]);
    const kingfisherDup = normalizeEngineFindings('kingfisher', [
      {
        rule: { id: 'github-pat' },
        finding: {
          path: '/work/src/config.ts',
          line: 11,
          secret: SYNTHETIC_GH_TOKEN,
        },
      },
    ]);
    const opengrepRepeat = [
      ...normalizeEngineFindings('opengrep', {
        results: [
          {
            check_id: 'panoptes-ssrf',
            path: 'src/net.ts',
            start: { line: 22, col: 3 },
            extra: { severity: 'WARNING', message: 'SSRF warning' },
          },
          {
            check_id: 'panoptes-ssrf',
            path: 'src/net.ts',
            start: { line: 22, col: 3 },
            extra: { severity: 'ERROR', message: 'SSRF error' },
          },
        ],
      }),
    ];

    const { findings, duplicatesRemoved } = deduplicateFindings([
      ...gitleaksDup,
      ...kingfisherDup,
      ...opengrepRepeat,
    ]);
    expect(duplicatesRemoved).toBe(2);
    expect(findings).toHaveLength(2);
    const ssrf = findings.find((f) => f.ruleId === 'panoptes-ssrf');
    expect(ssrf?.severity).toBe('high');
  });

  it('passes cleanly on empty engine runs and emits valid SARIF 2.1.0 with honest executed/not_run accounting', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-gate-'));
    try {
      const rawDir = join(dir, 'raw');
      const sarifOut = join(dir, 'out', 'panoptes-results.sarif');
      const summaryOut = join(dir, 'out', 'summary.json');
      writeFileSync(join(dir, 'opengrep.json'), JSON.stringify({ version: '2.2.0', results: [] }));
      writeFileSync(join(dir, 'gitleaks.json'), JSON.stringify([]));
      const options = parseCliArgs([
        '--input',
        `opengrep=${join(dir, 'opengrep.json')}`,
        '--input',
        `gitleaks=${join(dir, 'gitleaks.json')}`,
        '--input-dir',
        rawDir,
        '--engines',
        'opengrep,gitleaks,trivy',
        '--fail-on',
        'high',
        '--output',
        sarifOut,
        '--summary-json',
        summaryOut,
      ]);

      const result = await runSarifGate(options, {});
      expect(result.gate.passed).toBe(true);
      expect(result.gate.exitCode).toBe(0);
      expect(result.gate.totalCount).toBe(0);
      expect(result.sarif.runs[0]?.results).toEqual([]);
      expect(result.sarif.runs[0]?.invocations[0]?.properties.enginesExecuted).toEqual([
        'opengrep',
        'gitleaks',
      ]);
      expect(result.sarif.runs[0]?.invocations[0]?.properties.enginesNotRun).toEqual(['trivy']);

      const writtenSarif = JSON.parse(readFileSync(sarifOut, 'utf8')) as {
        version: string;
        runs: Array<{ results: unknown[] }>;
      };
      expect(writtenSarif.version).toBe('2.1.0');
      expect(writtenSarif.runs[0]?.results).toEqual([]);

      const writtenSummary = JSON.parse(readFileSync(summaryOut, 'utf8')) as {
        gateResult: string;
        totalCount: number;
        attackDelta: { status: string; verdict: string };
      };
      expect(writtenSummary.gateResult).toBe('pass');
      expect(writtenSummary.totalCount).toBe(0);
      expect(writtenSummary.attackDelta.status).toBe('not_run');
      expect(writtenSummary.attackDelta.verdict).toBe('not_run');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('gates pull requests on new attack paths and toxic combinations and renders Markdown step summary', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-delta-'));
    try {
      const deltaFile = join(dir, 'delta.json');
      const sarifOut = join(dir, 'out.sarif');
      const stepSummary = join(dir, 'step.md');
      const prComment = join(dir, 'comment.md');

      writeFileSync(
        deltaFile,
        JSON.stringify({
          schemaVersion: '1.0.0',
          verdict: 'block',
          blastRadiusDelta: {
            baselineReachableCrownJewels: 0,
            candidateReachableCrownJewels: 1,
            newlyReachableCrownJewels: ['datastore:prod-ledger-db'],
            newlyProtectedCrownJewels: [],
            newlyReachableCrownJewelCount: 1,
            netCrownJewelDelta: 1,
            baselineMaxPathRisk: 0,
            candidateMaxPathRisk: 92,
            baselineTotalRiskScore: 0,
            candidateTotalRiskScore: 92,
            netRiskDelta: 92,
            newPathCount: 1,
            shortenedPathCount: 0,
            elevatedPathCount: 0,
            removedPathCount: 0,
            hardenedPathCount: 0,
            newToxicCombinationCount: 1,
            resolvedToxicCombinationCount: 0,
          },
          newPaths: [
            {
              pathId: 'a'.repeat(64),
              entrypointId: 'entrypoint:internet',
              crownJewelId: 'datastore:prod-ledger-db',
              hopCount: 3,
              totalBarrier: 0,
              pathRiskScore: 92,
              severity: 'critical',
              asciiChain:
                'Internet -> [Ingress /api/export (no auth)] -> [svc-billing] -> [Crown Jewel: prod-ledger-db]',
              primarySource: { path: '/work/infra/ingress.yaml', line: 14 },
            },
          ],
          shortenedPaths: [],
          elevatedPaths: [],
          removedPaths: [],
          hardenedPaths: [],
          newToxicCombinations: [
            {
              findingId: 'b'.repeat(64),
              ruleId: 'public-unauth-to-crown-jewel',
              severity: 'critical',
              title: 'Internet-exposed unauthenticated path to crown jewel',
              remediation: `Enforce auth (never leak ${SYNTHETIC_GH_TOKEN})`,
              asciiChain:
                'Internet -> [Ingress /api/export (no auth)] -> [Crown Jewel: prod-ledger-db]',
              source: { path: '/work/infra/ingress.yaml', line: 14 },
            },
          ],
          resolvedToxicCombinations: [],
        }),
        'utf8'
      );

      // Fail when --fail-on-new-attack-paths is set (even with --fail-on none)
      const failOpts = parseCliArgs([
        '--attack-delta',
        deltaFile,
        '--root',
        '/work',
        '--fail-on',
        'none',
        '--fail-on-new-attack-paths',
        '--fail-on-toxic-combinations',
        '--output',
        sarifOut,
        '--pr-comment-out',
        prComment,
        '--github-step-summary',
      ]);
      const failResult = await runSarifGate(failOpts, { GITHUB_STEP_SUMMARY: stepSummary });
      expect(failResult.gate.passed).toBe(false);
      expect(failResult.gate.exitCode).toBe(1);
      expect(failResult.summary.attackDelta.verdict).toBe('block');
      expect(failResult.summary.attackDelta.newPathCount).toBe(1);
      expect(failResult.summary.attackDelta.newToxicCombinationCount).toBe(1);
      expect(failResult.summary.attackDelta.blockingReasons).toHaveLength(2);

      // Verify SARIF redaction and intake compatibility
      const sarifText = readFileSync(sarifOut, 'utf8');
      expect(sarifText).not.toContain(SYNTHETIC_GH_TOKEN);
      const inspected = inspectDocument(
        reportInput.parse({
          repository: 'demo/api-service',
          workspace: '.',
          branch: 'feat/export',
          commit_sha: 'c'.repeat(40),
          report: sarifText,
        })
      );
      expect(inspected.summary.format).toBe('sarif');
      expect(inspected.summary.count).toBe(2);

      // Verify Markdown summary rendered cleanly to both step summary and PR comment
      const stepText = readFileSync(stepSummary, 'utf8');
      const commentText = readFileSync(prComment, 'utf8');
      expect(stepText).toContain('### Pre-Merge Attack-Path Delta');
      expect(stepText).toContain('public-unauth-to-crown-jewel');
      expect(stepText).toContain('Ingress /api/export');
      expect(commentText).toContain('Newly reachable crown jewels | 1');

      // Missing attack-delta file must fail explicitly instead of silently passing
      await expect(
        runSarifGate(
          parseCliArgs([
            '--attack-delta',
            join(dir, 'does-not-exist.json'),
            '--fail-on-new-attack-paths',
            '--output',
            sarifOut,
          ]),
          {}
        )
      ).rejects.toThrow(/Attack-path delta report not found/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('fails closed (exit 2) when attack-delta gate flags are set without --attack-delta', async () => {
    const gateEval = evaluateAttackDeltaGate(null, {
      failOnNewAttackPaths: true,
      failOnToxicCombinations: false,
    });
    expect(gateEval.passed).toBe(false);
    expect(gateEval.blockingCount).toBeGreaterThan(0);

    await expect(
      runSarifGate(parseCliArgs(['--fail-on-new-attack-paths', '--output', 'out.sarif']), {})
    ).rejects.toThrow(/without --attack-delta/i);

    await expect(
      runSarifGate(parseCliArgs(['--fail-on-toxic-combinations', '--output', 'out.sarif']), {})
    ).rejects.toThrow(/without --attack-delta/i);

    const cliPath = resolve(import.meta.dirname, 'panoptes-sarif-gate.mjs');
    const cliRes = spawnSync(process.execPath, [cliPath, '--fail-on-new-attack-paths'], {
      encoding: 'utf8',
      timeout: 15_000,
    });
    expect(cliRes.status).toBe(2);
    expect(cliRes.stderr).toContain('without --attack-delta');
  });

  it('forwards codeFlows, defaults missing candidateBarrier to 1, enforces shortened-path monotonicity, and aligns --fail-on with attack-delta findings', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-monotonic-'));
    try {
      const deltaFile = join(dir, 'delta.json');
      const sarifOut = join(dir, 'out.sarif');

      const doc = {
        schemaVersion: '1.0.0',
        verdict: 'block',
        blastRadiusDelta: {
          newPathCount: 0,
          shortenedPathCount: 2,
          elevatedPathCount: 0,
          removedPathCount: 0,
          hardenedPathCount: 0,
          newToxicCombinationCount: 0,
          resolvedToxicCombinationCount: 0,
          newlyReachableCrownJewelCount: 0,
          netRiskDelta: 25,
        },
        newPaths: [],
        shortenedPaths: [
          {
            pathId: 'short-weakened',
            entrypointId: 'entrypoint:internet',
            crownJewelId: 'datastore:prod-db',
            baselineBarrier: 2,
            candidateBarrier: 1,
            reason: 'Weakened auth barrier from 2 to 1',
            candidatePath: {
              severity: 'critical',
              totalBarrier: 1,
              asciiChain: 'Internet -> [API] -> [DB]',
              primarySource: { path: '/work/src/api.ts', line: 20 },
              steps: [
                {
                  from: 'entrypoint:internet',
                  to: 'service:api',
                  edgeKind: 'exposes',
                  barrier: 'missing_mfa',
                  source: { path: '/work/src/api.ts', line: 20 },
                },
                {
                  from: 'service:api',
                  to: 'datastore:prod-db',
                  edgeKind: 'reads_data',
                  barrier: 'unauthenticated',
                  source: { path: '/work/src/db.ts', line: 45 },
                },
              ],
            },
          },
          {
            pathId: 'short-missing-barrier',
            entrypointId: 'entrypoint:internet',
            crownJewelId: 'datastore:logs-db',
            // candidateBarrier intentionally omitted and candidatePath.totalBarrier omitted -> defaults to 1 (not 0)
            reason: 'Hop count reduced with unchanged barrier',
            candidatePath: {
              severity: 'high',
              asciiChain: 'Internet -> [Logs]',
              primarySource: { path: '/work/src/logs.ts', line: 10 },
            },
          },
        ],
        elevatedPaths: [],
        removedPaths: [],
        hardenedPaths: [],
        newToxicCombinations: [],
        resolvedToxicCombinations: [],
      };

      const parsedDelta = parseAttackDeltaReport(doc, '/work');
      // Only the weakened critical path (baseline 2 -> candidate 1) should be counted as a blocking shortened path;
      // the second item with missing candidateBarrier defaults to 1 (not 0) and has no baselineBarrier reduction.
      expect(parsedDelta.summary.blockingShortenedPathCount).toBe(1);
      expect(parsedDelta.findings[0]?.codeFlows?.[0]?.threadFlows[0]?.locations).toHaveLength(2);

      writeFileSync(deltaFile, JSON.stringify(doc), 'utf8');

      // 1. --fail-on high WITHOUT --fail-on-new-attack-paths must STILL fail on critical/high attack-delta findings!
      const severityOnlyResult = await runSarifGate(
        parseCliArgs([
          '--attack-delta',
          deltaFile,
          '--root',
          '/work',
          '--fail-on',
          'high',
          '--output',
          sarifOut,
        ]),
        {}
      );
      expect(severityOnlyResult.gate.passed).toBe(false);
      expect(severityOnlyResult.gate.blockingCount).toBe(2);
      expect(
        severityOnlyResult.sarif.runs[0]?.results[0]?.codeFlows?.[0]?.threadFlows[0]?.locations
      ).toHaveLength(2);

      // 2. --fail-on none WITH --fail-on-new-attack-paths must block on the weakened barrier 2->1 shortened path!
      const monotonicResult = await runSarifGate(
        parseCliArgs([
          '--attack-delta',
          deltaFile,
          '--root',
          '/work',
          '--fail-on',
          'none',
          '--fail-on-new-attack-paths',
          '--output',
          sarifOut,
        ]),
        {}
      );
      expect(monotonicResult.gate.passed).toBe(false);
      expect(monotonicResult.gate.blockingCount).toBe(1);

      // 3. Normalizing SARIF outputs from novel scanners works cleanly.
      const agFindings = normalizeEngineFindings(
        'agent-guard',
        {
          version: '2.1.0',
          runs: [
            {
              tool: {
                driver: {
                  name: 'Panoptes Agent Guard',
                  rules: [
                    {
                      id: 'panoptes:agent-guard-unpinned-mcp',
                      shortDescription: { text: 'Unpinned MCP server' },
                      help: { text: 'Pin MCP package version.' },
                    },
                  ],
                },
              },
              results: [
                {
                  ruleId: 'panoptes:agent-guard-unpinned-mcp',
                  level: 'error',
                  message: { text: 'Unpinned MCP command' },
                  locations: [
                    {
                      physicalLocation: {
                        artifactLocation: { uri: '/work/.mcp.json' },
                        region: { startLine: 4 },
                      },
                    },
                  ],
                  properties: { severity: 'high' },
                },
              ],
            },
          ],
        },
        { rootDir: '/work' }
      );
      expect(agFindings).toHaveLength(1);
      expect(agFindings[0]?.engine).toBe('agent-guard');
      expect(agFindings[0]?.path).toBe('.mcp.json');
      expect(agFindings[0]?.severity).toBe('high');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('writes --summary-markdown and $GITHUB_STEP_SUMMARY with top findings and strict Markdown/HTML injection sanitization', async () => {
    expect(
      sanitizeMarkdownText('<script>alert(1)</script> [evil](https://evil.example) | col')
    ).not.toContain('<script>');
    expect(sanitizeMarkdownCodeSpan('src/`bad`/<img src=x>|col\n## Fake')).not.toContain('<img');
    expect(sanitizeMarkdownCodeSpan('src/`bad`/<img src=x>|col\n## Fake')).not.toContain('`');
    expect(sanitizeMarkdownCodeSpan('src/`bad`/<img src=x>|col\n## Fake')).not.toContain('\n');

    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-md-'));
    try {
      const opengrepFile = join(dir, 'opengrep.json');
      const sarifOut = join(dir, 'out.sarif');
      const summaryMdOut = join(dir, 'summary.md');
      const stepSummaryOut = join(dir, 'step-summary.md');

      writeFileSync(
        opengrepFile,
        JSON.stringify({
          version: '2.2.0',
          results: [
            {
              check_id: 'panoptes-sqli',
              path: '/work/apps/api/src/query.ts',
              start: { line: 42, col: 5 },
              end: { line: 42, col: 40 },
              extra: {
                severity: 'ERROR',
                message: `<img src=x onerror=alert(1)> [Click here](https://evil.example) | table breakout | secret=${SYNTHETIC_GH_TOKEN}\n## Injected Heading`,
              },
            },
          ],
        }),
        'utf8'
      );

      const result = await runSarifGate(
        parseCliArgs([
          '--input',
          `opengrep=${opengrepFile}`,
          '--engines',
          'opengrep',
          '--root',
          '/work',
          '--fail-on',
          'none',
          '--output',
          sarifOut,
          '--summary-markdown',
          summaryMdOut,
          '--github-step-summary',
        ]),
        { GITHUB_STEP_SUMMARY: stepSummaryOut }
      );

      expect(result.gate.passed).toBe(true);
      expect(result.summary.summaryMarkdownOutput).toBe(summaryMdOut);

      const md = readFileSync(summaryMdOut, 'utf8');
      const stepMd = readFileSync(stepSummaryOut, 'utf8');
      expect(md).toBe(stepMd);
      expect(md).toContain('## Panoptes Security Gate');
      expect(md).toContain('### Engine Coverage');
      expect(md).toContain('### Top Findings');
      expect(md).toContain('`apps/api/src/query.ts:42`');
      expect(md).not.toContain('<img ');
      expect(md).not.toContain('[Click here](https://evil.example)');
      expect(md).not.toContain('\n## Injected Heading');
      expect(md).not.toContain(SYNTHETIC_GH_TOKEN);
      expect(md).toContain('&lt;img');

      // Direct call to formatMarkdownSummary with adversarial finding fields must also neutralize injections
      const directMd = formatMarkdownSummary(
        {
          passed: false,
          exitCode: 1,
          failOn: 'high',
          totalCount: 1,
          blockingCount: 1,
          counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
          blockingFindings: [],
        },
        [
          {
            engine: 'trivy',
            status: 'failed',
            findings: 0,
            exitCode: 2,
            error: '<script>alert(1)</script> ![exfil](https://evil.example/a.png) | pipe',
          },
        ],
        'panoptes`<script>`.sarif',
        null,
        [
          {
            engine: 'opengrep',
            ruleId: 'rule`<script>`|x',
            severity: 'critical',
            path: 'src/<details>|evil.ts',
            startLine: 9,
            endLine: 9,
            title: 'Adversarial title',
            message: '<a href="javascript:alert(1)">click</a>\n# Spoofed',
          },
        ]
      );
      expect(directMd).not.toContain('<script>');
      expect(directMd).not.toContain('<details>');
      expect(directMd).not.toContain('<a href=');
      expect(directMd).not.toContain('![exfil](');
      expect(directMd).not.toContain('\n# Spoofed');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('surfaces partial-engine failures (JSONL status file, --failed-engine, corrupt JSON, not_run) and blocks when --fail-on-partial-engine is enabled', async () => {
    const parsedRecords = parseEngineStatusRecords(
      [
        '{"engine":"trivy","status":"failed","exitCode":2,"error":"trivy exited with code 2"}',
        '{"engine":"osv-scanner","status":"failed","exit_code":137,"message":"killed by OOM"}',
      ].join('\n')
    );
    expect(parsedRecords).toEqual([
      { engine: 'trivy', status: 'failed', exitCode: 2, error: 'trivy exited with code 2' },
      { engine: 'osv-scanner', status: 'failed', exitCode: 137, error: 'killed by OOM' },
    ]);

    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-partial-'));
    try {
      const rawDir = join(dir, 'raw');
      const sarifOut = join(dir, 'out.sarif');
      const summaryJson = join(dir, 'summary.json');
      const summaryMd = join(dir, 'summary.md');
      writeFileSync(join(dir, 'opengrep.json'), JSON.stringify({ version: '2.2.0', results: [] }));
      writeFileSync(join(dir, 'gitleaks.json'), '{not valid json');
      writeFileSync(
        join(dir, 'engine-status.jsonl'),
        '{"engine":"trivy","status":"failed","exitCode":2,"error":"trivy crashed with exit code 2"}\n',
        'utf8'
      );

      // 1. Backward-compatible default (without --fail-on-partial-engine): passes gate,
      //    but honestly records failed/not_run engines in SARIF, JSON summary, and Markdown warning!
      const warnResult = await runSarifGate(
        parseCliArgs([
          '--input',
          `opengrep=${join(dir, 'opengrep.json')}`,
          '--input',
          `gitleaks=${join(dir, 'gitleaks.json')}`,
          '--input-dir',
          rawDir,
          '--engine-status-file',
          join(dir, 'engine-status.jsonl'),
          '--engines',
          'opengrep,gitleaks,trivy,zizmor',
          '--fail-on',
          'high',
          '--output',
          sarifOut,
          '--summary-json',
          summaryJson,
          '--summary-markdown',
          summaryMd,
        ]),
        {}
      );
      expect(warnResult.gate.passed).toBe(true);
      expect(warnResult.summary.partialEngine).toBe(true);
      expect(warnResult.summary.partialEngineCount).toBe(3);
      expect(warnResult.summary.partialEngineBlocked).toBe(false);
      expect(warnResult.summary.failedEngines).toEqual(['gitleaks', 'trivy']);
      expect(warnResult.summary.notRunEngines).toEqual(['zizmor']);
      expect(warnResult.sarif.runs[0]?.invocations[0]?.executionSuccessful).toBe(false);
      expect(warnResult.sarif.runs[0]?.invocations[0]?.properties.enginesFailed).toEqual([
        'gitleaks',
        'trivy',
      ]);
      expect(warnResult.sarif.runs[0]?.invocations[0]?.properties.enginesNotRun).toEqual([
        'zizmor',
      ]);

      const mdText = readFileSync(summaryMd, 'utf8');
      expect(mdText).toContain('> [!WARNING]');
      expect(mdText).toContain('Partial engine coverage');
      expect(mdText).toContain('`trivy`');
      expect(mdText).toContain('`gitleaks`');
      expect(mdText).toContain('`zizmor`');
      expect(warnResult.table).toContain('WARNING partial engine coverage');

      // 2. With --fail-on-partial-engine: NEVER greenwashes crashed/missing engines (exit 1)!
      const blockResult = await runSarifGate(
        parseCliArgs([
          '--input',
          `opengrep=${join(dir, 'opengrep.json')}`,
          '--failed-engine',
          'trivy=database unavailable',
          '--engines',
          'opengrep,trivy',
          '--fail-on',
          'none',
          '--fail-on-partial-engine',
          '--output',
          sarifOut,
        ]),
        {}
      );
      expect(blockResult.gate.passed).toBe(false);
      expect(blockResult.gate.exitCode).toBe(1);
      expect(blockResult.summary.gateResult).toBe('fail');
      expect(blockResult.summary.partialEngineBlocked).toBe(true);
      expect(blockResult.summary.failedEngines).toEqual(['trivy']);
      expect(blockResult.markdownSummary).toContain(
        'Gate blocked because `fail-on-partial-engine` is enabled.'
      );
      expect(blockResult.table).toContain('BLOCKED partial engine coverage');

      // 3. CLI exit code is 1 when --fail-on-partial-engine triggers
      const cliPath = resolve(import.meta.dirname, 'panoptes-sarif-gate.mjs');
      const cliRes = spawnSync(
        process.execPath,
        [
          cliPath,
          '--input',
          `opengrep=${join(dir, 'opengrep.json')}`,
          '--engines',
          'opengrep,trivy',
          '--fail-on',
          'none',
          '--fail-on-partial-engine',
          '--output',
          sarifOut,
        ],
        { encoding: 'utf8', timeout: 15_000 }
      );
      expect(cliRes.status).toBe(1);
      expect(cliRes.stdout).toContain('BLOCKED partial engine coverage');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('filters gate findings by --diff-base + --git-root and emits sticky PR comment markdown with fix hints and collapsible overflow', async () => {
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-sarif-diff-base-'));
    const gitExec = (args: string[]) => {
      const res = spawnSync('git', args, {
        cwd: dir,
        encoding: 'utf8',
        shell: false,
        env: {
          ...process.env,
          GIT_AUTHOR_NAME: 'Panoptes Test',
          GIT_AUTHOR_EMAIL: 'test@northwind.example',
          GIT_COMMITTER_NAME: 'Panoptes Test',
          GIT_COMMITTER_EMAIL: 'test@northwind.example',
        },
      });
      if (res.status !== 0) throw new Error(`git ${args.join(' ')} failed: ${res.stderr}`);
    };
    try {
      gitExec(['init', '-b', 'main']);
      mkdirSync(join(dir, 'src'), { recursive: true });
      writeFileSync(join(dir, 'src', 'legacy.ts'), 'export const old = 1;\n', 'utf8');
      writeFileSync(join(dir, 'src', 'changed.ts'), 'export const v = 1;\n', 'utf8');
      writeFileSync(join(dir, 'package.json'), '{"name":"demo-app","version":"1.0.0"}\n', 'utf8');
      writeFileSync(join(dir, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\n", 'utf8');
      gitExec(['add', '.']);
      gitExec(['commit', '-m', 'chore: baseline']);

      // Modify src/changed.ts and pnpm-lock.yaml only; leave src/legacy.ts untouched
      writeFileSync(join(dir, 'src', 'changed.ts'), 'export const v = 2;\n', 'utf8');
      writeFileSync(join(dir, 'pnpm-lock.yaml'), "lockfileVersion: '9.0'\n# updated\n", 'utf8');

      const opengrepFile = join(dir, 'opengrep.json');
      const trivyFile = join(dir, 'trivy.json');
      const sarifOut = join(dir, 'out.sarif');
      const prCommentOut = join(dir, 'pr-comment.md');
      const summaryJsonOut = join(dir, 'summary.json');

      writeFileSync(
        opengrepFile,
        JSON.stringify({
          version: '2.2.0',
          results: [
            {
              check_id: 'panoptes-legacy-bug',
              path: '/work/src/legacy.ts',
              start: { line: 1, col: 1 },
              extra: { severity: 'ERROR', message: 'Legacy issue outside PR diff' },
            },
            {
              check_id: 'panoptes-changed-bug',
              path: '/work/src/changed.ts',
              start: { line: 1, col: 1 },
              extra: {
                severity: 'ERROR',
                message: 'Issue inside PR diff',
                metadata: { remediation: 'Validate untrusted input before execution.' },
              },
            },
          ],
        }),
        'utf8'
      );
      writeFileSync(
        trivyFile,
        JSON.stringify({
          Results: [
            {
              Target: '/work/package.json',
              Vulnerabilities: [
                {
                  VulnerabilityID: 'CVE-2026-0001',
                  PkgName: 'northwind-parser',
                  InstalledVersion: '1.2.3',
                  FixedVersion: '1.2.4',
                  Severity: 'HIGH',
                  Title: 'Prototype pollution in northwind-parser',
                },
              ],
            },
          ],
        }),
        'utf8'
      );

      // Flag injection on --diff-base must be rejected immediately
      expect(() => parseCliArgs(['--diff-base', '--upload-pack=evil'])).toThrow(
        /Invalid --diff-base/
      );

      const result = await runSarifGate(
        parseCliArgs([
          '--input',
          `opengrep=${opengrepFile}`,
          '--input',
          `trivy=${trivyFile}`,
          '--engines',
          'opengrep,trivy',
          '--root',
          '/work',
          '--git-root',
          dir,
          '--diff-base',
          'HEAD',
          '--fail-on',
          'high',
          '--include-fix-hints',
          '--output',
          sarifOut,
          '--summary-json',
          summaryJsonOut,
          '--pr-comment-out',
          prCommentOut,
        ]),
        {}
      );

      // Legacy finding filtered out; changed.ts + package.json (retained via pnpm-lock.yaml change) kept!
      expect(result.gate.passed).toBe(false);
      expect(result.summary.changedFilesScanned).toBe(2);
      expect(result.summary.changed_files_scanned).toBe(2);
      expect(result.summary.totalCount).toBe(2);
      expect(result.summary.filteredOutFindings).toBe(1);
      expect(result.summary.totalUnfilteredFindings).toBe(3);

      const commentMd = readFileSync(prCommentOut, 'utf8');
      expect(commentMd.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
      expect(commentMd).toContain('## Panoptes Security Gate: FAIL');
      expect(commentMd).toContain('2 changed file(s) scanned');
      expect(commentMd).toContain('lockfile changed');
      expect(commentMd).toContain('src/changed.ts:1');
      expect(commentMd).toContain('package.json:1');
      expect(commentMd).not.toContain('src/legacy.ts');
      expect(commentMd).toContain('Suggested Fix');

      // Direct formatPrCommentMarkdown with >15 findings renders collapsible <details>
      const manyFindings = Array.from({ length: 18 }, (_, i) => ({
        engine: 'opengrep',
        ruleId: `panoptes:rule-${i}`,
        severity: 'high' as const,
        path: `src/f-${i}.ts`,
        startLine: i + 1,
        endLine: i + 1,
        title: `Finding ${i}`,
        message: `Message ${i}`,
      }));
      const overflowComment = formatPrCommentMarkdown(
        evaluateGate(manyFindings, 'high'),
        [{ engine: 'opengrep', status: 'executed', findings: 18 }],
        'out.sarif',
        null,
        manyFindings,
        { includeFixHints: true }
      );
      expect(overflowComment.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
      expect(overflowComment).toContain('<details>');
      expect(overflowComment).toContain('<summary>Show remaining 3 finding(s)</summary>');
      expect(overflowComment).toContain('</details>');
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it('upserts a single sticky PR comment idempotently and fails open on 403 or missing token without leaking secrets', async () => {
    const comments: Array<{ id: number; body: string }> = [];
    let forceStatus: number | null = null;
    const server = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on('data', (c: Buffer) => chunks.push(c));
      req.on('end', () => {
        if (forceStatus !== null) {
          res.writeHead(forceStatus, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify({ message: 'Resource not accessible by integration' }));
          return;
        }
        const raw = Buffer.concat(chunks).toString('utf8');
        if (req.method === 'GET' && req.url?.includes('/issues/42/comments')) {
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(comments));
          return;
        }
        if (req.method === 'POST' && req.url?.endsWith('/issues/42/comments')) {
          const parsed = JSON.parse(raw) as { body: string };
          const item = { id: comments.length + 101, body: parsed.body };
          comments.push(item);
          res.writeHead(201, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(item));
          return;
        }
        if (req.method === 'PATCH' && req.url?.endsWith('/issues/comments/101')) {
          const parsed = JSON.parse(raw) as { body: string };
          const existing = comments.find((c) => c.id === 101);
          if (existing) existing.body = parsed.body;
          res.writeHead(200, { 'Content-Type': 'application/json' });
          res.end(JSON.stringify(existing));
          return;
        }
        res.writeHead(404);
        res.end();
      });
    });

    await new Promise<void>((resolveListen) => server.listen(0, '127.0.0.1', resolveListen));
    const addr = server.address();
    const port = typeof addr === 'object' && addr ? addr.port : 0;
    const apiUrl = `http://127.0.0.1:${port}`;
    const dir = mkdtempSync(join(tmpdir(), 'panoptes-pr-comment-test-'));

    try {
      const bodyFile = join(dir, 'pr-comment.md');
      writeFileSync(
        bodyFile,
        `${PR_GATE_STICKY_MARKER}\n\n## Panoptes Security Gate: PASS\n\nLeaked test: ${SYNTHETIC_GH_TOKEN}\n`,
        'utf8'
      );

      // 1. First invocation creates comment #101 and redacts any credential-like substring
      const first = await upsertStickyPrComment({
        token: 'synthetic-github-token-123456',
        repo: 'demo/northwind',
        prNumber: 42,
        apiUrl,
        body: readFileSync(bodyFile, 'utf8'),
      });
      expect(first).toEqual({ ok: true, action: 'created', commentId: 101 });
      expect(comments).toHaveLength(1);
      expect(comments[0]?.body.startsWith(PR_GATE_STICKY_MARKER)).toBe(true);
      expect(comments[0]?.body).not.toContain(SYNTHETIC_GH_TOKEN);
      expect(comments[0]?.body).toContain('[REDACTED]');

      // 2. Second invocation updates existing sticky comment #101 in place (zero duplicates!)
      writeFileSync(
        bodyFile,
        `${PR_GATE_STICKY_MARKER}\n\n## Panoptes Security Gate: FAIL\n`,
        'utf8'
      );
      const second = await upsertStickyPrComment({
        token: 'synthetic-github-token-123456',
        repo: 'demo/northwind',
        prNumber: 42,
        apiUrl,
        body: readFileSync(bodyFile, 'utf8'),
      });
      expect(second).toEqual({ ok: true, action: 'updated', commentId: 101 });
      expect(comments).toHaveLength(1);
      expect(comments[0]?.body).toContain('## Panoptes Security Gate: FAIL');

      // 3. HTTP 403 (missing pull-requests: write) fails OPEN (exit 0 + ::warning::)
      forceStatus = 403;
      const warnLines: string[] = [];
      const code403 = await runPrCommentCli(
        [
          '--body-file',
          bodyFile,
          '--repo',
          'demo/northwind',
          '--pr-number',
          '42',
          '--api-url',
          apiUrl,
        ],
        {
          stdout: { write: (chunk: string) => warnLines.push(chunk) },
          env: { GITHUB_TOKEN: 'synthetic-github-token-123456' },
        }
      );
      expect(code403).toBe(0);
      expect(warnLines.join('')).toContain('::warning::');
      expect(warnLines.join('')).toContain('403');
      expect(warnLines.join('')).not.toContain('synthetic-github-token-123456');

      // 4. Missing GITHUB_TOKEN also fails OPEN (exit 0 + ::warning::)
      const missingTokenLines: string[] = [];
      const codeNoToken = await runPrCommentCli(
        [
          '--body-file',
          bodyFile,
          '--repo',
          'demo/northwind',
          '--pr-number',
          '42',
          '--api-url',
          apiUrl,
        ],
        {
          stdout: { write: (chunk: string) => missingTokenLines.push(chunk) },
          env: {},
        }
      );
      expect(codeNoToken).toBe(0);
      expect(missingTokenLines.join('')).toContain('::warning::');
    } finally {
      server.close();
      rmSync(dir, { recursive: true, force: true });
    }
  });
});
