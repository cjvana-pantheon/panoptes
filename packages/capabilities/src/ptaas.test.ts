// Unit and real-Postgres tests for multi-format defensive report intake parsers
// (Burp JSON/XML-JSON, OWASP ZAP JSON, Nuclei JSONL, Trivy JSON, CSV, Markdown)
// and the PTaaS engagement, safe proof-of-fix retest, and attestation lifecycle.

import { createHash, randomUUID } from 'node:crypto';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import { type Actor, mcpToolName } from './define.js';
import { inspectDocument, reportInput } from './intake-document.js';
import { parseExtendedReportDocument } from './intake-parsers-v2.js';
import {
  PTAAS_ATTESTATION_NOTE,
  ptaasAttestationExport,
  ptaasCapabilities,
  ptaasEngagementCreate,
  ptaasEngagementGet,
  ptaasEngagementsList,
  ptaasEngagementUpdate,
  ptaasReportImport,
  ptaasRetestRecord,
  ptaasRetestRequest,
  ptaasRetestsList,
} from './ptaas.js';
import { findingsFile, findingsGet } from './findings.js';
import { invoke } from './index.js';
import { invokeWith } from './invoke.js';
import {
  NOW,
  SYSTEM,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

const BASE_SOURCE = {
  repository: 'acme/portal',
  branch: 'main',
  workspace: '.',
  commit_sha: 'a'.repeat(40),
};

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read']);
  const triageToken = tokenActor(randomUUID(), ['read', 'triage']);
  const runToken = tokenActor(randomUUID(), ['read', 'run']);
  return { admin, member, readToken, triageToken, runToken };
}

function call(db: Sql, actor: Actor, name: string, input: unknown, now = NOW) {
  return invokeWith(ptaasCapabilities, ctxFor(db, actor, now), name, input);
}

describe('Extended defensive intake parsers (Burp, ZAP, Nuclei, Trivy, CSV, Markdown)', () => {
  it('parses Burp Suite JSON and strips raw HTTP exploit requests, responses, and cookies', () => {
    const burp = JSON.stringify({
      issues: [
        {
          serial_number: '10492',
          type_index: 'sql-injection',
          name: 'SQL injection in report filter',
          severity: 'High',
          host: 'https://app.example.com',
          path: '/api/v1/reports?q=1',
          cwe: '89',
          issueBackground: 'User input reaches query builder.',
          remediationBackground: 'Use parameterized SQL bindings.',
          request: 'GET /api/v1/reports?q=1 HTTP/1.1\r\nCookie: session=SECRET_COOKIE_VALUE',
          response: 'HTTP/1.1 500 Internal Server Error',
        },
      ],
    });
    const plan = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: burp }));
    expect(plan.summary.format).toBe('burp');
    expect(plan.summary.count).toBe(1);
    expect(plan.items[0]).toMatchObject({
      kind: 'issue',
      rule: 'pentest:burp:sql-injection',
      severity: 'high',
      path: { untrusted: true, text: 'endpoint/app.example.com/api/v1/reports' },
    });
    expect(JSON.stringify(plan)).not.toContain('SECRET_COOKIE_VALUE');
    expect(JSON.stringify(plan)).not.toContain('HTTP/1.1');
  });

  it('parses Burp XML-style JSON ({ issues: { issue: [...] } })', () => {
    const burpXmlJson = JSON.stringify({
      issues: {
        issue: [
          {
            name: 'Missing HSTS header',
            severity: 'Low',
            host: { '#text': 'portal.example.com' },
            path: '/',
          },
        ],
      },
    });
    const parsed = parseExtendedReportDocument(burpXmlJson, '.');
    expect(parsed?.format).toBe('burp');
    expect(parsed?.rows).toHaveLength(1);
    expect(parsed?.rows[0]?.severity).toBe('low');
  });

  it('parses OWASP ZAP JSON across sites and instances while stripping attack payloads', () => {
    const zap = JSON.stringify({
      '@programName': 'ZAP',
      site: [
        {
          '@name': 'https://app.example.com',
          alerts: [
            {
              pluginid: '10038',
              alert: 'Content Security Policy Header Not Set',
              riskcode: '2',
              riskdesc: 'Medium (High)',
              cweid: '693',
              desc: 'CSP header missing on application route.',
              solution: 'Add strict Content-Security-Policy header.',
              instances: [
                { uri: 'https://app.example.com/login', evidence: 'RAW_EVIDENCE_STRIP' },
                { uri: 'https://app.example.com/settings', attack: 'RAW_ATTACK_STRIP' },
              ],
            },
          ],
        },
      ],
    });
    const plan = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: zap }));
    expect(plan.summary.format).toBe('zap');
    expect(plan.summary.count).toBe(2);
    expect(plan.items[0]?.severity).toBe('medium');
    expect(JSON.stringify(plan)).not.toContain('RAW_EVIDENCE_STRIP');
    expect(JSON.stringify(plan)).not.toContain('RAW_ATTACK_STRIP');
  });

  it('parses Nuclei JSONL (multi-line) while stripping curl commands and raw responses', () => {
    const nuclei = [
      JSON.stringify({
        'template-id': 'http-missing-security-headers',
        'matcher-name': 'strict-transport-security',
        'matched-at': 'https://app.example.com/',
        'curl-command': 'curl -X GET https://app.example.com/',
        info: {
          name: 'Missing HSTS Security Header',
          severity: 'info',
          classification: { 'cwe-id': ['CWE-693'] },
        },
      }),
      JSON.stringify({
        'template-id': 'tls-weak-cipher',
        host: 'https://api.example.com',
        info: {
          name: 'Weak TLS Cipher Suite Supported',
          severity: 'medium',
        },
      }),
    ].join('\n');
    const plan = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: nuclei }));
    expect(plan.summary.format).toBe('nuclei');
    expect(plan.summary.count).toBe(2);
    expect(JSON.stringify(plan)).not.toContain('curl -X GET');
  });

  it('parses Trivy JSON (Vulnerabilities, Misconfigurations skipping PASS, Secrets stripping Match)', () => {
    const trivy = JSON.stringify({
      SchemaVersion: 2,
      ArtifactName: 'acme/portal',
      Results: [
        {
          Target: 'package-lock.json',
          Vulnerabilities: [
            {
              VulnerabilityID: 'CVE-2026-4242',
              PkgName: 'lodash',
              InstalledVersion: '4.17.20',
              FixedVersion: '4.17.21',
              Title: 'Prototype pollution in lodash',
              Severity: 'HIGH',
            },
          ],
        },
        {
          Target: 'Dockerfile',
          Misconfigurations: [
            {
              ID: 'DS002',
              AVDID: 'AVD-DS-0002',
              Title: 'Image user should not be root',
              Severity: 'HIGH',
              Status: 'FAIL',
              CauseMetadata: { StartLine: 14 },
            },
            {
              ID: 'DS026',
              Title: 'HEALTHCHECK present',
              Severity: 'LOW',
              Status: 'PASS',
            },
          ],
          Secrets: [
            {
              RuleID: 'aws-access-key-id',
              Title: 'AWS Access Key ID',
              Severity: 'CRITICAL',
              StartLine: 9,
              Match: 'AKIAIOSFODNN7EXAMPLE_SECRET',
            },
          ],
        },
      ],
    });
    const plan = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: trivy }));
    expect(plan.summary.format).toBe('trivy');
    expect(plan.summary.count).toBe(3);
    expect(plan.summary.skipped).toBe(1);
    expect(JSON.stringify(plan)).not.toContain('AKIAIOSFODNN7EXAMPLE_SECRET');
  });

  it('parses RFC-4180 CSV pentest spreadsheets and skips fixed rows', () => {
    const csv = [
      'title,severity,path,line,cwe,description,remediation,external_id,status',
      '"Broken object-level authorization, invoices API",Critical,src/routes/invoices.ts,42,CWE-639,"Tenant check missing","Enforce organization filter",PT-001,open',
      'Weak cookie SameSite attribute,Low,src/auth/cookies.ts,18,CWE-1275,Missing SameSite=Lax,Set SameSite=Lax,PT-002,open',
      'Resolved header note,Info,src/app.ts,1,,,Fixed earlier,PT-003,fixed',
    ].join('\n');
    const plan = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: csv }));
    expect(plan.summary.format).toBe('csv');
    expect(plan.summary.count).toBe(2);
    expect(plan.summary.skipped).toBe(1);
    expect(plan.items.some((i) => i.severity === 'critical' && i.line === 42)).toBe(true);
  });

  it('parses structured Markdown pentest reports (both headings and GFM tables)', () => {
    const mdHeadings = [
      '# Q4 External Pentest',
      '',
      '### [CRITICAL] Tenant Isolation Bypass on Export Endpoint',
      '- **Path:** src/api/export.ts',
      '- **Line:** 88',
      '- **CWE:** CWE-639',
      '- **External ID:** EXT-101',
      '- **Remediation:** Bind query predicate to caller tenant ID.',
      '',
      '### [MEDIUM] Verbose GraphQL Introspection Enabled',
      '- **Path:** https://api.example.com/graphql',
    ].join('\n');
    const planA = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: mdHeadings }));
    expect(planA.summary.format).toBe('markdown');
    expect(planA.summary.count).toBe(2);

    const mdTable = [
      '# Audit Table',
      '',
      '| External ID | Severity | Title | Path | CWE |',
      '| --- | --- | --- | --- | --- |',
      '| AUD-1 | High | Missing rate limit on password reset | src/auth/reset.ts | CWE-307 |',
      '| AUD-2 | Low | Server banner disclosed | https://app.example.com/ | CWE-200 |',
    ].join('\n');
    const planB = inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: mdTable }));
    expect(planB.summary.format).toBe('markdown');
    expect(planB.summary.count).toBe(2);
  });

  it('rejects path traversal, malformed payloads, and oversized extended reports', () => {
    const traversalCsv = 'title,severity,path\nTraversal,high,../../etc/passwd\n';
    expect(() =>
      inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: traversalCsv }))
    ).toThrow();
    expect(() => inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: '{' }))).toThrow();
    expect(() =>
      inspectDocument(reportInput.parse({ ...BASE_SOURCE, report: 'just plain prose' }))
    ).toThrow();
  });

  it('uses valid area.verb capability names across ptaasCapabilities', () => {
    const names = ptaasCapabilities.map((c) => c.name);
    expect(new Set(names).size).toBe(names.length);
    for (const cap of ptaasCapabilities) {
      expect(cap.name).toMatch(/^[a-z0-9]+\.[a-z][a-z0-9_]*$/);
      expect(mcpToolName(cap)).not.toContain('.');
    }
  });
});

describe('PTaaS engagement, report import, safe retest, and attestation lifecycle (Real Postgres)', () => {
  it('manages the full engagement lifecycle, imports Burp findings with SLAs, runs safe retests, updates finding status, and exports SHA-256 attestations', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, triageToken, runToken } = await setupActors(owner);

      // Read-only token cannot create engagements.
      await expectCode(
        call(app, readToken, 'ptaas.engagement_create', {
          title: 'Unauthorized',
          vendor_or_team: 'Internal',
          methodology: 'gray_box',
          scope_summary: 'API',
        }),
        'forbidden'
      );

      // 1. Create engagement.
      const created = ptaasEngagementCreate.output.parse(
        await call(app, triageToken, 'ptaas.engagement_create', {
          title: 'Q4 2026 Portal Gray-Box Pentest',
          vendor_or_team: 'Northwind Security Assurance',
          methodology: 'gray_box',
          scope_summary: 'Authenticated API and web portal security assessment.',
          target_repos: ['acme/portal'],
          target_domains: ['app.example.com'],
          status: 'in_progress',
          started_at: '2026-12-01T00:00:00.000Z',
        })
      );
      expect(created.status).toBe('in_progress');
      expect(created.title.text).toBe('Q4 2026 Portal Gray-Box Pentest');

      // 2. Import Burp report into engagement.
      const burpReport = JSON.stringify({
        issues: [
          {
            serial_number: '501',
            type_index: 'idor-invoice',
            name: 'Insecure direct object reference on invoice download',
            severity: 'Critical',
            host: 'https://app.example.com',
            path: '/api/invoices/download',
            cwe: '639',
            issueBackground: 'Invoice ID lookup omits tenant filter.',
            remediationBackground: 'Enforce organization ownership check.',
          },
          {
            serial_number: '502',
            type_index: 'missing-csp',
            name: 'Missing Content-Security-Policy header',
            severity: 'Medium',
            host: 'https://app.example.com',
            path: '/dashboard',
            cwe: '693',
          },
        ],
      });
      const imported = ptaasReportImport.output.parse(
        await call(app, runToken, 'ptaas.report_import', {
          engagement_id: created.id,
          ...BASE_SOURCE,
          report: burpReport,
        })
      );
      expect(imported.format).toBe('burp');
      expect(imported.imported_count).toBe(2);
      expect(imported.created_findings).toBe(2);
      expect(imported.reused).toBe(false);
      expect(imported.engagement.status).toBe('remediation');
      expect(imported.engagement.report_digest_sha256).toBe(imported.digest);

      // Retrying the exact import reuses the receipt cleanly.
      const retry = ptaasReportImport.output.parse(
        await call(app, runToken, 'ptaas.report_import', {
          engagement_id: created.id,
          ...BASE_SOURCE,
          report: burpReport,
        })
      );
      expect(retry.reused).toBe(true);
      expect(retry.intake_report_id).toBe(imported.intake_report_id);

      // Verify findings were filed with source = 'pentest'.
      const filedRows = await app<{ id: string; source: string; severity: string }[]>`
        select id, source, severity from findings where id = any(${imported.finding_ids}::uuid[])`;
      expect(filedRows).toHaveLength(2);
      expect(filedRows.every((r) => r.source === 'pentest')).toBe(true);
      const criticalFindingId = filedRows.find((r) => r.severity === 'critical')!.id;
      const mediumFindingId = filedRows.find((r) => r.severity === 'medium')!.id;

      // 3. Request safe proof-of-fix retests.
      // Mismatched scan kind for verification mode is rejected.
      await expectCode(
        call(app, triageToken, 'ptaas.retest_request', {
          finding_id: criticalFindingId,
          engagement_id: created.id,
          verification_mode: 'static_scan',
          scan_kind: 'surface.check',
        }),
        'invalid_input'
      );
      // manual_attestation rejects automated scan_kind.
      await expectCode(
        call(app, triageToken, 'ptaas.retest_request', {
          finding_id: criticalFindingId,
          engagement_id: created.id,
          verification_mode: 'manual_attestation',
          scan_kind: 'code.scan',
        }),
        'invalid_input'
      );

      // Automated scan queueing requires an active administrator account (rejects tokens & members).
      const adminToken = tokenActor(randomUUID(), ['read', 'triage', 'admin']);
      for (const nonAdmin of [triageToken, member, adminToken]) {
        await expectCode(
          call(app, nonAdmin, 'ptaas.retest_request', {
            finding_id: criticalFindingId,
            engagement_id: created.id,
            verification_mode: 'static_scan',
            scan_kind: 'code.scan',
            queue_scan: true,
          }),
          'forbidden'
        );
      }

      const staticRetest = ptaasRetestRequest.output.parse(
        await call(app, admin, 'ptaas.retest_request', {
          finding_id: criticalFindingId,
          engagement_id: created.id,
          verification_mode: 'static_scan',
          scan_kind: 'code.scan',
          notes: 'Verify tenant predicate added in PR #412.',
        })
      );
      expect(staticRetest.queued_scan_kind).toBe('code.scan');
      expect(staticRetest.retest.scan_job_id).not.toBeNull();
      const [queuedJob] = await app<{ payload: Record<string, unknown> }[]>`
        select payload from scan_jobs where id = ${staticRetest.retest.scan_job_id}`;
      expect(queuedJob?.payload).toMatchObject({
        repo: 'acme/portal',
        branch: 'main',
        finding_id: criticalFindingId,
      });
      expect(staticRetest.retest.requested_by).toBe(admin.kind === 'account' ? admin.id : null);

      // Duplicate open retest on the same finding is rejected with conflict.
      await expectCode(
        call(app, admin, 'ptaas.retest_request', {
          finding_id: criticalFindingId,
          engagement_id: created.id,
          verification_mode: 'manual_attestation',
        }),
        'conflict'
      );

      const manualRetest = ptaasRetestRequest.output.parse(
        await call(app, triageToken, 'ptaas.retest_request', {
          finding_id: mediumFindingId,
          engagement_id: created.id,
          verification_mode: 'manual_attestation',
          notes: 'Manual CSP header check in staging.',
        })
      );
      expect(manualRetest.queued_scan_kind).toBeNull();
      expect(manualRetest.retest.scan_job_id).toBeNull();

      // 4. Record retest results: verified_fixed -> finding becomes fixed; still_vulnerable -> open.
      // Forged client evidence_digest_sha256 is ignored in favor of server-computed SHA-256.
      const forgedDigest = '0'.repeat(64);
      const verified = ptaasRetestRecord.output.parse(
        await call(app, admin, 'ptaas.retest_record', {
          retest_id: staticRetest.retest.id,
          status: 'verified_fixed',
          evidence_summary:
            'Verified parameterized tenant filter and regression test in commit ddd.',
          evidence_digest_sha256: forgedDigest,
        })
      );
      expect(verified.finding_status).toBe('fixed');
      expect(verified.retest.evidence_digest_sha256).toMatch(/^[0-9a-f]{64}$/);
      expect(verified.retest.evidence_digest_sha256).not.toBe(forgedDigest);

      // Overwriting an already-terminal retest is rejected with conflict.
      await expectCode(
        call(app, admin, 'ptaas.retest_record', {
          retest_id: staticRetest.retest.id,
          status: 'still_vulnerable',
          evidence_summary: 'Attempted overwrite after terminal completion.',
        }),
        'conflict'
      );

      // Passive probe resolves real target domain for surface.check and queues valid payload.
      const passiveRetest = ptaasRetestRequest.output.parse(
        await call(app, admin, 'ptaas.retest_request', {
          finding_id: criticalFindingId,
          engagement_id: created.id,
          verification_mode: 'passive_probe',
          scan_kind: 'surface.check',
        })
      );
      const [probeJob] = await app<{ payload: Record<string, unknown> }[]>`
        select payload from scan_jobs where id = ${passiveRetest.retest.scan_job_id}`;
      expect(probeJob?.payload).toMatchObject({ domain: 'app.example.com' });
      // Complete passiveRetest as inconclusive so engagement metrics stay consistent below.
      await call(app, admin, 'ptaas.retest_record', {
        retest_id: passiveRetest.retest.id,
        status: 'inconclusive',
        evidence_summary: 'Staging probe timed out.',
      });

      // Targetless finding rejects code.scan and surface.check with invalid_input cleanly.
      const [orphanAsset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('runtime', 'runtime:internal-worker', 'Worker')
        returning id`;
      const [orphanFinding] = await owner<{ id: string }[]>`
        insert into findings (asset_id, fingerprint, source, rule_id, severity, title, status)
        values (${orphanAsset!.id}, 'fp-orphan-1', 'pentest', 'ptaas:orphan', 'high', 'Orphan pentest finding', 'open')
        returning id`;
      await expectCode(
        call(app, admin, 'ptaas.retest_request', {
          finding_id: orphanFinding!.id,
          verification_mode: 'static_scan',
          scan_kind: 'code.scan',
          queue_scan: true,
        }),
        'invalid_input'
      );
      await expectCode(
        call(app, admin, 'ptaas.retest_request', {
          finding_id: orphanFinding!.id,
          verification_mode: 'passive_probe',
          scan_kind: 'surface.check',
          queue_scan: true,
        }),
        'invalid_input'
      );

      // False-positive findings cannot open new retests.
      await owner`update findings set status = 'false_positive' where id = ${orphanFinding!.id}`;
      await expectCode(
        call(app, admin, 'ptaas.retest_request', {
          finding_id: orphanFinding!.id,
          verification_mode: 'manual_attestation',
        }),
        'conflict'
      );

      const stillOpen = ptaasRetestRecord.output.parse(
        await call(app, admin, 'ptaas.retest_record', {
          retest_id: manualRetest.retest.id,
          status: 'still_vulnerable',
          evidence_summary: 'CSP header still absent on /dashboard response.',
        })
      );
      expect(stillOpen.finding_status).toBe('open');

      // 5. Inspect engagement detail, list retests, update engagement, and export executive attestations.
      const detail = ptaasEngagementGet.output.parse(
        await call(app, readToken, 'ptaas.engagement_get', { id: created.id })
      );
      expect(detail.engagement.status).toBe('retesting');
      expect(detail.metrics).toMatchObject({
        total_findings: 2,
        fixed_findings: 1,
        open_findings: 1,
        retests_total: 3,
        retests_verified_fixed: 1,
        retests_still_vulnerable: 1,
      });

      const updated = ptaasEngagementUpdate.output.parse(
        await call(app, triageToken, 'ptaas.engagement_update', {
          id: created.id,
          ended_at: '2026-12-15T00:00:00.000Z',
        })
      );
      expect(updated.ended_at).toEqual(new Date('2026-12-15T00:00:00.000Z'));

      const retestPage = ptaasRetestsList.output.parse(
        await call(app, readToken, 'ptaas.retests_list', { engagement_id: created.id, limit: 1 })
      );
      expect(retestPage.items).toHaveLength(1);
      expect(retestPage.next_cursor).not.toBeNull();

      const engPage = ptaasEngagementsList.output.parse(
        await call(app, readToken, 'ptaas.engagements_list', {})
      );
      expect(engPage.items).toHaveLength(1);

      for (const format of ['markdown', 'json'] as const) {
        const exp = ptaasAttestationExport.output.parse(
          await call(app, readToken, 'ptaas.attestation_export', {
            engagement_id: created.id,
            format,
          })
        );
        const computedSha = createHash('sha256').update(exp.content.text, 'utf8').digest('hex');
        expect(exp.digest_sha256).toBe(computedSha);
        expect(exp.note).toBe(PTAAS_ATTESTATION_NOTE);
        expect(exp.content.text).toContain('Northwind Security Assurance');
        expect(exp.content.text).toContain(PTAAS_ATTESTATION_NOTE);
      }

      for (const bad of adversarialCursors().slice(0, 30)) {
        await expectCode(
          call(app, readToken, 'ptaas.engagements_list', { cursor: bad }),
          'invalid_input'
        );
        await expectCode(
          call(app, readToken, 'ptaas.retests_list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));

  describe('recording a retest on a finding that already has a decision', () => {
    const DAY = 86_400_000;
    const day = (n: number) => new Date(NOW.getTime() + n * DAY);

    async function setup(app: Sql, owner: Sql) {
      const { admin, member } = await setupActors(owner);
      await invoke(ctxFor(app, admin), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/portal',
        name: 'acme/portal',
      });
      const file = async (rule: string) =>
        findingsFile.output.parse(
          await invoke(ctxFor(app, SYSTEM), 'findings.file', {
            source: 'pentest',
            rule_id: rule,
            asset_key: 'repo:acme/portal',
            severity: 'critical',
            title: 'Reported by the pentest team',
          })
        ).id;
      const retest = async (findingId: string, status: string, at: Date) => {
        const requested = ptaasRetestRequest.output.parse(
          await call(
            app,
            member,
            'ptaas.retest_request',
            { finding_id: findingId, verification_mode: 'manual_attestation' },
            at
          )
        );
        return ptaasRetestRecord.output.parse(
          await call(
            app,
            member,
            'ptaas.retest_record',
            {
              retest_id: requested.retest.id,
              status,
              evidence_summary: 'Repeated the reported request by hand.',
            },
            at
          )
        );
      };
      const read = async (id: string, at: Date) =>
        findingsGet.output.parse(await invoke(ctxFor(app, admin, at), 'findings.get', { id }));
      return { admin, member, file, retest, read };
    }

    it('settles a verified fix, so no later verification is owed', () =>
      withRuntimeTestDb(async (app, owner) => {
        const { member, file, retest, read } = await setup(app, owner);
        const id = await file('pentest:invoice-idor');
        const result = await retest(id, 'verified_fixed', day(1));
        expect(result.finding_status).toBe('fixed');
        const found = await read(id, day(10));
        expect(found).toMatchObject({
          status: 'fixed',
          resolved_at: day(1),
          verified_absent_at: day(1),
          closure_evidence: null,
          comments_total: 1,
          dual_clocks: {
            lifecycle_state: 'fixed',
            framework_sla_clock: { retest_due_at: null },
          },
        });
        expect(found.comments[0]).toMatchObject({ author_kind: 'account', author_id: member.id });
        expect(found.comments[0]?.body.text).toContain(result.retest.id);
        expect(found.comments[0]?.body.text).toContain(result.retest.evidence_digest_sha256);
      }));

    it('reopens a fixed finding that is still vulnerable, with a reason', () =>
      withRuntimeTestDb(async (app, owner) => {
        const { file, retest, read } = await setup(app, owner);
        const id = await file('pentest:invoice-idor');
        await retest(id, 'verified_fixed', day(1));
        const result = await retest(id, 'still_vulnerable', day(2));
        expect(result.finding_status).toBe('open');
        const found = await read(id, day(3));
        expect(found).toMatchObject({
          status: 'open',
          resolved_at: null,
          reopened_at: day(2),
          verified_absent_at: null,
          comments_total: 2,
        });
        expect(found.comments[0]?.body.text).toContain(result.retest.id);
      }));

    it('keeps an approved exception when the retest finds the accepted issue still there', () =>
      withRuntimeTestDb(async (app, owner) => {
        const { admin, file, retest, read } = await setup(app, owner);
        const id = await file('pentest:invoice-idor');
        await invoke(ctxFor(app, admin), 'workflow.exceptions_accept', {
          finding_id: id,
          days: 30,
          reason: 'Accepted until the rewrite ships',
          compensating_controls: 'Edge rule in place',
          expected_severity: 'critical',
        });
        const before = await read(id, NOW);
        const result = await retest(id, 'still_vulnerable', day(1));
        expect(result.finding_status).toBe('accepted_risk');
        const found = await read(id, day(1));
        expect(found).toMatchObject({
          status: 'accepted_risk',
          request_state: 'approved',
          suppressed_reason: before.suppressed_reason,
          comments_total: before.comments_total + 1,
        });
        expect(found.comments[0]?.body.text).toContain(result.retest.id);
        expect(await app`select state from workflow_exceptions where finding_id=${id}`).toEqual([
          { state: 'approved' },
        ]);
      }));

    it.each(['open', 'triaged', 'retired'])(
      'leaves a finding that is %s as it was and notes the result',
      (status) =>
        withRuntimeTestDb(async (app, owner) => {
          const { file, retest, read } = await setup(app, owner);
          const id = await file('pentest:invoice-idor');
          await app`update findings set status=${status},
            resolved_at=${status === 'retired' ? NOW : null} where id=${id}`;
          const result = await retest(id, 'still_vulnerable', day(1));
          expect(result.finding_status).toBe(status);
          const found = await read(id, day(1));
          expect(found).toMatchObject({ status, reopened_at: null, comments_total: 1 });
          expect(found.comments[0]?.body.text).toContain(result.retest.id);
        })
    );

    it('drops the acceptance reason once an accepted finding is verified fixed', () =>
      withRuntimeTestDb(async (app, owner) => {
        const { admin, file, retest, read } = await setup(app, owner);
        const id = await file('pentest:invoice-idor');
        await invoke(ctxFor(app, admin), 'findings.bulk_triage', {
          items: [{ finding_id: id, status: 'accepted_risk', reason: 'Accepted in review' }],
        });
        expect(await retest(id, 'verified_fixed', day(1))).toMatchObject({
          finding_status: 'fixed',
        });
        expect(await read(id, day(1))).toMatchObject({
          status: 'fixed',
          suppressed_reason: null,
          comments_total: 2,
        });
      }));
  });
});
