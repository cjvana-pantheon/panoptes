// Real-Postgres and unit tests for Wave 2C declarative 7-framework compliance
// engine, remediation SLA rules, and deterministic SHA-256 audit evidence exports.

import { createHash, randomUUID } from 'node:crypto';
import { COMPLIANCE_FRAMEWORKS, type Severity, untrusted } from '@panoptes/core';
import { type Sql, withRuntimeTestDb } from '@panoptes/db';
import { describe, expect, it } from 'vitest';
import {
  COMPLIANCE_EVIDENCE_NOTE,
  NOT_AUDIT_ATTESTATION_NOTICE,
  complianceEvidenceExport,
  complianceEvidenceList,
  complianceFrameworksList,
  complianceScorecardGet,
  complianceSlaList,
  complianceSlaSet,
  complianceV2Capabilities,
  loadAllComplianceCatalogs,
} from './compliance-v2.js';
import {
  controlsDrillsCapabilities,
  controlsDrillsList,
  controlsDrillsRecord,
} from './framework-coverage.js';
import { type Actor, exposedOverMcp, mcpToolName } from './define.js';
import { invoke } from './index.js';
import { invokeWith } from './invoke.js';
import { frameworkMapping } from './reports-coverage.js';
import {
  NOW,
  SYSTEM,
  adversarialCursors,
  ctxFor,
  expectCode,
  insertAccount,
  tokenActor,
} from './test-support.js';

async function setupActors(owner: Sql) {
  const admin: Actor = { kind: 'account', id: await insertAccount(owner), scopes: ['admin'] };
  const member: Actor = {
    kind: 'account',
    id: await insertAccount(owner, { role: 'member' }),
    scopes: ['read', 'triage', 'run'],
  };
  const readToken = tokenActor(randomUUID(), ['read']);
  const runToken = tokenActor(randomUUID(), ['run']);
  const adminToken = tokenActor(randomUUID(), ['admin'], { ownerAccountId: admin.id });
  return { admin, member, readToken, runToken, adminToken };
}

function call(db: Sql, actor: Actor, name: string, input: unknown, now = NOW) {
  return invokeWith(
    [...complianceV2Capabilities, ...controlsDrillsCapabilities],
    ctxFor(db, actor, now),
    name,
    input
  );
}

describe('Declarative 7-framework catalogs & capability contracts', () => {
  it('loads and validates all 7 JSON catalogs without disturbing legacy nist.json', () => {
    const catalogs = loadAllComplianceCatalogs();
    expect(catalogs.map((c) => c.id)).toEqual([...COMPLIANCE_FRAMEWORKS]);
    for (const catalog of catalogs) {
      expect(catalog.controls.length).toBeGreaterThanOrEqual(8);
    }
    const cnsa = catalogs.find((c) => c.id === 'cnsa2_pqc');
    expect(cnsa?.milestones?.map((m) => m.date)).toEqual([
      '2027-01-01',
      '2030-12-31',
      '2031-12-31',
      '2035-12-31',
    ]);
    // Legacy nist.json remains intact for controls.register & reports.posture.
    const legacy = frameworkMapping();
    expect(legacy.frameworks).toHaveLength(2);
  });

  it('uses compliant area.verb naming and reversible MCP tool names', () => {
    const names = complianceV2Capabilities.map((c) => c.name);
    expect(new Set(names).size).toBe(names.length);
    for (const cap of complianceV2Capabilities) {
      expect(cap.name).toMatch(/^[a-z0-9]+\.[a-z][a-z0-9_]*$/);
      expect(mcpToolName(cap)).not.toContain('.');
    }
    expect(exposedOverMcp(complianceSlaSet)).toBe(false);
    expect(exposedOverMcp(complianceScorecardGet)).toBe(true);
    expect(exposedOverMcp(complianceFrameworksList)).toBe(true);
    expect(exposedOverMcp(complianceSlaList)).toBe(true);
    expect(exposedOverMcp(complianceEvidenceExport)).toBe(true);
    expect(exposedOverMcp(complianceEvidenceList)).toBe(true);
  });
});

describe('Compliance v2 scorecard, SLAs, and SHA-256 evidence exports', () => {
  it('reports honest not_run on an empty database and evaluates live findings, posture checks, PQC, SBOM, detections, desk controls, and SLA breaches', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);

      const listRes = complianceFrameworksList.output.parse(
        await call(app, readToken, 'compliance.frameworks_list', {})
      );
      expect(listRes.items).toHaveLength(7);

      // Empty DB must never call an unrun check a pass.
      const empty = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', {})
      );
      expect(empty.note).toBe(COMPLIANCE_EVIDENCE_NOTE);
      expect(empty.frameworks).toHaveLength(7);
      for (const fw of empty.frameworks) {
        expect(fw.pass_controls).toBe(0);
        expect(fw.fail_controls).toBe(0);
        expect(fw.warn_controls).toBe(0);
        expect(fw.not_run_controls).toBe(fw.total_controls);
        expect(fw.readiness_pct).toBe(0);
      }

      // Seed active repo + findings + posture checks + PQC assets + TLS probes + SBOM + desk evidence.
      const repo = (await invoke(ctxFor(app, admin, NOW), 'repos.add', {
        name: 'acme/ledger',
        url: 'https://github.com/acme/ledger.git',
      })) as { id: string };
      await invoke(ctxFor(app, admin, NOW), 'assets.upsert', {
        kind: 'repo',
        key: 'repo:acme/ledger',
        name: 'acme/ledger',
      });

      // Open critical finding seen 100 hours ago -> breaches 72h critical SLA!
      const oldTime = new Date(NOW.getTime() - 100 * 3_600_000);
      await invoke(ctxFor(app, SYSTEM, oldTime), 'findings.file', {
        source: 'scanner',
        rule_id: 'opengrep:sql-injection',
        asset_key: 'repo:acme/ledger',
        severity: 'critical',
        title: 'Unsanitized query in invoice report',
      });
      // Accepted risk finding on CC6.2 -> should mark CC6.2 as warn (no hard failures).
      const secretFinding = (await invoke(ctxFor(app, SYSTEM, NOW), 'findings.file', {
        source: 'scanner',
        rule_id: 'gitleaks:generic-api-key',
        asset_key: 'repo:acme/ledger',
        severity: 'medium',
        title: 'Fixture token in test helper',
      })) as { id: string };
      await app`update findings set status = 'accepted_risk' where id = ${secretFinding.id}`;

      // Passing OWASP LLM posture check + passing CBOM snapshot + hybrid-ready TLS probe + PQC assets.
      await app`
        insert into posture_checks (repo_id, engine, check_id, title, severity, status, evidence, checked_at)
        values (${repo.id}, 'owasp_llm_mcp', 'owasp_llm:llm01_prompt_injection', 'Prompt boundaries enforced', 'high', 'pass', '{}'::jsonb, ${NOW})`;

      await app`
        insert into sbom_snapshots
          (repo_id, branch, format, generator, generator_version, digest_sha256, component_count, document, created_at)
        values
          (${repo.id}, 'main', 'cbom_cyclonedx_1_7', 'panoptes_pqc', '1.0.0', ${'a'.repeat(64)}, 12, '{"bomFormat":"CycloneDX"}'::jsonb, ${NOW})`;

      await app`
        insert into pqc_crypto_assets
          (repo_id, branch, source_path, asset_type, algorithm, key_size_bits, primitive, pqc_status, observed_at)
        values
          (${repo.id}, 'main', 'src/crypto/aes.ts', 'algorithm', 'AES-256-GCM', 256, 'symmetric', 'quantum_safe', ${NOW}),
          (${repo.id}, 'main', 'src/crypto/legacy.ts', 'algorithm', 'MD5', 128, 'hash', 'deprecated_now', ${NOW}),
          (${repo.id}, 'main', 'src/auth/jwt.ts', 'jwt', 'RS256', 2048, 'signature', 'vulnerable_2030', ${NOW})`;

      await app`
        insert into pqc_tls_probes
          (hostname, port, tls_version, key_exchange_group, pqc_hybrid_negotiated, cnsa2_verdict, probed_at)
        values
          ('app.example.com', 443, 'TLSv1.3', 'X25519MLKEM768', true, 'hybrid_ready', ${NOW})`;

      // Approve desk evidence for CM-8 (maps to SOC 2 CC8.1 -> pass).
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        revision: 0,
        action: 'submit',
        reference: 'INV-2026-Q4',
        summary: 'Verified component inventory',
        valid_through: '2027-06-01',
      });
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        revision: 1,
        action: 'approve',
        slot: 1,
        review_note: 'Approved',
      });

      const soc2Res = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      const soc2 = soc2Res.frameworks[0]!;
      expect(soc2.open_findings).toBe(1);
      expect(soc2.sla_breaches).toBe(1);
      expect(soc2.controls.find((c) => c.control_id === 'CC7.1')).toMatchObject({
        status: 'fail',
        open_findings: 1,
        sla_breaches: 1,
      });
      expect(soc2.controls.find((c) => c.control_id === 'CC6.2')).toMatchObject({
        status: 'warn',
        accepted_risk_findings: 1,
      });
      expect(soc2.controls.find((c) => c.control_id === 'CC8.1')).toMatchObject({
        status: 'pass',
        desk_approved_evidence: 1,
      });

      const pqcRes = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'cnsa2_pqc' })
      );
      const pqc = pqcRes.frameworks[0]!;
      expect(pqc.controls.find((c) => c.control_id === 'CNSA-SYM')?.status).toBe('pass');
      expect(pqc.controls.find((c) => c.control_id === 'CNSA-HASH')?.status).toBe('fail');
      expect(pqc.controls.find((c) => c.control_id === 'CNSA-SIG')?.status).toBe('warn');
      expect(pqc.controls.find((c) => c.control_id === 'CNSA-TLS')?.status).toBe('pass');
    }));

  it('enforces admin accountOnly on compliance.sla_set and supports global + framework SLA overrides', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, adminToken } = await setupActors(owner);

      const defaults = complianceSlaList.output.parse(
        await call(app, readToken, 'compliance.sla_list', {})
      );
      expect(defaults.items).toHaveLength(5);
      expect(defaults.items.find((r) => r.severity === 'critical')?.remediate_within_hours).toBe(
        72
      );

      // Non-admins and tokens are refused.
      for (const forbiddenActor of [member, readToken, adminToken, SYSTEM]) {
        await expectCode(
          call(app, forbiddenActor, 'compliance.sla_set', {
            framework: null,
            severity: 'critical',
            remediate_within_hours: 48,
          }),
          'forbidden'
        );
      }

      // Update global default (framework = null uses NULLS NOT DISTINCT conflict target).
      const updatedGlobal = complianceSlaSet.output.parse(
        await call(app, admin, 'compliance.sla_set', {
          framework: null,
          severity: 'critical' as Severity,
          remediate_within_hours: 48,
          retest_within_hours: 12,
          escalate_at_pct: 75,
        })
      );
      expect(updatedGlobal).toMatchObject({
        framework: null,
        severity: 'critical',
        remediate_within_hours: 48,
        retest_within_hours: 12,
        escalate_at_pct: 75,
      });

      // Add framework-specific override for SOC 2.
      const soc2Override = complianceSlaSet.output.parse(
        await call(app, admin, 'compliance.sla_set', {
          framework: 'soc2',
          severity: 'critical',
          remediate_within_hours: 24,
          retest_within_hours: 8,
          escalate_at_pct: 70,
        })
      );
      expect(soc2Override.framework).toBe('soc2');
      expect(soc2Override.remediate_within_hours).toBe(24);

      const listed = complianceSlaList.output.parse(
        await call(app, readToken, 'compliance.sla_list', { framework: 'soc2' })
      );
      expect(listed.items.filter((r) => r.framework === 'soc2')).toHaveLength(1);
      expect(
        listed.items.find((r) => r.framework === null && r.severity === 'critical')
          ?.remediate_within_hours
      ).toBe(48);

      // Demoted admin with stale scopes is refused.
      await owner`update accounts set role = 'member' where id = ${admin.id}`;
      await expectCode(
        call(app, admin, 'compliance.sla_set', {
          framework: 'soc2',
          severity: 'high',
          remediate_within_hours: 120,
        }),
        'forbidden'
      );
    }));

  it('exports deterministic JSON, CSV, Markdown, and OSCAL bundles with verified SHA-256 digests and paginated history', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken } = await setupActors(owner);

      // Read-only token cannot write an export receipt.
      await expectCode(
        call(app, readToken, 'compliance.evidence_export', { framework: 'soc2', format: 'json' }),
        'forbidden'
      );

      for (const [idx, fmt] of (['markdown', 'json', 'csv', 'oscal_summary'] as const).entries()) {
        const at = new Date(NOW.getTime() + idx * 1000);
        const res = complianceEvidenceExport.output.parse(
          await call(
            app,
            idx === 0 ? admin : runToken,
            'compliance.evidence_export',
            { framework: idx === 0 ? 'all' : 'cnsa2_pqc', format: fmt },
            at
          )
        );
        const expectedSha = createHash('sha256').update(res.content.text, 'utf8').digest('hex');
        expect(res.digest_sha256).toBe(expectedSha);
        expect(res.export.digest_sha256).toBe(expectedSha);
        expect(res.note).toBe(COMPLIANCE_EVIDENCE_NOTE);
        expect(res.content.text).toContain(COMPLIANCE_EVIDENCE_NOTE);
        if (fmt === 'oscal_summary') {
          const parsed = JSON.parse(res.content.text) as Record<string, unknown>;
          expect(parsed['assessment-results']).toBeDefined();
        }
        if (fmt === 'markdown') {
          expect(res.content.text).toContain('Panoptes Compliance Evidence Bundle');
          expect(res.content.text).toContain('2027-01-01');
        }
      }

      // Append-only protection verified: panoptes_app cannot update/delete exports.
      await expect(app`delete from compliance_evidence_exports`).rejects.toMatchObject({
        code: '42501',
      });

      // Paginated history + adversarial cursors.
      const page1 = complianceEvidenceList.output.parse(
        await call(app, readToken, 'compliance.evidence_list', { limit: 2 })
      );
      expect(page1.items).toHaveLength(2);
      expect(page1.next_cursor).not.toBeNull();
      const page2 = complianceEvidenceList.output.parse(
        await call(app, readToken, 'compliance.evidence_list', {
          limit: 2,
          cursor: page1.next_cursor!,
        })
      );
      expect(page2.items).toHaveLength(2);
      expect(page2.next_cursor).toBeNull();
      expect(page1.items[0]?.summary).toEqual(untrusted(page1.items[0]!.summary.text));

      for (const bad of adversarialCursors().slice(0, 40)) {
        await expectCode(
          call(app, readToken, 'compliance.evidence_list', { cursor: bad }),
          'invalid_input'
        );
      }
    }));

  it('maps real Panoptes scanner rule prefixes across all 7 frameworks, reports real >72h SLA breaches, and exposes 7d vs 72h clock policy', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { readToken } = await setupActors(owner);
      const [repoAsset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/core-api', 'acme/core-api') returning id`;
      // 100 hours old -> past 72h critical framework SLA, still inside 7-day (168h) work queue deadline!
      const hundredHoursAgo = new Date(NOW.getTime() - 100 * 3_600_000);
      const realScannerSamples: ReadonlyArray<readonly [string, string, string]> = [
        ['scanner', 'osv:GHSA-1111-2222-3333', 'Vulnerable transitive library'],
        ['scanner', 'trivy_vuln:CVE-2026-1001', 'Container OS CVE'],
        ['intel', 'CVE-2026-2002', 'Matched advisory CVE'],
        ['intel', 'github.dependabot', 'Dependabot critical alert'],
        ['scanner', 'opengrep:panoptes-sql-injection', 'SQL injection in API'],
        ['scanner', 'gitleaks:generic-api-key', 'Leaked API token'],
        ['pqc', 'pqc:classical_rsa_key', 'RSA-2048 key pending CNSA 2.0 migration'],
        ['pqc', 'pqc_hndl:rsa_2048_long_lived', 'Long-lived data at HNDL risk'],
        ['scanner', 'agent-guard:mcp-tool-poisoning', 'Poisoned MCP tool descriptor'],
        ['scanner', 'auth-parity:missing-auth-guard', 'Missing auth guard on admin route'],
        ['scanner', 'cspm:aws:iam_wildcard', 'Wildcard IAM policy'],
      ];
      for (let i = 0; i < realScannerSamples.length; i += 1) {
        const [source, ruleId, title] = realScannerSamples[i]!;
        await owner`
          insert into findings
            (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
          values
            (${source}, ${repoAsset!.id}, ${ruleId}, ${'fp-real-' + i}, ${title},
             'critical', 'open', ${hundredHoursAgo}, ${NOW})`;
      }

      const fwList = complianceFrameworksList.output.parse(
        await call(app, readToken, 'compliance.frameworks_list', {})
      );
      expect(fwList.clock_policy.work_queue_deadline).toMatchObject({
        source: 'workflow_policy',
        critical_days: 7,
        critical_hours: 168,
      });
      expect(fwList.clock_policy.framework_remediation_sla).toMatchObject({
        source: 'compliance_sla_rules',
        critical_hours: 72,
      });

      const scorecard = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', {})
      );
      expect(scorecard.not_audit_attestation_notice).toBe(NOT_AUDIT_ATTESTATION_NOTICE);
      expect(scorecard.clock_policy.work_queue_deadline.critical_hours).toBe(168);
      expect(scorecard.clock_policy.framework_remediation_sla.critical_hours).toBe(72);

      // Every one of the 7 built-in frameworks MUST map real scanner findings and report > 0 SLA breaches.
      for (const fwId of COMPLIANCE_FRAMEWORKS) {
        const fw = scorecard.frameworks.find((f) => f.framework === fwId);
        expect(fw, `missing framework ${fwId}`).toBeDefined();
        expect(fw!.open_findings, `${fwId} open_findings`).toBeGreaterThan(0);
        expect(fw!.sla_breaches, `${fwId} sla_breaches`).toBeGreaterThan(0);
      }
    }));

  it('scopes SOC 2 scorecards and exports strictly to a service, persists append-only drill records, and uses honest non-audit-ready language', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member, readToken, runToken } = await setupActors(owner);
      await owner`update accounts set display_name = case when id = ${admin.id} then 'Security Lead' else 'SRE Owner' end`;

      // Register two distinct services plus a similarly-named sibling repo to prove exact scope isolation.
      const [svcPayments] = await owner<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
        values ('Payments Core', ${admin.id}, 'critical', 'restricted', ${NOW}, ${NOW}, ${admin.id})
        returning id`;
      const [svcMarketing] = await owner<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
        values ('Marketing Site', ${member.id}, 'low', 'public', ${NOW}, ${NOW}, ${admin.id})
        returning id`;
      const [repPay] = await owner<{ id: string }[]>`
        insert into intake_reports (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
        values ('account', ${admin.id}, 'ci', 'sarif', ${'a'.repeat(64)}, 'acme/payments', '.', 'main', ${'1'.repeat(40)}, 0, 0, 0, ${NOW})
        returning id`;
      const [repMkt] = await owner<{ id: string }[]>`
        insert into intake_reports (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
        values ('account', ${admin.id}, 'ci', 'sarif', ${'b'.repeat(64)}, 'acme/marketing', '.', 'main', ${'2'.repeat(40)}, 0, 0, 0, ${NOW})
        returning id`;
      await owner`
        insert into service_workspaces (service_id, report_id, repository, workspace, added_by, added_at)
        values
          (${svcPayments!.id}, ${repPay!.id}, 'acme/payments', '.', ${admin.id}, ${NOW}),
          (${svcMarketing!.id}, ${repMkt!.id}, 'acme/marketing', '.', ${admin.id}, ${NOW})`;

      const [assetPay] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/payments', 'acme/payments') returning id`;
      const [assetPayDocs] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/payments-docs', 'acme/payments-docs') returning id`;
      const [assetMkt] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/marketing', 'acme/marketing') returning id`;

      const hundredHoursAgo = new Date(NOW.getTime() - 100 * 3_600_000);
      await owner`
        insert into findings (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
        values
          ('scanner', ${assetPay!.id}, 'osv:GHSA-pay-1', 'fp-pay-1', 'Payments vuln', 'critical', 'open', ${hundredHoursAgo}, ${NOW}),
          ('scanner', ${assetPay!.id}, 'gitleaks:retired-secret', 'fp-pay-retired', 'Retired secret on Payments', 'critical', 'retired', ${hundredHoursAgo}, ${NOW}),
          ('scanner', ${assetPayDocs!.id}, 'osv:GHSA-pay-docs', 'fp-pay-docs', 'Sibling repo vuln', 'critical', 'open', ${hundredHoursAgo}, ${NOW}),
          ('scanner', ${assetMkt!.id}, 'gitleaks:aws-key', 'fp-mkt-1', 'Marketing leaked secret', 'critical', 'open', ${hundredHoursAgo}, ${NOW})`;

      // Record an append-only incident-response drill scoped to Payments Core on SOC 2 CC7.4.
      await expectCode(
        call(app, member, 'controls.drills_record', {
          framework: 'soc2',
          control_id: 'CC7.4',
          service_id: svcPayments!.id,
          drill_kind: 'incident_response',
          title: 'Unauthorized member drill attempt',
          outcome: 'passed',
        }),
        'forbidden'
      );
      await expectCode(
        call(app, admin, 'controls.drills_record', {
          framework: 'soc2',
          control_id: 'NONEXISTENT',
          drill_kind: 'incident_response',
          title: 'Invalid control',
          outcome: 'passed',
        }),
        'invalid_input'
      );

      const drill = controlsDrillsRecord.output.parse(
        await call(app, admin, 'controls.drills_record', {
          framework: 'soc2',
          control_id: 'CC7.4',
          service_id: svcPayments!.id,
          drill_kind: 'incident_response',
          title: 'Payments Core Q4 Incident Response Tabletop',
          owner_account_id: member.id,
          outcome: 'passed',
          performed_date: '2026-12-01',
          next_due_date: '2027-03-01',
          valid_through: '2026-12-20',
          evidence_ref: 'IR-DRILL-2026-Q4',
          notes: 'Pager escalation and DB failover completed inside target window.',
        })
      );
      expect(drill).toMatchObject({
        framework: 'soc2',
        control_id: 'CC7.4',
        service_id: svcPayments!.id,
        drill_kind: 'incident_response',
        outcome: 'passed',
        expiring_soon: true,
        expired: false,
        owner_name: { untrusted: true, text: 'SRE Owner' },
        service_name: { untrusted: true, text: 'Payments Core' },
      });

      // Append-only enforcement on control_drills: panoptes_app cannot update or delete drills.
      await expect(app`delete from control_drills where id = ${drill.id}`).rejects.toMatchObject({
        code: '42501',
      });

      const drillsList = controlsDrillsList.output.parse(
        await call(app, readToken, 'controls.drills_list', {
          framework: 'soc2',
          service_id: svcPayments!.id,
        })
      );
      expect(drillsList.items).toHaveLength(1);
      expect(drillsList.items[0]?.id).toBe(drill.id);

      // Service-scoped SOC 2 scorecard sees ONLY Payments Core findings + drill, zero bleed from payments-docs or marketing.
      const payScore = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', {
          framework: 'soc2',
          service_id: svcPayments!.id,
        })
      );
      expect(payScore.coverage_scope).toMatchObject({
        mode: 'service',
        service_id: svcPayments!.id,
        service_name: { untrusted: true, text: 'Payments Core' },
        workspace_count: 1,
        repositories: [{ untrusted: true, text: 'acme/payments' }],
      });
      const soc2Pay = payScore.frameworks[0]!;
      expect(soc2Pay.open_findings).toBe(1);
      expect(soc2Pay.sla_breaches).toBe(1);
      expect(soc2Pay.drills_recorded).toBe(1);
      expect(soc2Pay.expiring_soon_evidence).toBe(1);
      // Retired findings are excluded from both open/breached AND passing status (CC6.2 stays not_run).
      expect(soc2Pay.controls.find((c) => c.control_id === 'CC6.2')?.status).toBe('not_run');
      const cc74 = soc2Pay.controls.find((c) => c.control_id === 'CC7.4')!;
      expect(cc74.status).toBe('pass');
      expect(cc74.drill_count).toBe(1);
      expect(cc74.evidence_owner?.text).toBe('SRE Owner');
      expect(cc74.last_reviewed_at).not.toBeNull();
      expect(cc74.expiring_soon_count).toBe(1);
      expect(cc74.latest_drill?.outcome).toBe('passed');

      // Marketing scorecard does NOT include Payments Core findings or Payments Core drills.
      const mktScore = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', {
          framework: 'soc2',
          service_id: svcMarketing!.id,
        })
      );
      const soc2Mkt = mktScore.frameworks[0]!;
      expect(soc2Mkt.open_findings).toBe(1);
      expect(soc2Mkt.drills_recorded).toBe(0);
      expect(soc2Mkt.controls.find((c) => c.control_id === 'CC7.4')?.drill_count).toBe(0);

      // Exports include honest non-audit-attestation wording, scope, clock policy, and zero misleading "Readiness" header.
      const mdExport = complianceEvidenceExport.output.parse(
        await call(app, runToken, 'compliance.evidence_export', {
          framework: 'soc2',
          format: 'markdown',
          service_id: svcPayments!.id,
        })
      );
      expect(mdExport.not_audit_attestation_notice).toBe(NOT_AUDIT_ATTESTATION_NOTICE);
      expect(mdExport.coverage_scope.mode).toBe('service');
      expect(mdExport.content.text).toContain('Not an Audit Attestation');
      expect(mdExport.content.text).toContain('Payments Core');
      expect(mdExport.content.text).toContain('7 days / 168 hours');
      expect(mdExport.content.text).toContain('72 hours');
      expect(mdExport.content.text).not.toContain('| Readiness |');

      const jsonExport = complianceEvidenceExport.output.parse(
        await call(app, runToken, 'compliance.evidence_export', {
          framework: 'soc2',
          format: 'json',
          service_id: svcPayments!.id,
        })
      );
      const parsedJson = JSON.parse(jsonExport.content.text) as {
        not_audit_attestation_notice: string;
        coverage_scope: { mode: string; repositories: string[] };
        clock_policy: { work_queue_deadline: { critical_hours: number } };
      };
      expect(parsedJson.not_audit_attestation_notice).toBe(NOT_AUDIT_ATTESTATION_NOTICE);
      expect(parsedJson.coverage_scope).toMatchObject({
        mode: 'service',
        repositories: ['acme/payments'],
      });
      expect(parsedJson.clock_policy.work_queue_deadline.critical_hours).toBe(168);
    }));

  it('deduplicates multi-control findings, shared desk controls, posture checks, and drills across scoped SOC 2 scorecards', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);

      const [svcCore] = await owner<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
        values ('Ledger Core', ${admin.id}, 'critical', 'restricted', ${NOW}, ${NOW}, ${admin.id})
        returning id`;
      const [repCore] = await owner<{ id: string }[]>`
        insert into intake_reports (actor_kind, actor_id, channel, format, digest, repository, workspace, branch, commit_sha, count, skipped, duplicates, created_at)
        values ('account', ${admin.id}, 'ci', 'sarif', ${'c'.repeat(64)}, 'acme/ledger-core', '.', 'main', ${'3'.repeat(40)}, 0, 0, 0, ${NOW})
        returning id`;
      await owner`
        insert into service_workspaces (service_id, report_id, repository, workspace, added_by, added_at)
        values (${svcCore!.id}, ${repCore!.id}, 'acme/ledger-core', '.', ${admin.id}, ${NOW})`;
      const [repoRow] = await owner<{ id: string }[]>`
        insert into repos (name, url, branches) values ('acme/ledger-core', 'https://github.com/acme/ledger-core.git', array['main']) returning id`;
      const [assetCore] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/ledger-core', 'acme/ledger-core') returning id`;

      // Seed 3 findings:
      // 1) auth-parity:missing-auth-guard -> matches BOTH CC6.1 and CC7.1 (breached >72h)
      // 2) osv:GHSA-dedup-1 -> matches CC3.2, CC7.1, and CC9.2 (at risk: 60h old -> between 57.6h and 72h)
      // 3) panoptes-attack-delta:priv-esc -> matches TWO prefixes on CC3.2 (panoptes-attack-delta: AND panoptes-) plus CC6.8 and CC7.1
      const eightyHoursAgo = new Date(NOW.getTime() - 80 * 3_600_000);
      const sixtyHoursAgo = new Date(NOW.getTime() - 60 * 3_600_000);
      await owner`
        insert into findings (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
        values
          ('scanner', ${assetCore!.id}, 'auth-parity:missing-auth-guard', 'fp-dedup-1', 'Missing auth guard', 'critical', 'open', ${eightyHoursAgo}, ${NOW}),
          ('scanner', ${assetCore!.id}, 'osv:GHSA-dedup-1', 'fp-dedup-2', 'Critical package advisory', 'critical', 'open', ${sixtyHoursAgo}, ${NOW}),
          ('scanner', ${assetCore!.id}, 'panoptes-attack-delta:priv-esc', 'fp-dedup-3', 'Attack delta escalation', 'high', 'open', ${NOW}, ${NOW})`;

      // Seed 1 passing CSPM posture check (matches CC1.3, CC4.1, CC6.1, CC7.1 via posture_engines).
      await owner`
        insert into posture_checks (repo_id, engine, check_id, title, severity, status, evidence, checked_at)
        values (${repoRow!.id}, 'cspm', 'cspm:aws:iam_mfa', 'Root MFA enforced', 'high', 'pass', '{}'::jsonb, ${NOW})`;

      // Approve 1 service-scoped desk control slot on CM-8 (shared by CC3.4, CC8.1, CC9.2) expiring within 30 days.
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        service_id: svcCore!.id,
        revision: 0,
        action: 'submit',
        reference: 'CM8-LEDGER-Q4',
        summary: 'Verified Ledger Core component baseline',
        valid_through: '2026-12-20',
      });
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST SP 800-53 Rev. 5',
        control_id: 'CM-8',
        service_id: svcCore!.id,
        revision: 1,
        action: 'approve',
        slot: 1,
        review_note: 'Approved for Q4',
      });

      // Record 1 service-scoped drill on CC7.4.
      await call(app, admin, 'controls.drills_record', {
        framework: 'soc2',
        control_id: 'CC7.4',
        service_id: svcCore!.id,
        drill_kind: 'incident_response',
        title: 'Ledger Core IR Drill',
        outcome: 'passed',
        performed_date: '2026-12-01',
        valid_through: '2027-06-01',
      });

      const res = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', {
          framework: 'soc2',
          service_id: svcCore!.id,
        })
      );
      const soc2 = res.frameworks[0]!;

      // Per-control counts: overlapping prefixes on CC3.2 must NOT double-count panoptes-attack-delta:priv-esc.
      const cc32 = soc2.controls.find((c) => c.control_id === 'CC3.2')!;
      const cc61 = soc2.controls.find((c) => c.control_id === 'CC6.1')!;
      const cc71 = soc2.controls.find((c) => c.control_id === 'CC7.1')!;
      const cc81 = soc2.controls.find((c) => c.control_id === 'CC8.1')!;
      expect(cc32.open_findings).toBe(2); // osv + attack-delta (each counted once)
      expect(cc61.open_findings).toBe(1); // auth-parity
      expect(cc61.posture_passed).toBe(1);
      expect(cc71.open_findings).toBe(3); // all 3 findings
      expect(cc71.sla_breaches).toBe(1);
      expect(cc71.sla_at_risk).toBe(1);
      expect(cc81.desk_approved_evidence).toBe(1);

      // Framework totals strictly deduplicate across controls:
      // 3 unique findings + 1 unique posture check + 1 unique desk slot (CM-8) + 1 unique drill = 6 unique evidence items!
      expect(soc2.open_findings).toBe(3);
      expect(soc2.sla_breaches).toBe(1);
      expect(soc2.sla_at_risk).toBe(1);
      expect(soc2.unique_evidence_count).toBe(6);
      expect(soc2.deduped_evidence_count).toBe(6);
      expect(soc2.drills_recorded).toBe(1);
      // Shared CM-8 desk slot is expiring soon on CC3.4, CC8.1, CC9.2 -> counted ONCE at framework level.
      expect(soc2.expiring_soon_evidence).toBe(1);

      const sumPerControlEvidence = soc2.controls.reduce((n, c) => n + c.evidence_count, 0);
      expect(sumPerControlEvidence).toBeGreaterThan(soc2.unique_evidence_count);

      // controls.framework_coverage also deduplicates unique_evidence_count cleanly.
      const coverage = (await invoke(ctxFor(app, readToken, NOW), 'controls.framework_coverage', {
        framework: 'soc2',
        service_id: svcCore!.id,
      })) as {
        empty_scope_warning: boolean;
        frameworks: Array<{
          open_findings: number;
          unique_evidence_count: number;
          deduped_evidence_count: number;
        }>;
      };
      expect(coverage.empty_scope_warning).toBe(true);
      expect(coverage.frameworks[0]).toMatchObject({
        open_findings: 3,
        unique_evidence_count: 4, // 3 findings + 1 unique desk slot (CM-8)
        deduped_evidence_count: 4,
      });
    }));

  it('surfaces empty access-review scope warnings on SOC 2 CC6.1/CC6.2/CC6.3 and downgrades silent pass to warn until active subjects are configured', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);

      // Seed passing evidence on CC6.1 (approved desk control DE.CM-09) and CC6.3 (enabled detection rule).
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST CSF 2.0',
        control_id: 'DE.CM-09',
        revision: 0,
        action: 'submit',
        reference: 'IAM-REVIEW-Q4',
        summary: 'Logical access review packet submitted',
        valid_through: '2027-06-01',
      });
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        framework: 'NIST CSF 2.0',
        control_id: 'DE.CM-09',
        revision: 1,
        action: 'approve',
        slot: 1,
        review_note: 'Approved',
      });
      await owner`
        insert into detections (key, title, severity, enabled, definition, created_by)
        values ('member_changes', 'Member changes', 'medium', true, '{}'::jsonb, 'system')
        on conflict (key) do update set enabled = true`;

      // With empty access-review scope (0 identities selected), CC6.1 and CC6.3 must NOT silently pass!
      const emptyScopeRes = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      expect(emptyScopeRes.empty_scope_warning).toBe(true);
      expect(emptyScopeRes.scope_warnings.length).toBeGreaterThan(0);
      const soc2Empty = emptyScopeRes.frameworks[0]!;
      expect(soc2Empty.empty_scope_warning).toBe(true);
      expect(soc2Empty.scope_warnings.length).toBeGreaterThan(0);

      const cc61Empty = soc2Empty.controls.find((c) => c.control_id === 'CC6.1')!;
      const cc62Empty = soc2Empty.controls.find((c) => c.control_id === 'CC6.2')!;
      const cc63Empty = soc2Empty.controls.find((c) => c.control_id === 'CC6.3')!;
      expect(cc61Empty.status).toBe('warn');
      expect(cc61Empty.empty_scope_warning).toBe(true);
      expect(cc61Empty.scope_warnings.length).toBeGreaterThan(0);
      // CC6.2 has no evidence yet -> stays not_run while still surfacing the empty scope warning.
      expect(cc62Empty.status).toBe('not_run');
      expect(cc62Empty.empty_scope_warning).toBe(true);
      expect(cc63Empty.status).toBe('warn');
      expect(cc63Empty.empty_scope_warning).toBe(true);

      // Select an inactive user in governance_scope -> still 0 active in-scope subjects -> warning persists!
      const inactiveUserId = randomUUID();
      const activeUserId = randomUUID();
      await owner`
        insert into identities (id, kind, external_id, role, org_ids, attrs)
        values
          (${inactiveUserId}, 'user', 'inactive-1', 'member', '{}', '{"active":false}'::jsonb),
          (${activeUserId}, 'user', 'active-1', 'admin', '{}', '{}'::jsonb)`;
      await invoke(ctxFor(app, admin, NOW), 'governance.scope_set', {
        identity_ids: [inactiveUserId],
        review_days: 90,
        version: 0,
      });

      const inactiveScopeRes = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      expect(inactiveScopeRes.empty_scope_warning).toBe(true);
      expect(inactiveScopeRes.scope_warnings[0]).toContain('0 active in-scope subjects');
      expect(
        inactiveScopeRes.frameworks[0]!.controls.find((c) => c.control_id === 'CC6.1')?.status
      ).toBe('warn');

      // Now select an active identity -> warning clears and CC6.1 / CC6.3 pass normally!
      await invoke(ctxFor(app, admin, NOW), 'governance.scope_set', {
        identity_ids: [activeUserId],
        review_days: 90,
        version: 1,
      });
      const activeScopeRes = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      expect(activeScopeRes.empty_scope_warning).toBe(false);
      expect(activeScopeRes.scope_warnings).toEqual([]);
      const soc2Active = activeScopeRes.frameworks[0]!;
      expect(soc2Active.empty_scope_warning).toBe(false);
      expect(soc2Active.controls.find((c) => c.control_id === 'CC6.1')).toMatchObject({
        status: 'pass',
        empty_scope_warning: false,
        scope_warnings: [],
      });
      expect(soc2Active.controls.find((c) => c.control_id === 'CC6.3')).toMatchObject({
        status: 'pass',
        empty_scope_warning: false,
        scope_warnings: [],
      });
    }));

  it('exposes explicit 57.6h at_risk threshold vs 7-day due=week window explaining 0 at risk alongside 24 due in 7 days', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const [repoAsset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name) values ('repo', 'repo:acme/clock-demo', 'acme/clock-demo') returning id`;

      // Seed 24 brand-new critical findings (2h old -> < 57.6h at_risk threshold, due_at = +6d22h -> inside next 7 days!).
      const twoHoursAgo = new Date(NOW.getTime() - 2 * 3_600_000);
      for (let i = 0; i < 24; i += 1) {
        await owner`
          insert into findings (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
          values ('scanner', ${repoAsset!.id}, 'osv:GHSA-fresh-' || ${i}, 'fp-fresh-' || ${i},
                  'Fresh critical finding ' || ${i}, 'critical', 'open', ${twoHoursAgo}, ${NOW})`;
      }

      const scorecard = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      const soc2 = scorecard.frameworks[0]!;
      expect(soc2.open_findings).toBe(24);
      expect(soc2.sla_at_risk).toBe(0);
      expect(soc2.sla_breaches).toBe(0);
      expect(scorecard.clock_policy).toMatchObject({
        critical_at_risk_after_hours: 57.6,
        escalate_at_pct: 80,
        work_queue_week_window_days: 7,
        work_queue_deadline: {
          critical_days: 7,
          critical_hours: 168,
          week_window_days: 7,
        },
        framework_remediation_sla: {
          critical_hours: 72,
          escalate_at_pct: 80,
          critical_at_risk_after_hours: 57.6,
        },
      });
      expect(scorecard.clock_policy.at_risk_vs_due_soon_note).toContain('57.6h');
      expect(scorecard.clock_policy.at_risk_vs_due_soon_note).toContain('due=week');

      // Meanwhile /work due=week returns ALL 24 fresh critical tickets!
      const weekTickets = (await invoke(ctxFor(app, admin, NOW), 'workflow.tickets', {
        queue: 'all',
        severity: 'critical',
        due: 'week',
        limit: 50,
      })) as {
        items: unknown[];
        clock_policy: {
          critical_at_risk_after_hours: number;
          escalate_at_pct: number;
          work_queue_week_window_days: number;
          at_risk_vs_due_soon_note: string;
        };
      };
      expect(weekTickets.items).toHaveLength(24);
      expect(weekTickets.clock_policy.critical_at_risk_after_hours).toBe(57.6);
      expect(weekTickets.clock_policy.escalate_at_pct).toBe(80);
      expect(weekTickets.clock_policy.work_queue_week_window_days).toBe(7);
      expect(weekTickets.clock_policy.at_risk_vs_due_soon_note).toContain('0 at risk');

      // Add 1 critical finding at 60h old (crossed 57.6h / 80% threshold, not yet 72h breached) -> sla_at_risk becomes 1!
      const sixtyHoursAgo = new Date(NOW.getTime() - 60 * 3_600_000);
      await owner`
        insert into findings (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
        values ('scanner', ${repoAsset!.id}, 'osv:GHSA-at-risk-1', 'fp-at-risk-1', 'At risk critical', 'critical', 'open', ${sixtyHoursAgo}, ${NOW})`;
      const afterAtRisk = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      expect(afterAtRisk.frameworks[0]!.sla_at_risk).toBe(1);
      expect(afterAtRisk.frameworks[0]!.sla_breaches).toBe(0);

      // Update SOC 2 critical SLA to 48h @ 75% -> critical_at_risk_after_hours updates dynamically to 36!
      await call(app, admin, 'compliance.sla_set', {
        framework: 'soc2',
        severity: 'critical',
        remediate_within_hours: 48,
        retest_within_hours: 12,
        escalate_at_pct: 75,
      });
      const updatedClock = complianceScorecardGet.output.parse(
        await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' })
      );
      expect(updatedClock.clock_policy.critical_at_risk_after_hours).toBe(36);
      expect(updatedClock.clock_policy.escalate_at_pct).toBe(75);
      expect(updatedClock.frameworks[0]!.sla_breaches).toBe(1); // 60h > 48h

      // Verify all 4 compliance.evidence_export formats include dual-clock reconciliation,
      // retest window, escalation threshold, divergence warning, and lifecycle inclusion rules.
      const jsonBundle = complianceEvidenceExport.output.parse(
        await call(app, admin, 'compliance.evidence_export', { framework: 'soc2', format: 'json' })
      );
      const parsedBundle = JSON.parse(jsonBundle.content.text) as {
        clock_policy: {
          policy_divergence_warning: boolean;
          framework_remediation_sla: { critical_retest_hours: number };
        };
        clock_reconciliation: {
          policy_divergence_warning: boolean;
          critical_retest_hours: number;
          escalate_at_pct: number;
          critical_at_risk_after_hours: number;
          lifecycle_inclusion_rules: Record<string, string>;
        };
      };
      expect(parsedBundle.clock_policy.policy_divergence_warning).toBe(true);
      expect(parsedBundle.clock_reconciliation).toMatchObject({
        policy_divergence_warning: true,
        critical_retest_hours: 12,
        escalate_at_pct: 75,
        critical_at_risk_after_hours: 36,
      });
      expect(Object.keys(parsedBundle.clock_reconciliation.lifecycle_inclusion_rules)).toEqual(
        expect.arrayContaining([
          'open_and_triaged',
          'fixed_pending_verification',
          'dismissed',
          'reopened',
          'pull_request_only',
        ])
      );

      const mdBundle = complianceEvidenceExport.output.parse(
        await call(app, admin, 'compliance.evidence_export', {
          framework: 'soc2',
          format: 'markdown',
        })
      );
      expect(mdBundle.content.text).toContain('Dual-Clock Reconciliation');
      expect(mdBundle.content.text).toContain('Policy divergence warning:');
      expect(mdBundle.content.text).toContain('fixed_pending_verification');
      expect(mdBundle.content.text).toContain('pull_request_only');

      const csvBundle = complianceEvidenceExport.output.parse(
        await call(app, admin, 'compliance.evidence_export', { framework: 'soc2', format: 'csv' })
      );
      expect(csvBundle.content.text).toContain('# Policy divergence warning:');
      expect(csvBundle.content.text).toContain('# Lifecycle rules:');
      expect(csvBundle.content.text).toContain('retest=12h');

      const oscalBundle = complianceEvidenceExport.output.parse(
        await call(app, admin, 'compliance.evidence_export', {
          framework: 'soc2',
          format: 'oscal_summary',
        })
      );
      const parsedOscal = JSON.parse(oscalBundle.content.text) as {
        'assessment-results': {
          metadata: { props: Array<{ name: string; value: string }> };
        };
      };
      const propNames = parsedOscal['assessment-results'].metadata.props.map((p) => p.name);
      expect(propNames).toEqual(
        expect.arrayContaining([
          'critical_retest_hours',
          'escalate_at_pct',
          'critical_at_risk_after_hours',
          'policy_divergence_warning',
          'lifecycle_inclusion_rules',
        ])
      );
    }));
});

describe('Repeated drills', () => {
  const later = (minutes: number) => new Date(NOW.getTime() + minutes * 60_000);
  const drill = (extra: Record<string, unknown>) => ({
    framework: 'soc2',
    control_id: 'CC7.4',
    drill_kind: 'incident_response',
    title: 'Northwind Ledger incident response exercise',
    outcome: 'passed',
    ...extra,
  });

  async function soc2(app: Sql, actor: Actor, input: Record<string, unknown> = {}) {
    const scorecard = complianceScorecardGet.output.parse(
      await call(app, actor, 'compliance.scorecard_get', { framework: 'soc2', ...input }, later(60))
    ).frameworks[0]!;
    return {
      scorecard,
      control: (id: string) => scorecard.controls.find((c) => c.control_id === id)!,
    };
  }

  it('returns a control to pass once an expired drill is renewed, and keeps both in the history', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken } = await setupActors(owner);
      await call(
        app,
        admin,
        'controls.drills_record',
        drill({ title: 'Q3 exercise', performed_date: '2026-08-01', valid_through: '2026-11-01' })
      );
      const before = await soc2(app, readToken);
      expect(before.control('CC7.4')).toMatchObject({ status: 'warn', expired_evidence_count: 1 });
      expect(before.scorecard.expired_evidence).toBe(1);

      // The renewal has another title. The kind and service decide what it replaces.
      await call(
        app,
        admin,
        'controls.drills_record',
        drill({ title: 'Q4 exercise', performed_date: '2026-12-01', valid_through: '2027-03-01' }),
        later(1)
      );
      const after = await soc2(app, readToken);
      expect(after.control('CC7.4')).toMatchObject({
        status: 'pass',
        expired_evidence_count: 0,
        expiring_soon_count: 0,
        earliest_expiry_at: new Date('2027-03-02T00:00:00.000Z'),
        drill_count: 2,
        latest_drill: { outcome: 'passed', expired: false },
      });
      expect(after.scorecard).toMatchObject({
        pass_controls: 1,
        warn_controls: 0,
        expired_evidence: 0,
        drills_recorded: 2,
      });

      const bundle = complianceEvidenceExport.output.parse(
        await call(
          app,
          runToken,
          'compliance.evidence_export',
          { framework: 'soc2', format: 'json' },
          later(60)
        )
      );
      expect(JSON.parse(bundle.content.text)).toMatchObject({
        totals: { pass_controls: 1, warn_controls: 0, expired_evidence: 0, drills_recorded: 2 },
      });
    }));

  it('lets the newest result decide, in both directions and for a retest on the same day', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const sequences: [string, [string, string][], 'pass' | 'warn'][] = [
        [
          'CC7.4',
          [
            ['issues_found', '2026-11-01'],
            ['passed', '2026-12-01'],
          ],
          'pass',
        ],
        [
          'CC8.1',
          [
            ['passed', '2026-11-01'],
            ['issues_found', '2026-12-01'],
          ],
          'warn',
        ],
      ];
      // One day, several controls: a random row id must never decide the order.
      for (const control of ['CC1.1', 'CC1.2', 'CC1.3', 'CC2.1', 'CC2.2', 'CC3.1', 'CC3.3']) {
        sequences.push([
          control,
          [
            ['issues_found', '2026-12-02'],
            ['passed', '2026-12-02'],
          ],
          'pass',
        ]);
      }
      for (const [control_id, drills] of sequences) {
        for (const [index, [outcome, performed_date]] of drills.entries()) {
          await call(
            app,
            admin,
            'controls.drills_record',
            drill({ control_id, outcome, performed_date }),
            later(index)
          );
        }
      }
      const { control } = await soc2(app, readToken);
      for (const [id, drills, status] of sequences) {
        expect(control(id).status, id).toBe(status);
        expect(control(id).drill_count, id).toBe(2);
        expect(control(id).latest_drill?.outcome, id).toBe(drills[1]![0]);
      }
    }));

  it('never lets a drill dated ahead hide the result of today', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const at = (iso: string) => new Date(iso);
      const record = (now: string, extra: Record<string, unknown>) =>
        call(app, admin, 'controls.drills_record', drill(extra), at(now));
      const read = async (now: string) => {
        const [scorecard] = complianceScorecardGet.output.parse(
          await call(app, readToken, 'compliance.scorecard_get', { framework: 'soc2' }, at(now))
        ).frameworks;
        return (id: string) => scorecard!.controls.find((c) => c.control_id === id)!;
      };

      // A mistyped year. Drills are append-only, so nobody can remove the row.
      await record('2026-12-04T18:00:00Z', { control_id: 'CC7.4', performed_date: '2027-06-01' });
      const ahead = (await read('2026-12-05T07:00:00Z'))('CC7.4');
      expect(ahead).toMatchObject({ status: 'not_run', evidence_count: 0, drill_count: 1 });
      expect(ahead.latest_drill).toBeNull();
      await record('2026-12-05T08:00:00Z', {
        control_id: 'CC7.4',
        outcome: 'issues_found',
        performed_date: '2026-12-05',
      });

      // A dated drill is stored at 12:00 UTC and an undated one at the time of the request. On one
      // day the one recorded last decides, whichever way round that puts the stored times.
      await record('2026-12-05T08:00:00Z', { control_id: 'CC8.1', performed_date: '2026-12-05' });
      expect((await read('2026-12-05T09:00:00Z'))('CC8.1').status).toBe('pass');
      await record('2026-12-05T10:00:00Z', { control_id: 'CC8.1', outcome: 'issues_found' });
      await record('2026-12-05T14:00:00Z', { control_id: 'CC9.1', outcome: 'issues_found' });
      await record('2026-12-05T15:00:00Z', { control_id: 'CC9.1', performed_date: '2026-12-05' });

      const control = await read('2026-12-08T09:00:00Z');
      expect(control('CC7.4')).toMatchObject({
        status: 'warn',
        evidence_count: 1,
        drill_count: 2,
        latest_drill: { outcome: 'issues_found' },
      });
      expect(control('CC8.1')).toMatchObject({
        status: 'warn',
        latest_drill: { outcome: 'issues_found' },
      });
      expect(control('CC9.1')).toMatchObject({
        status: 'pass',
        latest_drill: { outcome: 'passed' },
      });

      // The drill counts from the day it names.
      expect((await read('2027-06-01T01:00:00Z'))('CC7.4').status).toBe('pass');
    }));

  it('replaces only a drill of the same control, kind and service, and ignores a scheduled one', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken } = await setupActors(owner);
      const services = await owner<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
        select name, ${admin.id}, 'high', 'internal', ${NOW}, ${NOW}, ${admin.id}
        from unnest(array['Ledger API', 'Ledger Web']) as name
        returning id`;
      const expired = { performed_date: '2026-08-01', valid_through: '2026-11-01' };
      const renewed = { performed_date: '2026-12-01', valid_through: '2027-03-01' };
      const record = (minute: number, extra: Record<string, unknown>) =>
        call(app, admin, 'controls.drills_record', drill(extra), later(minute));

      // Another control with the same kind.
      await record(0, { control_id: 'CC7.3', ...expired });
      await record(1, { control_id: 'CC7.4', ...renewed });
      // Another kind on one control.
      await record(2, { control_id: 'CC8.1', drill_kind: 'backup_restore', ...expired });
      await record(3, { control_id: 'CC8.1', drill_kind: 'failover', ...renewed });
      // Another service on one control.
      await record(4, { control_id: 'CC9.1', service_id: services[0]!.id, ...expired });
      await record(5, { control_id: 'CC9.1', service_id: services[1]!.id, ...renewed });
      // A plan for the next exercise is no result.
      await record(6, { control_id: 'CC9.2', outcome: 'issues_found', ...renewed });
      await record(7, {
        control_id: 'CC9.2',
        outcome: 'scheduled',
        performed_date: '2026-12-04',
      });

      // Nor is a plan that lapsed: the exercise never ran.
      await record(8, {
        control_id: 'A1.2',
        outcome: 'scheduled',
        performed_date: '2026-10-01',
        valid_through: '2026-11-01',
      });

      const all = await soc2(app, readToken);
      expect(all.control('A1.2')).toMatchObject({
        status: 'not_run',
        evidence_count: 0,
        expired_evidence_count: 0,
        drill_count: 1,
      });
      expect(all.control('CC7.3')).toMatchObject({ status: 'warn', expired_evidence_count: 1 });
      expect(all.control('CC7.4')).toMatchObject({ status: 'pass', expired_evidence_count: 0 });
      expect(all.control('CC8.1')).toMatchObject({ status: 'warn', expired_evidence_count: 1 });
      expect(all.control('CC9.1')).toMatchObject({ status: 'warn', expired_evidence_count: 1 });
      expect(all.control('CC9.2')).toMatchObject({
        status: 'warn',
        latest_drill: { outcome: 'scheduled' },
      });
      expect(all.scorecard.expired_evidence).toBe(3);

      const web = await soc2(app, readToken, { service_id: services[1]!.id });
      expect(web.control('CC9.1')).toMatchObject({ status: 'pass', expired_evidence_count: 0 });
    }));
});

describe('All-framework evidence bundles', () => {
  it('counts one finding and one expiring reference once, in the bundle and in its receipt', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, readToken, runToken } = await setupActors(owner);
      const [asset] = await owner<{ id: string }[]>`
        insert into assets (kind, key, name)
        values ('repo', 'repo:acme/ledger', 'acme/ledger') returning id`;
      const hoursAgo = (hours: number) => new Date(NOW.getTime() - hours * 3_600_000);
      // 30 h: past the 24 h SOC 2 and ISO overrides below. 21 h: at risk there. 1 h: neither.
      for (const hours of [30, 21, 1]) {
        await owner`
          insert into findings
            (source, asset_id, rule_id, fingerprint, title, severity, status, first_seen_at, last_seen_at)
          values ('scanner', ${asset!.id}, 'gitleaks:generic-api-key', ${`fp-${hours}`},
                  'Leaked API token', 'critical', 'open', ${hoursAgo(hours)}, ${NOW})`;
      }
      for (const framework of ['soc2', 'iso27001']) {
        await call(app, admin, 'compliance.sla_set', {
          framework,
          severity: 'critical',
          remediate_within_hours: 24,
        });
      }
      const desk = { framework: 'NIST SP 800-53 Rev. 5', control_id: 'CM-8' };
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        ...desk,
        revision: 0,
        action: 'submit',
        reference: 'CM8-LEDGER-Q4',
        summary: 'Component baseline',
        valid_through: '2026-12-20',
      });
      await invoke(ctxFor(app, admin, NOW), 'controls.update', {
        ...desk,
        revision: 1,
        action: 'approve',
        slot: 1,
        review_note: 'Approved',
      });
      await call(app, admin, 'controls.drills_record', {
        framework: 'soc2',
        control_id: 'CC7.4',
        drill_kind: 'incident_response',
        title: 'Northwind Ledger exercise',
        outcome: 'passed',
        performed_date: '2026-12-01',
        valid_through: '2026-12-31',
      });

      const bundle = complianceEvidenceExport.output.parse(
        await call(app, runToken, 'compliance.evidence_export', {
          framework: 'all',
          format: 'json',
        })
      );
      const parsed = JSON.parse(bundle.content.text) as {
        totals: Record<string, number>;
        sla_rules: { framework: string | null; severity: string; remediate_within_hours: number }[];
        clock_reconciliation: {
          by_severity: { severity: string; framework_sla_hours: number }[];
        };
        frameworks: {
          framework: string;
          open_findings: number;
          sla_breaches: number;
          expiring_soon_evidence: number;
        }[];
      };
      // The rows keep each framework's own count, so adding them up overcounts.
      const sum = (key: 'open_findings' | 'sla_breaches' | 'expiring_soon_evidence') =>
        parsed.frameworks.reduce((n, fw) => n + fw[key], 0);
      expect(sum('open_findings')).toBeGreaterThan(3);
      expect(sum('sla_breaches')).toBe(2);
      expect(sum('expiring_soon_evidence')).toBeGreaterThan(2);
      expect(parsed.totals).toMatchObject({
        open_findings: 3,
        sla_breaches: 1,
        sla_at_risk: 1,
        drills_recorded: 1,
        expiring_soon_evidence: 2, // one shared desk reference and one drill
        expired_evidence: 0,
      });
      const receipts = complianceEvidenceList.output.parse(
        await call(app, readToken, 'compliance.evidence_list', {})
      );
      expect(JSON.parse(receipts.items[0]!.summary.text)).toMatchObject({
        open_findings: 3,
        sla_breaches: 1,
      });

      // A reader can see which rule produced the breach, and the shared clock still uses 72 h.
      expect(parsed.sla_rules.filter((rule) => rule.severity === 'critical')).toEqual([
        expect.objectContaining({ framework: null, remediate_within_hours: 72 }),
        expect.objectContaining({ framework: 'soc2', remediate_within_hours: 24 }),
        expect.objectContaining({ framework: 'iso27001', remediate_within_hours: 24 }),
      ]);
      expect(parsed.clock_reconciliation.by_severity).toContainEqual(
        expect.objectContaining({ severity: 'critical', framework_sla_hours: 72 })
      );
      const exported = async (format: string) =>
        complianceEvidenceExport.output.parse(
          await call(app, runToken, 'compliance.evidence_export', { framework: 'all', format })
        ).content.text;
      const md = await exported('markdown');
      expect(md).toContain('| critical | global | 72 |');
      expect(md).toContain('| critical | soc2 | 24 |');
      expect(await exported('csv')).toContain('soc2 critical=24h');
      const oscal = JSON.parse(await exported('oscal_summary')) as {
        'assessment-results': { results: { props: { name: string; value: string }[] }[] };
      };
      const criticalHours = oscal['assessment-results'].results.map((result) => [
        result.props.find((prop) => prop.name === 'framework_id')?.value,
        result.props.find((prop) => prop.name === 'framework_sla_critical_hours')?.value,
      ]);
      expect(criticalHours).toContainEqual(['soc2', '24']);
      expect(criticalHours).toContainEqual(['cis', '72']);
    }));

  it('writes text that looks like a formula as text in the CSV bundle', () =>
    withRuntimeTestDb(async (app, owner) => {
      const { admin, member } = await setupActors(owner);
      await owner`
        update accounts set display_name = '=HYPERLINK("https://example.com/x","open")'
        where id = ${member.id}`;
      // The third name would open a quoted cell that swallows the rows below it.
      const names = ['Ledger,=1+1', 'Ledger,"=1+1",x', 'Ledger, "=1+1', 'Ledger\n=1+1'];
      const services = await owner<{ id: string }[]>`
        insert into services (name, owner_account_id, criticality, sensitivity, created_at, changed_at, changed_by)
        select name, ${admin.id}, 'high', 'internal', ${NOW}, ${NOW}, ${admin.id}
        from unnest(${names}::text[]) as name
        returning id`;
      const exports: string[] = [];
      for (const { id } of services) {
        await call(app, admin, 'controls.drills_record', {
          framework: 'soc2',
          control_id: 'CC7.4',
          service_id: id,
          drill_kind: 'incident_response',
          title: 'Northwind Ledger exercise',
          owner_account_id: member.id,
          outcome: 'passed',
          performed_date: '2026-12-01',
        });
        const { content } = complianceEvidenceExport.output.parse(
          await call(app, member, 'compliance.evidence_export', {
            framework: 'soc2',
            format: 'csv',
            service_id: id,
          })
        );
        exports.push(content.text);
      }
      // Read cells as a lenient spreadsheet does: spaces may come before a quoted cell, and that cell
      // may hold commas, quotes and newlines.
      const read = exports.map((csv) =>
        [...csv.matchAll(/(?:^|[,\n])[^\S\n]*(?:"((?:[^"]|"")*)"|([^,\n]*))/g)].map((match) =>
          (match[1]?.replaceAll('""', '"') ?? match[2] ?? '').trim()
        )
      );
      expect(read.map((cells) => cells.filter((cell) => /^[=+@-]/.test(cell)))).toEqual(
        names.map(() => [])
      );
      for (const [index, cells] of read.entries()) {
        expect(cells).toContain(`'=HYPERLINK("https://example.com/x","open")`);
        // A reader that skips comment lines must reach the header, whatever the name holds.
        const lines = exports[index]!.split('\n');
        const header = lines.findIndex((line) => !line.startsWith('# '));
        expect(lines[header]).toMatch(/^framework,/);
        expect(lines.slice(0, header).join('\n')).toMatch(/# Scope: .*=1\+1/);
      }
      const csv = exports[0]!;
      const row = csv.split('\n').find((line) => line.startsWith('soc2,CC7.4,'))!;
      expect(row).toMatch(/^soc2,CC7\.4,[^']*,pass,0,0,0,0,1,/);
    }));
});
