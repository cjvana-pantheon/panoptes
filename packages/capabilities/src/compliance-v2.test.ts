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
});
